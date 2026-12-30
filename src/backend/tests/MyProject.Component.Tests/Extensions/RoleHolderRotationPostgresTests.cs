using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using MyProject.Application.Identity.Constants;
using MyProject.Component.Tests.Fixtures;
using MyProject.Infrastructure.Features.Authentication.Extensions;
using MyProject.Infrastructure.Features.Authentication.Models;
using MyProject.Infrastructure.Persistence;

namespace MyProject.Component.Tests.Extensions;

/// <summary>
/// Role assignments that overlap a permission change of the same role, against a real PostgreSQL database: InMemory
/// has neither row locks nor foreign key checks. Nobody may keep an access token with the old permissions.
/// </summary>
public class RoleHolderRotationPostgresTests
{
    private const string OriginalStamp = "original-stamp";

    [PostgresFact]
    public async Task RotateRoleHolderStamps_RoleAssignedMeanwhile_WaitsForTheRoleChange()
    {
        await using var database = await IdentityPostgresDatabase.CreateAsync();
        await AddUserAsync(database, isHolder: true);
        var newHolderId = await AddUserAsync(database, isHolder: false);
        await using var assignment = database.CreateContext();
        Task? assign = null;
        var assignedBeforeCommit = false;

        // The holders were already read, so this assignment would be missed
        var assignMeanwhile = new RunOnceBeforeSaveInterceptor(
            context => context.ChangeTracker.Entries<ApplicationUser>().Any(), async () =>
            {
                assign = AssignAsync(assignment, newHolderId, database.UserRoleId);
                assignedBeforeCommit = await Task.WhenAny(assign, Task.Delay(TimeSpan.FromSeconds(1))) == assign;
            });

        await using var context = database.CreateContext(assignMeanwhile);
        await ChangePermissionsAsync(context, database.UserRoleId);

        Assert.True(assignMeanwhile.Ran);
        Assert.False(assignedBeforeCommit);
        await assign!.WaitAsync(TimeSpan.FromSeconds(30));
        await using var read = database.CreateContext();
        Assert.Equal(2, await read.UserRoles.CountAsync());
    }

    [PostgresFact]
    public async Task RotateRoleHolderStamps_AssignmentInProgress_IsWaitedForAndRotated()
    {
        await using var database = await IdentityPostgresDatabase.CreateAsync();
        var newHolderId = await AddUserAsync(database, isHolder: false);
        await using var assignment = database.CreateContext();
        await using var context = database.CreateContext();
        Task<IReadOnlyList<Guid>>? change = null;

        await assignment.Database.CreateExecutionStrategy().ExecuteAsync(async () =>
        {
            await using var transaction = await assignment.Database.BeginTransactionAsync();
            await AssignAsync(assignment, newHolderId, database.UserRoleId);

            change = ChangePermissionsAsync(context, database.UserRoleId);
            await Task.WhenAny(change, Task.Delay(TimeSpan.FromSeconds(1)));
            Assert.False(change.IsCompleted);

            await transaction.CommitAsync();
        });

        Assert.Equal([newHolderId], await change!.WaitAsync(TimeSpan.FromSeconds(30)));
        await using var read = database.CreateContext();
        Assert.NotEqual(OriginalStamp, (await read.Users.SingleAsync()).SecurityStamp);
    }

    private static Task<IReadOnlyList<Guid>> ChangePermissionsAsync(MyProjectDbContext context, Guid roleId) =>
        context.CommitRoleChangeAsync(() =>
        {
            context.RoleClaims.Add(new IdentityRoleClaim<Guid>
            {
                RoleId = roleId,
                ClaimType = AppPermissions.ClaimType,
                ClaimValue = AppPermissions.Users.View
            });
            return context.RotateRoleHolderStampsAsync(roleId, CancellationToken.None);
        }, CancellationToken.None);

    private static Task AssignAsync(MyProjectDbContext context, Guid userId, Guid roleId)
    {
        context.UserRoles.Add(new IdentityUserRole<Guid> { UserId = userId, RoleId = roleId });
        return context.SaveChangesAsync();
    }

    private static async Task<Guid> AddUserAsync(IdentityPostgresDatabase database, bool isHolder)
    {
        var userId = Guid.NewGuid();
        await using var context = database.CreateContext();
        context.Users.Add(new ApplicationUser
        {
            Id = userId,
            UserName = $"{userId}@example.com",
            NormalizedUserName = $"{userId}@EXAMPLE.COM",
            SecurityStamp = OriginalStamp
        });
        if (isHolder)
        {
            context.UserRoles.Add(new IdentityUserRole<Guid> { UserId = userId, RoleId = database.UserRoleId });
        }

        await context.SaveChangesAsync();
        return userId;
    }
}
