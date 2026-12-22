using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.Caching.Memory;
using LogDetector.Hubs;

namespace LogDetector.Services;

public class ProjectEvents(AppDb db, IMemoryCache cache, IHubContext<NotificationHub> hub,
                           ILogger<ProjectEvents> logger)
{
    public Task<List<string>> Recipients(int projectId) => db.Members
        .Where(x => x.ProjectId == projectId).Select(x => x.UserId).ToListAsync();

    public Task AccessChanged(List<string> users, int projectId) =>
        hub.Clients.Users(users).SendAsync("AccessChanged", projectId);

    public async Task Publish(int projectId, string message)
    {
        // Domain changes are already committed. A disconnected listener must not undo an import.
        cache.Remove(("overview", projectId));
        try
        {
            db.Notices.Add(new Notice { ProjectId = projectId, Message = message,
                Created = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() });
            await db.SaveChangesAsync();
            await Send(projectId, "Changed", message);
        }
        catch (Exception error) { logger.LogWarning(error, "Could not publish project update"); }
    }

    public async Task Send(int projectId, string eventName, object data)
    {
        // Look up current membership. A revoked user may still have an open connection.
        var recipients = await Recipients(projectId);
        await hub.Clients.Users(recipients).SendAsync(eventName, projectId, data);
    }
}
