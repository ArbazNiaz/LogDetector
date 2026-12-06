using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.SignalR;

namespace LogDetector.Hubs
{
    [Authorize]
    public class NotificationHub : Hub
    {
        public async Task SendSecurityAlert(string title, string message, string severity)
        {
            await Clients.All.SendAsync("ReceiveSecurityNotification", new
            {
                title,
                message,
                severity,
                timestamp = DateTime.UtcNow
            });
        }
    }
}
