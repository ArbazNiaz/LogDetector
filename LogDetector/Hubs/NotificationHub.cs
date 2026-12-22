using Microsoft.AspNetCore.SignalR;

namespace LogDetector.Hubs;

// Read-only push channel. The server selects recipients from current memberships.
[Authorize]
public sealed class NotificationHub : Hub { }
