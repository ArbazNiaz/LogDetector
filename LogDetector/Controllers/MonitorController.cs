using LogDetector.Models;
using LogDetector.Repositories;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Memory;

namespace LogDetector.Controllers
{
    [Authorize(Roles = "Admin,Viewer")]
    public class MonitorController : Controller
    {
        private readonly UserManager<ApplicationUser> _userManager;
        private readonly ILogBatchRepository _batchRepo;
        private readonly IThreatLogRepository _threatRepo;
        private readonly IWorkerTelemetryRepository _telemetryRepo;
        private readonly IRepository<BlockedIp> _genericBlockedIpRepo;
        private readonly IMemoryCache _cache;

        public MonitorController(
            UserManager<ApplicationUser> userManager,
            ILogBatchRepository batchRepo,
            IThreatLogRepository threatRepo,
            IWorkerTelemetryRepository telemetryRepo,
            IRepository<BlockedIp> genericBlockedIpRepo,
            IMemoryCache cache)
        {
            _userManager = userManager;
            _batchRepo = batchRepo;
            _threatRepo = threatRepo;
            _telemetryRepo = telemetryRepo;
            _genericBlockedIpRepo = genericBlockedIpRepo;
            _cache = cache;
        }

        [HttpGet]
        public async Task<IActionResult> Dashboard()
        {
            var user = await _userManager.GetUserAsync(User);
            ViewBag.FullName = user?.FullName ?? User.Identity?.Name ?? "Log Viewer";

            if (string.IsNullOrEmpty(HttpContext.Session.GetString("ActivePortalRole")))
            {
                HttpContext.Session.SetString("ActivePortalRole", User.IsInRole("Admin") ? "Admin" : "Viewer");
                HttpContext.Session.SetString("SessionLoginTime", DateTime.UtcNow.ToString("HH:mm:ss 'UTC'"));
            }

            return View();
        }

        [HttpGet]
        public async Task<IActionResult> GetAnalysisData(string? severity = "ALL", string? search = "")
        {
            // Persist active filter preferences in Session
            HttpContext.Session.SetString("LastSeverityFilter", severity ?? "ALL");
            HttpContext.Session.SetString("LastSearchQuery", search ?? "");

            const string cacheKey = "DashboardSummaryCache";
            bool cacheHit = true;

            if (!_cache.TryGetValue(cacheKey, out CachedDashboardSummary? summary) || summary == null)
            {
                cacheHit = false;
                summary = new CachedDashboardSummary
                {
                    TotalLines = await _batchRepo.GetTotalLinesParsedAsync(),
                    ActiveThreats = await _threatRepo.GetActiveThreatCountAsync(),
                    AvgThroughput = Math.Round(await _telemetryRepo.GetAverageThroughputAsync(), 0),
                    Breakdown = (await _threatRepo.GetThreatBreakdownAsync()).ToList(),
                    Batches = (await _batchRepo.GetRecentBatchesAsync(8)).ToList(),
                    BlockedIps = (await _genericBlockedIpRepo.GetAllAsync()).ToList(),
                    Telemetry = (await _telemetryRepo.GetRecentTelemetryAsync(15)).ToList(),
                    CachedAtUtc = DateTime.UtcNow.ToString("HH:mm:ss 'UTC'")
                };

                _cache.Set(cacheKey, summary, new MemoryCacheEntryOptions
                {
                    SlidingExpiration = TimeSpan.FromMinutes(2),
                    AbsoluteExpirationRelativeToNow = TimeSpan.FromMinutes(5)
                });
            }

            var threats = await _threatRepo.GetThreatsAsync(severity, search);

            return Json(new
            {
                totalLines = summary.TotalLines,
                activeThreats = summary.ActiveThreats,
                avgThroughput = summary.AvgThroughput,
                breakdown = summary.Breakdown,
                threats,
                batches = summary.Batches,
                blockedIps = summary.BlockedIps,
                telemetry = summary.Telemetry,
                cacheStatus = cacheHit ? $"HIT ({summary.CachedAtUtc})" : $"MISS -> Cached ({summary.CachedAtUtc})",
                sessionData = new
                {
                    role = HttpContext.Session.GetString("ActivePortalRole") ?? (User.IsInRole("Admin") ? "Admin" : "Viewer"),
                    loginTime = HttpContext.Session.GetString("SessionLoginTime") ?? "Active",
                    scansThisSession = HttpContext.Session.GetInt32("SessionScansCount") ?? 0,
                    lastScannedFile = HttpContext.Session.GetString("LastScannedFile") ?? "None"
                }
            });
        }

        private class CachedDashboardSummary
        {
            public long TotalLines { get; set; }
            public int ActiveThreats { get; set; }
            public double AvgThroughput { get; set; }
            public List<ThreatBreakdownDto> Breakdown { get; set; } = new();
            public List<LogBatch> Batches { get; set; } = new();
            public List<BlockedIp> BlockedIps { get; set; } = new();
            public List<WorkerTelemetryLog> Telemetry { get; set; } = new();
            public string CachedAtUtc { get; set; } = string.Empty;
        }
    }
}
