using LogDetector.Models;
using LogDetector.Repositories;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Memory;

namespace LogDetector.ViewComponents
{
    public class SecuritySummaryViewComponent : ViewComponent
    {
        private readonly IRepository<LogBatch> _genericBatchRepo;
        private readonly IRepository<ThreatLog> _genericThreatRepo;
        private readonly IRepository<BlockedIp> _genericBlockedIpRepo;
        private readonly IMemoryCache _cache;

        public SecuritySummaryViewComponent(
            IRepository<LogBatch> genericBatchRepo,
            IRepository<ThreatLog> genericThreatRepo,
            IRepository<BlockedIp> genericBlockedIpRepo,
            IMemoryCache cache)
        {
            _genericBatchRepo = genericBatchRepo;
            _genericThreatRepo = genericThreatRepo;
            _genericBlockedIpRepo = genericBlockedIpRepo;
            _cache = cache;
        }

        public async Task<IViewComponentResult> InvokeAsync()
        {
            const string cacheKey = "ViewComponentSummaryCache";
            string cacheSource = "In-Memory Cache";

            if (!_cache.TryGetValue(cacheKey, out (int batches, int threats, int blocked) counts))
            {
                counts = (
                    await _genericBatchRepo.CountAsync(),
                    await _genericThreatRepo.CountAsync(),
                    await _genericBlockedIpRepo.CountAsync()
                );

                _cache.Set(cacheKey, counts, new MemoryCacheEntryOptions
                {
                    SlidingExpiration = TimeSpan.FromMinutes(2),
                    AbsoluteExpirationRelativeToNow = TimeSpan.FromMinutes(5)
                });
                cacheSource = "Generic Repository<T>";
            }

            var sessionRole = HttpContext.Session.GetString("ActivePortalRole")
                ?? (User.IsInRole("Admin") ? "Admin" : "Viewer");
            var sessionScans = HttpContext.Session.GetInt32("SessionScansCount") ?? 0;

            var model = new SecuritySummaryViewModel
            {
                TotalBatches = counts.batches,
                TotalThreatRecords = counts.threats,
                TotalBlockedIps = counts.blocked,
                SessionRole = sessionRole,
                SessionScans = sessionScans,
                CacheSource = cacheSource
            };

            return View(model);
        }
    }
}
