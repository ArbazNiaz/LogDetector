using Dapper;
using Microsoft.Extensions.Caching.Memory;

namespace LogDetector.Repositories;

public interface IThreatRepository : IRepository<Threat>
{
    Task<ThreatPage> SearchAsync(int projectId, Filters query);
    IAsyncEnumerable<Threat> Export(int projectId, Filters query);
    Task<bool> SetResolvedAsync(int projectId, int id, bool resolved);
    Task<Overview> OverviewAsync(int projectId, int hours);
}

public class ThreatRepository(AppDb db, IMemoryCache cache) : Repository<Threat>(db), IThreatRepository
{
    private IQueryable<Threat> Filter(int projectId, Filters q)
    {
        var rows = db.Threats.AsNoTracking().Where(t => t.ProjectId == projectId);
        if (q.FileId != null) rows = rows.Where(t => t.FileId == q.FileId);
        if (q.Start != null) rows = rows.Where(t => t.Detected >= q.Start);
        if (q.End != null) rows = rows.Where(t => t.Detected < q.End);
        if (q.Ip != null) rows = rows.Where(t => t.Ip == q.Ip);
        if (q.Severity != null) rows = rows.Where(t => t.Severity == q.Severity);
        if (q.Category != null) rows = rows.Where(t => t.Category == q.Category);
        if (q.State == "Open" || q.Queue) rows = rows.Where(t => !t.Resolved);
        else if (q.State == "Resolved") rows = rows.Where(t => t.Resolved);
        else if (q.State == "Blocked")
            rows = rows.Where(t => db.Blocks.Any(b => b.ProjectId == projectId && b.Ip == t.Ip));
        if (!string.IsNullOrWhiteSpace(q.Search))
        {
            var text = q.Search.Trim().ToLowerInvariant();
            rows = rows.Where(t => t.Ip.Contains(text) || t.Path.ToLower().Contains(text)
                || t.Category.ToLower().Contains(text) || t.Method.ToLower().Contains(text));
        }
        return q.Sort switch
        {
            "severity" => rows.OrderBy(t => t.Severity).ThenByDescending(t => t.Detected).ThenByDescending(t => t.Id),
            "oldest" => rows.OrderBy(t => t.Detected).ThenBy(t => t.Id),
            _ => rows.OrderByDescending(t => t.Detected).ThenByDescending(t => t.Id)
        };
    }

    public async Task<ThreatPage> SearchAsync(int projectId, Filters query)
    {
        var rows = Filter(projectId, query);
        int count = await rows.CountAsync();
        int size = query.Queue ? 6 : 20;
        int pages = Math.Max(1, (int)Math.Ceiling((double)count / size));
        int page = Math.Clamp(query.Page, 1, pages);
        var items = await rows.Skip((page - 1) * size).Take(size).ToListAsync();
        var ips = items.Select(t => t.Ip).Distinct().ToList();
        var blocked = await db.Blocks.Where(b => b.ProjectId == projectId && ips.Contains(b.Ip))
            .Select(b => b.Ip).ToListAsync();
        return new ThreatPage(items, count, page, pages, query.Queue, blocked.ToHashSet());
    }

    public IAsyncEnumerable<Threat> Export(int projectId, Filters query) =>
        Filter(projectId, query).AsAsyncEnumerable();

    public async Task<bool> SetResolvedAsync(int projectId, int id, bool resolved) =>
        await db.Threats.Where(t => t.ProjectId == projectId && t.Id == id)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.Resolved, resolved)) == 1;

    public async Task<Overview> OverviewAsync(int projectId, int hours)
    {
        // Each cache entry belongs to one project. Authorization is checked before this method.
        var summaries = cache.GetOrCreate(("overview", projectId), entry =>
        {
            entry.AbsoluteExpirationRelativeToNow = TimeSpan.FromSeconds(30);
            return new System.Collections.Concurrent.ConcurrentDictionary<int, Overview>();
        })!;
        if (hours is not (1 or 24 or 168)) hours = 0;
        if (summaries.TryGetValue(hours, out var result)) return result;

        var minutes = from t in db.Traffic join f in db.Files on t.FileId equals f.Id
                      where f.ProjectId == projectId select (long?)t.Minute;
        long? latest = await minutes.MaxAsync();
        if (latest == null) return new Overview([], [], 0, null);
        // Anchor ranges to the imported log, including historical files.
        long end = latest.Value + 60000;
        long first = hours == 0 ? await minutes.MinAsync() ?? latest.Value : end - hours * 3600000L;
        // Use whole minutes and exact bounds for all selectable windows.
        int slots = hours == 1 ? 20 : 24;
        long width = (long)Math.Ceiling((end - first) / (60000.0 * slots)) * 60000;
        long start = end - slots * width;
        var args = new { projectId, start, end, width };
        var connection = db.Database.GetDbConnection();
        var traffic = await connection.QueryAsync<Bucket>("""
            SELECT (t.[Minute]-@start)/@width AS Slot, SUM(CAST(t.Requests AS bigint)) AS Total
            FROM [Traffic] t JOIN [Files] f ON f.Id=t.FileId
            WHERE f.ProjectId=@projectId AND t.[Minute]>=@start AND t.[Minute]<@end
            GROUP BY (t.[Minute]-@start)/@width
            """, args);
        var alerts = await connection.QueryAsync<Bucket>("""
            SELECT (Detected-@start)/@width AS Slot, COUNT(*) AS Total
            FROM [Threats] WHERE ProjectId=@projectId AND Detected>=@start AND Detected<@end
            GROUP BY (Detected-@start)/@width
            """, args);
        var points = Enumerable.Range(0, slots).Select(i =>
            new Interval(start + i * width, Math.Min(end, start + (i+1) * width),
                traffic.FirstOrDefault(x => x.Slot == i)?.Total ?? 0,
                alerts.FirstOrDefault(x => x.Slot == i)?.Total ?? 0)).ToList();

        var open = db.Threats.Where(t => t.ProjectId == projectId && !t.Resolved
            && t.Detected >= start && t.Detected < end);
        var categories = await open.GroupBy(t => t.Category).OrderByDescending(g => g.Count())
            .Select(g => new Breakdown(g.Key, g.Count())).ToListAsync();
        result = new Overview(points, categories, await open.CountAsync(t => t.Severity == "High"), latest);
        summaries[hours] = result;
        return result;
    }
}
