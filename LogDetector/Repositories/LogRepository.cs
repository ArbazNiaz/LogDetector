using Dapper;

namespace LogDetector.Repositories;

public interface ILogRepository : IRepository<LogFile>
{
    Task<IEnumerable<LogFile>> ListAsync(int projectId);
    Task<List<FeedEntry>> FeedAsync(int projectId);
    Task<List<Notice>> NoticesAsync(int projectId);
}

public class LogRepository(AppDb db) : Repository<LogFile>(db), ILogRepository
{
    public Task<IEnumerable<LogFile>> ListAsync(int projectId) =>
        db.Database.GetDbConnection().QueryAsync<LogFile>(
            "SELECT * FROM [Files] WHERE ProjectId=@projectId ORDER BY Id DESC", new { projectId });

    public Task<List<FeedEntry>> FeedAsync(int projectId) =>
        (from row in db.Feed join file in db.Files on row.FileId equals file.Id
         where file.ProjectId == projectId orderby row.Id descending select row)
        .AsNoTracking().Take(100).ToListAsync();

    public Task<List<Notice>> NoticesAsync(int projectId) => db.Notices.AsNoTracking()
        .Where(x => x.ProjectId == projectId).OrderByDescending(x => x.Id).Take(25).ToListAsync();
}
