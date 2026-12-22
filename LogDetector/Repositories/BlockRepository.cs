using Dapper;

namespace LogDetector.Repositories;

public interface IBlockRepository : IRepository<BlockedIp>
{
    Task<IEnumerable<BlockedIp>> ListAsync(int projectId);
    Task<bool> ExistsAsync(int projectId, string ip);
}

public class BlockRepository(AppDb db) : Repository<BlockedIp>(db), IBlockRepository
{
    public Task<IEnumerable<BlockedIp>> ListAsync(int projectId) =>
        db.Database.GetDbConnection().QueryAsync<BlockedIp>(
            "SELECT * FROM [Blocks] WHERE ProjectId=@projectId ORDER BY Id DESC", new { projectId });

    public Task<bool> ExistsAsync(int projectId, string ip) =>
        db.Blocks.AnyAsync(b => b.ProjectId == projectId && b.Ip == ip);
}
