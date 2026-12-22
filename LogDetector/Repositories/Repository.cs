namespace LogDetector.Repositories;

// All item lookups require a project, even when an item ID is known.
public interface IRepository<T> where T : class, IProjectItem
{
    Task<T?> FindAsync(int projectId, int id);
    Task AddAsync(T item);
    Task<bool> DeleteAsync(int projectId, int id);
}

public class Repository<T>(AppDb context) : IRepository<T> where T : class, IProjectItem
{
    protected AppDb db { get; } = context;
    public Task<T?> FindAsync(int projectId, int id) => db.Set<T>()
        .SingleOrDefaultAsync(x => x.Id == id && x.ProjectId == projectId);

    public async Task AddAsync(T item)
    {
        db.Set<T>().Add(item);
        await db.SaveChangesAsync();
    }

    public async Task<bool> DeleteAsync(int projectId, int id) =>
        await db.Set<T>().Where(x => x.ProjectId == projectId && x.Id == id).ExecuteDeleteAsync() == 1;
}
