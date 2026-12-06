namespace LogDetector.Repositories
{
    public interface IRepository<T> where T : class
    {
        Task<IEnumerable<T>> GetAllAsync();
        Task<T?> GetByIdAsync(int id);
        Task<bool> DeleteByIdAsync(int id);
        Task<int> CountAsync();
    }
}
