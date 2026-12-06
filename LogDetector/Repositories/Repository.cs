using Dapper;
using LogDetector.Data;

namespace LogDetector.Repositories
{
    public class Repository<T> : IRepository<T> where T : class
    {
        protected readonly ISqlConnectionFactory _connectionFactory;
        protected readonly string _tableName;

        public Repository(ISqlConnectionFactory connectionFactory)
        {
            _connectionFactory = connectionFactory;
            _tableName = ResolveTableName(typeof(T).Name);
        }

        private static string ResolveTableName(string entityName) => entityName switch
        {
            "LogBatch" => "LogBatches",
            "ThreatLog" => "ThreatLogs",
            "BlockedIp" => "BlockedIps",
            "WorkerTelemetryLog" => "WorkerTelemetryLogs",
            _ => entityName.EndsWith("s", StringComparison.OrdinalIgnoreCase)
                ? entityName
                : $"{entityName}s"
        };

        public async Task<IEnumerable<T>> GetAllAsync()
        {
            var sql = $"SELECT * FROM [{_tableName}] ORDER BY Id DESC;";
            using var connection = _connectionFactory.CreateConnection();
            return await connection.QueryAsync<T>(sql);
        }

        public async Task<T?> GetByIdAsync(int id)
        {
            var sql = $"SELECT * FROM [{_tableName}] WHERE Id = @Id;";
            using var connection = _connectionFactory.CreateConnection();
            return await connection.QueryFirstOrDefaultAsync<T>(sql, new { Id = id });
        }

        public async Task<bool> DeleteByIdAsync(int id)
        {
            var sql = $"DELETE FROM [{_tableName}] WHERE Id = @Id;";
            using var connection = _connectionFactory.CreateConnection();
            var rows = await connection.ExecuteAsync(sql, new { Id = id });
            return rows > 0;
        }

        public async Task<int> CountAsync()
        {
            var sql = $"SELECT COUNT(*) FROM [{_tableName}];";
            using var connection = _connectionFactory.CreateConnection();
            return await connection.ExecuteScalarAsync<int>(sql);
        }
    }
}
