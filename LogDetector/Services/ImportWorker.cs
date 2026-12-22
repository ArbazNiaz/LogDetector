using System.Diagnostics;
using System.Threading.Channels;
using Dapper;
using Microsoft.EntityFrameworkCore.Storage;

namespace LogDetector.Services;

public record Import(int ProjectId, int FileId, string Path);
public sealed class ImportQueue
{
    private readonly Channel<Import> jobs = Channel.CreateBounded<Import>(8);
    public bool TryAdd(Import import) => jobs.Writer.TryWrite(import);
    public IAsyncEnumerable<Import> Read(CancellationToken token) => jobs.Reader.ReadAllAsync(token);
}

public sealed class ImportWorker(ImportQueue queue, IServiceScopeFactory scopes,
                                 ILogger<ImportWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken token)
    {
        await foreach (var job in queue.Read(token))
        {
            try
            {
                using var scope = scopes.CreateScope();
                await Process(job, scope.ServiceProvider.GetRequiredService<AppDb>(),
                    scope.ServiceProvider.GetRequiredService<ProjectEvents>(), token);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { break; }
            catch (Exception error)
            {
                logger.LogError(error, "Import {Id} failed", job.FileId);
                try
                {
                    using var scope = scopes.CreateScope();
                    var db = scope.ServiceProvider.GetRequiredService<AppDb>();
                    int changed = await db.Files.Where(x => x.ProjectId == job.ProjectId && x.Id == job.FileId)
                        .ExecuteUpdateAsync(s => s.SetProperty(x => x.Status, "Failed"), token);
                    if (changed > 0)
                        await scope.ServiceProvider.GetRequiredService<ProjectEvents>()
                            .Publish(job.ProjectId, "Import failed. Check the file and try again.");
                }
                catch (Exception ex) { logger.LogError(ex, "Could not update file status"); }
            }
            finally
            {
                try { File.Delete(job.Path); }
                catch (IOException ex) { logger.LogWarning(ex, "Could not remove import scratch file"); }
            }
        }
    }

    private static async Task Process(Import job, AppDb db, ProjectEvents events, CancellationToken token)
    {
        var file = await db.Files.SingleOrDefaultAsync(x => x.Id == job.FileId && x.ProjectId == job.ProjectId, token);
        if (file == null) return;
        var watch = Stopwatch.StartNew();
        file.Status = "Processing";
        await db.SaveChangesAsync(token);
        var reader = new AccessLog();
        var minutes = new Dictionary<long, int>();
        var feed = new Queue<FeedEntry>();
        var findings = new List<Threat>();
        using var input = File.OpenText(job.Path);
        while (await input.ReadLineAsync(token) is string line)
        {
            var entry = reader.Parse(line, file.Id, out var category);
            if (entry == null) file.Skipped++;
            else
            {
                file.Requests++;
                long minute = (long)Math.Floor(entry.Detected / 60000.0) * 60000;
                minutes[minute] = minutes.GetValueOrDefault(minute) + 1;
                feed.Enqueue(entry);
                if (feed.Count > 100) feed.Dequeue();
                if (category != null)
                    findings.Add(new Threat
                    {
                        FileId = file.Id, ProjectId = file.ProjectId, Detected = entry.Detected,
                        Method = entry.Method, Path = entry.Path, Ip = entry.Ip, Category = category,
                        Severity = category == "Repeated login failures" ? "Medium" : "High"
                    });
            }

            if ((file.Requests + file.Skipped) % 1000 != 0) continue;
            int progress = (int)(90 * input.BaseStream.Position / input.BaseStream.Length);
            if (progress < file.Progress + 5) continue;
            file.Progress = progress;
            await db.SaveChangesAsync(token);
            await events.Send(file.ProjectId, "Progress", new { file.Id, file.Progress });
        }

        // Commit the analyzed rows and completion status together.
        await using var transaction = await db.Database.BeginTransactionAsync(token);
        var connection = db.Database.GetDbConnection();
        var tx = transaction.GetDbTransaction();
        await connection.ExecuteAsync("""
            INSERT INTO [Threats] (ProjectId,FileId,Detected,Ip,Method,[Path],Category,Severity,Resolved)
            VALUES (@ProjectId,@FileId,@Detected,@Ip,@Method,@Path,@Category,@Severity,@Resolved)
            """, findings, tx);
        await connection.ExecuteAsync("""
            INSERT INTO [Traffic] (FileId,[Minute],Requests) VALUES (@FileId,@Minute,@Requests)
            """, minutes.Select(x => new { FileId = file.Id, Minute = x.Key, Requests = x.Value }), tx);
        await connection.ExecuteAsync("""
            INSERT INTO [Feed] (FileId,Detected,Ip,Method,[Path],StatusCode)
            VALUES (@FileId,@Detected,@Ip,@Method,@Path,@StatusCode)
            """, feed, tx);
        file.Detections = findings.Count;
        file.Progress = 100;
        file.DurationMs = Math.Max(1, watch.ElapsedMilliseconds);
        file.Status = file.Requests > 0 ? "Complete" : "No valid lines";
        await db.SaveChangesAsync(token);
        await transaction.CommitAsync(token);
        await events.Publish(file.ProjectId, $"{file.Name} · {file.Status} · {file.Detections} detections · {file.Skipped} skipped");
    }
}
