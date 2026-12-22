using Microsoft.AspNetCore.Mvc.Filters;
using System.Security.Claims;
using System.Net;
using System.Text;

namespace LogDetector.Controllers;

[Authorize, Route("p/{projectId:int}/[action]")]
[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public class WorkspaceController(IProjectRepository projects, ILogRepository files,
    IThreatRepository threats, IBlockRepository blocks, ProjectEvents events,
    ImportQueue imports, IWebHostEnvironment environment) : Controller
{
    private ProjectInfo project = null!;
    private int Id => project.Id;

    public override async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        // Trust the route and current database membership only, never a posted project or role.
        int id = int.Parse(RouteData.Values["projectId"]!.ToString()!);
        var member = await projects.AccessAsync(id, User.FindFirstValue(ClaimTypes.NameIdentifier)!);
        if (member == null || (HttpMethods.IsPost(Request.Method) && member.Role == ProjectRole.Viewer))
        {
            context.Result = StatusCode(403);
            return;
        }
        project = member;
        ViewData["Project"] = project;
        await next();
    }

    [HttpGet]
    public IActionResult Index(string tab = "overview")
    {
        HttpContext.Session.SetInt32("ActiveProject", Id);
        return View(model: tab);
    }

    [HttpGet] public async Task<IActionResult> Summary(int hours) => Json(await threats.OverviewAsync(Id, hours));
    [HttpGet] public async Task<IActionResult> Rows([FromQuery] Filters query) =>
        PartialView("_Rows", await threats.SearchAsync(Id, query));
    [HttpGet] public async Task<IActionResult> Files() => PartialView("_Files", await files.ListAsync(Id));
    [HttpGet] public async Task<IActionResult> Blocks() => PartialView("_Blocks", await blocks.ListAsync(Id));
    [HttpGet] public async Task<IActionResult> Feed() => PartialView("_Feed", await files.FeedAsync(Id));
    [HttpGet] public async Task<IActionResult> Notices() => Json(await files.NoticesAsync(Id));

    [HttpGet]
    public async Task<IActionResult> Detail(int id)
    {
        var item = await threats.FindAsync(Id, id);
        if (item == null) return NotFound();
        var file = await files.FindAsync(Id, item.FileId);
        if (file == null) return NotFound();
        return PartialView("_Detail", new Detail(item, file, await blocks.ExistsAsync(Id, item.Ip)));
    }

    [HttpPost]
    public async Task<IActionResult> Resolve(int id, bool? resolved)
    {
        if (resolved == null) return BadRequest();
        if (!await threats.SetResolvedAsync(Id, id, resolved.Value)) return NotFound();
        await events.Publish(Id, $"Finding #{id} " + (resolved.Value ? "resolved." : "reopened."));
        return Ok();
    }

    [HttpPost]
    public async Task<IActionResult> Block(string? ip, string? reason)
    {
        if (ip == null || ip.Contains('%') || (!ip.Contains(':') && ip.Split('.').Length != 4)
            || !IPAddress.TryParse(ip, out var address))
            return BadRequest("Enter a valid IPv4 or IPv6 address.");
        if (string.IsNullOrWhiteSpace(reason) || reason.Length > 200)
            return BadRequest("Provide a reason of up to 200 characters.");
        ip = address.ToString();
        if (await blocks.ExistsAsync(Id, ip)) return Conflict("This IP is already on the blocklist.");
        try
        {
            await blocks.AddAsync(new BlockedIp { ProjectId = Id, Ip = ip, Reason = reason.Trim(),
                Created = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() });
        }
        catch (DbUpdateException) { return Conflict("Could not add this IP. Refresh and try again."); }
        await events.Publish(Id, $"{ip} added to the project blocklist.");
        return Ok();
    }

    [HttpPost]
    public async Task<IActionResult> Unblock(int id)
    {
        var entry = await blocks.FindAsync(Id, id);
        if (entry == null || !await blocks.DeleteAsync(Id, id)) return NotFound();
        await events.Publish(Id, $"{entry.Ip} removed from the blocklist.");
        return Ok();
    }

    [HttpPost]
    public async Task<IActionResult> DeleteFile(int id)
    {
        if (project.Role != ProjectRole.Admin) return StatusCode(403);
        var file = await files.FindAsync(Id, id);
        if (file == null) return NotFound();
        if (file.Status is "Queued" or "Processing") return Conflict("Wait until the import finishes.");
        if (!await files.DeleteAsync(Id, id)) return NotFound();
        await events.Publish(Id, $"{file.Name} and its analysis were deleted.");
        return Ok();
    }

    [HttpPost, RequestSizeLimit(28_000_000)]
    public async Task<IActionResult> Upload(IFormFile? logFile, bool sample = false)
    {
        string name = sample ? "Sample access.log" : Path.GetFileName(logFile?.FileName) ?? "";
        if (!sample && (logFile == null || logFile.Length is 0 or > 26214400 || name.Length > 160 ||
            Path.GetExtension(name).ToLowerInvariant() is not (".log" or ".txt")))
            return BadRequest("Select a nonempty .log or .txt file up to 25 MiB.");
        string path = Path.GetTempFileName();
        bool queued = false;
        try
        {
            if (sample) System.IO.File.Copy(Path.Combine(environment.ContentRootPath, "Samples", "access.log"), path, true);
            else
            {
                await using var output = System.IO.File.Create(path);
                await logFile!.CopyToAsync(output, HttpContext.RequestAborted);
            }
            var file = new LogFile { ProjectId = Id, Name = name, UploadedBy = User.Identity!.Name!,
                Uploaded = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() };
            await files.AddAsync(file);
            queued = imports.TryAdd(new Import(Id, file.Id, path));
            if (!queued)
            {
                await files.DeleteAsync(Id, file.Id);
                return StatusCode(429, "The import queue is full. Try again shortly.");
            }
            return Accepted(new { file.Id });
        }
        finally { if (!queued) System.IO.File.Delete(path); }
    }

    private static string Cell(string value)
    {
        var text = value.Replace('\r',' ').Replace('\n',' ').Replace('\t',' ');
        if (text.TrimStart().FirstOrDefault() is '=' or '+' or '-' or '@') text = "'" + text;
        return "\"" + text.Replace("\"", "\"\"") + "\"";
    }

    [HttpGet]
    public async Task Export([FromQuery] Filters query, string kind = "findings", int hours = 0)
    {
        Response.ContentType = "text/csv; charset=utf-8";
        Response.Headers.ContentDisposition = $"attachment; filename=LogDetector-{Id}.csv";
        await using var csv = new StreamWriter(Response.Body, new UTF8Encoding(true), 8192, leaveOpen: true);
        if (kind is "activity" or "summary")
        {
            var analysis = await threats.OverviewAsync(Id, hours);
            if (kind == "activity")
            {
                await csv.WriteLineAsync("Start UTC,End UTC (exclusive),Requests,Detections");
                foreach (var p in analysis.Points)
                    await csv.WriteLineAsync($"{Utc(p.Start)},{Utc(p.End)},{p.Requests},{p.Detections}");
            }
            else
            {
                await csv.WriteLineAsync("Category,Open findings");
                foreach (var c in analysis.Categories) await csv.WriteLineAsync($"{Cell(c.Category)},{c.Count}");
            }
            return;
        }
        await csv.WriteLineAsync("ID,File ID,Time UTC,Severity,Category,IP,Method,Path,Status");
        await foreach (var t in threats.Export(Id, query).WithCancellation(HttpContext.RequestAborted))
            await csv.WriteLineAsync($"{t.Id},{t.FileId},{Utc(t.Detected)},{t.Severity},{Cell(t.Category)},{Cell(t.Ip)},{Cell(t.Method)},{Cell(t.Path)},{(t.Resolved ? "Resolved" : "Open")}");
    }

    private static string Utc(long timestamp) => DateTimeOffset.FromUnixTimeMilliseconds(timestamp).ToString("O");
}
