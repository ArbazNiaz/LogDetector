using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;

namespace LogDetector.Services;

// One reader per file. Login failures are counted within the current import only.
public sealed class AccessLog
{
    private readonly Dictionary<string, Queue<long>> failures = new();
    private static readonly Regex Format = new(
        """^(?<ip>\S+) \S+ \S+ \[(?<date>[^]]+)\] "(?<verb>[A-Z]{1,16}) (?<url>[^"]+) HTTP/[0-9.]+" (?<status>\d{3})(?: |$)""",
        RegexOptions.NonBacktracking, TimeSpan.FromSeconds(1));

    public FeedEntry? Parse(string line, int fileId, out string? category)
    {
        category = null;
        if (line.Length > 16384) return null;
        var match = Format.Match(line);
        if (!match.Success || !IPAddress.TryParse(match.Groups["ip"].Value, out var ip)) return null;
        string date = match.Groups["date"].Value;
        if (date.Length != 26 || !DateTimeOffset.TryParseExact(date.Insert(24, ":"),
            "dd/MMM/yyyy:HH:mm:ss zzz", CultureInfo.InvariantCulture, DateTimeStyles.None, out var time))
            return null;
        string url = match.Groups["url"].Value;
        string path = url.Split('?', 2)[0];
        var entry = new FeedEntry
        {
            FileId = fileId, Detected = time.ToUnixTimeMilliseconds(), Ip = ip.ToString(),
            Method = match.Groups["verb"].Value, Path = path[..Math.Min(path.Length, 500)],
            StatusCode = int.Parse(match.Groups["status"].Value)
        };
        // Inspect the decoded request but do not store its query string.
        string text = WebUtility.UrlDecode(url).ToLowerInvariant();
        if (text.Contains("union select") || text.Contains("' or '1'='1") ||
            text.Contains("or 1=1") || text.Contains("drop table")) category = "SQL injection";
        else if (text.Contains("<script") || text.Contains("onerror=") ||
                 text.Contains("onload=") || text.Contains("<svg")) category = "Cross-site scripting";
        else if (text.Contains("../") || text.Contains(@"..\") ||
                 text.Contains("/etc/passwd") || text.Contains("win.ini")) category = "Path traversal";
        else if (entry.StatusCode is 401 or 403 && (text.Contains("/login") || text.Contains("/auth")))
        {
            if (!failures.TryGetValue(entry.Ip, out var times))
                failures[entry.Ip] = times = new Queue<long>();
            while (times.Count > 0 && (times.Peek() < entry.Detected - 300000 || times.Peek() > entry.Detected))
                times.Dequeue();
            times.Enqueue(entry.Detected);
            if (times.Count >= 3)
            {
                category = "Repeated login failures";
                times.Dequeue();
            }
        }
        return entry;
    }
}
