namespace LogDetector.Models;

public class Filters
{
    public string? Search { get; set; }
    public string? Severity { get; set; }
    public string? Category { get; set; }
    public string? State { get; set; }
    public string? Ip { get; set; }
    public int? FileId { get; set; }
    public long? Start { get; set; }
    public long? End { get; set; }
    public string? Sort { get; set; }
    public int Page { get; set; } = 1;
    public bool Queue { get; set; }
}

public record ThreatPage(List<Threat> Rows, int Count, int Page, int Pages, bool Queue, HashSet<string> Blocked);
public record Detail(Threat Threat, LogFile File, bool Blocked);
public record Breakdown(string Category, int Count);
public record Interval(long Start, long End, long Requests, long Detections);
public record Overview(List<Interval> Points, List<Breakdown> Categories, int High, long? Latest);

public class Bucket
{
    public int Slot { get; set; }
    public long Total { get; set; }
}
