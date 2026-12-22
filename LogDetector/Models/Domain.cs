using System.ComponentModel.DataAnnotations;

namespace LogDetector.Models;

public enum ProjectRole { Viewer = 1, Moderator = 2, Admin = 3 }

public class Project
{
    public int Id { get; set; }
    [MaxLength(80)] public string Name { get; set; } = "";
    public long Created { get; set; }
}

public class Membership
{
    public int ProjectId { get; set; }
    public string UserId { get; set; } = "";
    public ProjectRole Role { get; set; }
}

public interface IProjectItem
{
    int Id { get; set; }
    int ProjectId { get; set; }
}

public class LogFile : IProjectItem
{
    public int Id { get; set; }
    public int ProjectId { get; set; }
    public string Name { get; set; } = "";
    public string UploadedBy { get; set; } = "";
    public long Uploaded { get; set; }
    public string Status { get; set; } = "Queued";
    public int Progress { get; set; }
    public int Requests { get; set; }
    public int Skipped { get; set; }
    public int Detections { get; set; }
    public long DurationMs { get; set; }
}

public class Threat : IProjectItem
{
    public int Id { get; set; }
    public int ProjectId { get; set; }
    public int FileId { get; set; }
    public long Detected { get; set; }
    [MaxLength(45)] public string Ip { get; set; } = "";
    public string Method { get; set; } = "";
    public string Path { get; set; } = "";
    public string Category { get; set; } = "";
    public string Severity { get; set; } = "";
    public bool Resolved { get; set; }
}

public class BlockedIp : IProjectItem
{
    public int Id { get; set; }
    public int ProjectId { get; set; }
    [MaxLength(45)] public string Ip { get; set; } = "";
    public string Reason { get; set; } = "";
    public long Created { get; set; }
}

public class Traffic
{
    public int FileId { get; set; }
    public long Minute { get; set; }
    public int Requests { get; set; }
}

public class FeedEntry
{
    public int Id { get; set; }
    public int FileId { get; set; }
    public long Detected { get; set; }
    public string Ip { get; set; } = "";
    public string Method { get; set; } = "";
    public string Path { get; set; } = "";
    public int StatusCode { get; set; }
}

public class Notice : IProjectItem
{
    public int Id { get; set; }
    public int ProjectId { get; set; }
    public long Created { get; set; }
    public string Message { get; set; } = "";
}

public record ProjectInfo(int Id, string Name, ProjectRole Role);
public record TeamMember(string UserId, string Name, string Email, ProjectRole Role);
public record ProjectPage(ProjectInfo Project, List<TeamMember> Members);
