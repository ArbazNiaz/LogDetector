using Microsoft.AspNetCore.Identity.EntityFrameworkCore;

namespace LogDetector.Data;

public class AppDb(DbContextOptions<AppDb> options) : IdentityDbContext<ApplicationUser>(options)
{
    public DbSet<Project> Projects => Set<Project>();
    public DbSet<Membership> Members => Set<Membership>();
    public DbSet<LogFile> Files => Set<LogFile>();
    public DbSet<Threat> Threats => Set<Threat>();
    public DbSet<BlockedIp> Blocks => Set<BlockedIp>();
    public DbSet<Traffic> Traffic => Set<Traffic>();
    public DbSet<FeedEntry> Feed => Set<FeedEntry>();
    public DbSet<Notice> Notices => Set<Notice>();

    protected override void OnModelCreating(ModelBuilder b)
    {
        base.OnModelCreating(b);
        b.Entity<Membership>().HasKey(m => new { m.ProjectId, m.UserId });
        b.Entity<Membership>().HasOne<Project>().WithMany().HasForeignKey(x => x.ProjectId);
        b.Entity<Membership>().HasOne<ApplicationUser>().WithMany().HasForeignKey(x => x.UserId);
        b.Entity<LogFile>().HasOne<Project>().WithMany().HasForeignKey(x => x.ProjectId);
        b.Entity<BlockedIp>().HasOne<Project>().WithMany().HasForeignKey(x => x.ProjectId);
        b.Entity<Notice>().HasOne<Project>().WithMany().HasForeignKey(x => x.ProjectId);
        b.Entity<BlockedIp>().HasIndex(x => new { x.ProjectId, x.Ip }).IsUnique();
        b.Entity<Threat>().HasIndex(x => new { x.ProjectId, x.Detected });
        b.Entity<Threat>().HasOne<LogFile>().WithMany()
            .HasForeignKey(x => new { x.ProjectId, x.FileId })
            .HasPrincipalKey(x => new { x.ProjectId, x.Id });
        b.Entity<Traffic>().HasKey(x => new { x.FileId, x.Minute });
        b.Entity<Traffic>().HasOne<LogFile>().WithMany().HasForeignKey(x => x.FileId);
        b.Entity<FeedEntry>().HasOne<LogFile>().WithMany().HasForeignKey(x => x.FileId);
    }
}
