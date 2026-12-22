namespace LogDetector.Repositories;

public interface IProjectRepository
{
    Task<List<ProjectInfo>> ListAsync(string userId);
    Task<ProjectInfo?> AccessAsync(int projectId, string userId);
    Task<int> CreateAsync(string name, string userId);
    Task<List<TeamMember>> MembersAsync(int projectId);
    Task ChangeAsync(int projectId, string userId, ProjectRole? role);
    Task RenameAsync(int projectId, string name);
    Task DeleteAsync(int projectId);
}

public class ProjectRepository(AppDb db) : IProjectRepository
{
    private IQueryable<ProjectInfo> Mine(string userId, int? project = null) =>
        from p in db.Projects join m in db.Members on p.Id equals m.ProjectId
        where m.UserId == userId && (project == null || p.Id == project) orderby p.Name
        select new ProjectInfo(p.Id, p.Name, m.Role);

    public Task<List<ProjectInfo>> ListAsync(string userId) => Mine(userId).ToListAsync();
    public Task<ProjectInfo?> AccessAsync(int projectId, string userId) =>
        Mine(userId, projectId).SingleOrDefaultAsync();

    public async Task<int> CreateAsync(string name, string userId)
    {
        await using var transaction = await db.Database.BeginTransactionAsync();
        var project = new Project { Name = name, Created = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() };
        db.Projects.Add(project);
        await db.SaveChangesAsync();
        await ChangeAsync(project.Id, userId, ProjectRole.Admin);
        await transaction.CommitAsync();
        return project.Id;
    }

    public Task<List<TeamMember>> MembersAsync(int projectId) =>
        (from m in db.Members join u in db.Users on m.UserId equals u.Id
         where m.ProjectId == projectId orderby m.Role descending, u.Email
         select new TeamMember(u.Id, u.FirstName + " " + u.LastName, u.Email!, m.Role)).ToListAsync();

    public async Task ChangeAsync(int projectId, string userId, ProjectRole? role)
    {
        var member = await db.Members.FindAsync(projectId, userId);
        if (member?.Role == ProjectRole.Admin) throw new InvalidOperationException("Owner cannot be changed.");
        if (role == null && member != null) db.Members.Remove(member);
        else if (role != null && member != null) member.Role = role.Value;
        else if (role != null)
            db.Members.Add(new Membership { ProjectId = projectId, UserId = userId, Role = role.Value });
        await db.SaveChangesAsync();
    }

    public async Task RenameAsync(int projectId, string name) =>
        await db.Projects.Where(p => p.Id == projectId).ExecuteUpdateAsync(s => s.SetProperty(p => p.Name, name));
    public async Task DeleteAsync(int projectId) =>
        await db.Projects.Where(p => p.Id == projectId).ExecuteDeleteAsync();
}
