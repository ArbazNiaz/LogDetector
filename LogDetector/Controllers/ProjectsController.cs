using Microsoft.AspNetCore.Identity;
using System.Security.Claims;

namespace LogDetector.Controllers;

[Authorize, ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public class ProjectsController(IProjectRepository projects, UserManager<ApplicationUser> users,
                                ProjectEvents events) : Controller
{
    private string UserId => User.FindFirstValue(ClaimTypes.NameIdentifier)!;
    private Task<ProjectInfo?> Access(int id) => projects.AccessAsync(id, UserId);

    public async Task<IActionResult> Index() => View(await projects.ListAsync(UserId));

    [HttpPost]
    public async Task<IActionResult> Create(string? name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Trim().Length > 80)
        {
            TempData["Message"] = "Enter a project name with 1–80 characters.";
            return RedirectToAction(nameof(Index));
        }
        int id = await projects.CreateAsync(name.Trim(), UserId);
        return Redirect($"/p/{id}/Index");
    }

    public async Task<IActionResult> Manage(int id)
    {
        var project = await Access(id);
        if (project?.Role != ProjectRole.Admin) return StatusCode(403);
        ViewData["Project"] = project;
        return View(new ProjectPage(project, await projects.MembersAsync(id)));
    }

    private IActionResult Feedback(int id, string message)
    {
        TempData["Message"] = message;
        return RedirectToAction(nameof(Manage), new { id });
    }

    [HttpPost]
    public async Task<IActionResult> Grant(int id, string? email, ProjectRole role)
    {
        if ((await Access(id))?.Role != ProjectRole.Admin) return StatusCode(403);
        if (string.IsNullOrWhiteSpace(email) || role is not (ProjectRole.Moderator or ProjectRole.Viewer))
            return BadRequest();
        var user = await users.FindByEmailAsync(email.Trim());
        if (user == null) return Feedback(id, "That email needs a registered account first.");
        if (user.Id == UserId) return Feedback(id, "The project owner keeps admin access.");
        await projects.ChangeAsync(id, user.Id, role);
        await events.AccessChanged([user.Id], id);
        return Feedback(id, $"Saved {role} access for {user.Email}.");
    }

    [HttpPost]
    public async Task<IActionResult> Revoke(int id, string userId)
    {
        if ((await Access(id))?.Role != ProjectRole.Admin) return StatusCode(403);
        if (userId == UserId || string.IsNullOrEmpty(userId)) return BadRequest();
        await projects.ChangeAsync(id, userId, null);
        await events.AccessChanged([userId], id);
        return Feedback(id, "Project access removed.");
    }

    [HttpPost]
    public async Task<IActionResult> Rename(int id, string? name)
    {
        if ((await Access(id))?.Role != ProjectRole.Admin) return StatusCode(403);
        if (string.IsNullOrWhiteSpace(name) || name.Trim().Length > 80)
            return Feedback(id, "Choose a project name with 1–80 characters.");
        await projects.RenameAsync(id, name.Trim());
        await events.Publish(id, "The project was renamed.");
        return Feedback(id, "Project name saved.");
    }

    [HttpPost]
    public async Task<IActionResult> Delete(int id, string? confirm)
    {
        var project = await Access(id);
        if (project?.Role != ProjectRole.Admin) return StatusCode(403);
        if (project.Name != confirm) return Feedback(id, "Enter the exact project name to delete it.");
        var recipients = await events.Recipients(id);
        await projects.DeleteAsync(id);
        HttpContext.Session.Remove("ActiveProject");
        await events.AccessChanged(recipients, id);
        return RedirectToAction(nameof(Index));
    }
}
