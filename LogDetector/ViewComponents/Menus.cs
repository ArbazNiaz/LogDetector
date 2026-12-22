using System.Security.Claims;
using Microsoft.AspNetCore.Identity;

namespace LogDetector.ViewComponents;

public class ProjectMenuViewComponent(IProjectRepository projects) : ViewComponent
{
    public async Task<IViewComponentResult> InvokeAsync() =>
        View(await projects.ListAsync(HttpContext.User.FindFirstValue(ClaimTypes.NameIdentifier)!));
}

public class UserMenuViewComponent(UserManager<ApplicationUser> users) : ViewComponent
{
    public async Task<IViewComponentResult> InvokeAsync() =>
        View(await users.GetUserAsync(HttpContext.User));
}
