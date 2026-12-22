using Microsoft.AspNetCore.Identity;

namespace LogDetector.Controllers;

public class AccountController(UserManager<ApplicationUser> users, SignInManager<ApplicationUser> login) : Controller
{
    [HttpGet] public IActionResult Register() => View();
    [HttpGet] public IActionResult Login() => View();

    [HttpPost]
    public async Task<IActionResult> Register(RegisterInput input)
    {
        if (!ModelState.IsValid) return View(input);
        var user = new ApplicationUser
        {
            FirstName = input.FirstName.Trim(), LastName = input.LastName.Trim(),
            UserName = input.Email.Trim(), Email = input.Email.Trim()
        };
        var result = await users.CreateAsync(user, input.Password);
        if (result.Succeeded)
        {
            HttpContext.Session.Clear();
            await login.SignInAsync(user, false);
            return RedirectToAction("Index", "Projects");
        }
        foreach (var error in result.Errors) ModelState.AddModelError("", error.Description);
        return View(input);
    }

    [HttpPost]
    public async Task<IActionResult> Login(LoginInput input, string? returnUrl)
    {
        if (!ModelState.IsValid) return View(input);
        var result = await login.PasswordSignInAsync(input.Email.Trim(), input.Password,
            input.RememberMe, lockoutOnFailure: true);
        if (result.Succeeded)
        {
            HttpContext.Session.Clear();
            if (Url.IsLocalUrl(returnUrl)) return LocalRedirect(returnUrl);
            return RedirectToAction("Index", "Projects");
        }
        ModelState.AddModelError("", result.IsLockedOut ? "Please try again in a few minutes." : "Invalid email or password.");
        return View(input);
    }

    [Authorize, HttpPost]
    public async Task<IActionResult> Logout()
    {
        await login.SignOutAsync();
        HttpContext.Session.Clear();
        return RedirectToAction("Index", "Home");
    }
}
