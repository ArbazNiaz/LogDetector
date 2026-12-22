namespace LogDetector.Controllers;

public class HomeController : Controller
{
    public IActionResult Index() => User.Identity?.IsAuthenticated == true
        ? RedirectToAction("Index", "Projects") : View();

    [IgnoreAntiforgeryToken]
    public IActionResult Error() => Problem("Something went wrong. Please retry or check the application log.");
}
