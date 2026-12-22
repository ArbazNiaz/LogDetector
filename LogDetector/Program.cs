global using LogDetector.Models;
global using LogDetector.Data;
global using LogDetector.Repositories;
global using LogDetector.Services;
global using Microsoft.AspNetCore.Authorization;
global using Microsoft.AspNetCore.Mvc;
global using Microsoft.EntityFrameworkCore;
using LogDetector.Hubs;
using Microsoft.AspNetCore.Identity;

var builder = WebApplication.CreateBuilder(args);
var services = builder.Services;
var provider = builder.Configuration["DatabaseProvider"] ?? "SqlServer";
var connection = builder.Configuration.GetConnectionString(provider)
    ?? throw new InvalidOperationException($"Missing connection string for {provider}.");
services.AddDbContext<AppDb>(options =>
{
    if (provider == "Sqlite") options.UseSqlite(connection);
    else if (provider == "SqlServer") options.UseSqlServer(connection);
    else throw new InvalidOperationException("Choose Sqlite or SqlServer.");
});

services.AddIdentity<ApplicationUser, IdentityRole>(options =>
{
    options.User.RequireUniqueEmail = true;
    options.Password.RequiredLength = 8;
    options.Password.RequireNonAlphanumeric = false;
    options.Lockout.MaxFailedAccessAttempts = 5;
}).AddEntityFrameworkStores<AppDb>().AddDefaultTokenProviders();
services.ConfigureApplicationCookie(options =>
{
    options.LoginPath = "/Account/Login";
    options.AccessDeniedPath = "/Account/Denied";
    options.Events.OnRedirectToLogin = context =>
    {
        if (context.Request.Headers["X-Requested-With"] == "XMLHttpRequest")
            context.Response.StatusCode = 401;
        else context.Response.Redirect(context.RedirectUri);
        return Task.CompletedTask;
    };
});
services.AddControllersWithViews(options =>
    options.Filters.Add(new AutoValidateAntiforgeryTokenAttribute()));
services.AddAntiforgery(o => o.HeaderName = "X-CSRF-TOKEN");
services.AddDistributedMemoryCache();
services.AddMemoryCache();
services.AddSession(o =>
{
    o.Cookie.HttpOnly = true;
    o.Cookie.IsEssential = true;
    o.IdleTimeout = TimeSpan.FromMinutes(30);
});
services.AddSignalR();
services.AddScoped(typeof(IRepository<>), typeof(Repository<>));
services.AddScoped<IProjectRepository, ProjectRepository>();
services.AddScoped<ILogRepository, LogRepository>();
services.AddScoped<IThreatRepository, ThreatRepository>();
services.AddScoped<IBlockRepository, BlockRepository>();
services.AddScoped<ProjectEvents>();
services.AddSingleton<ImportQueue>();
services.AddHostedService<ImportWorker>();

var app = builder.Build();
using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AppDb>();
    await db.Database.EnsureCreatedAsync();
    await db.Files.Where(f => f.Status == "Queued" || f.Status == "Processing")
        .ExecuteUpdateAsync(s => s.SetProperty(f => f.Status, "Interrupted"));
}
app.UseExceptionHandler("/Home/Error");
app.UseStaticFiles();
app.UseRouting();
app.UseSession();
app.UseAuthentication();
app.UseAuthorization();
app.MapHub<NotificationHub>("/notificationHub");
app.MapControllerRoute("default", "{controller=Home}/{action=Index}/{id?}");
app.Run();
