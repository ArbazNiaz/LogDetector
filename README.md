# LogDetector | ASP.NET Core MVC

Analyze access logs for several websites from one account. Each project has its own files, dashboard, findings, blocklist, notifications and team.

![Security overview after running the sample](docs/Overview.png)

## Open in Visual Studio

1. Extract the archive. Use Visual Studio with .NET 10 support, the ASP.NET and web development workload, the .NET 10 SDK and SQL Server Express LocalDB installed.
2. Open **LogDetector.slnx** and let NuGet restore the packages. The project file is **LogDetector/LogDetector.csproj**.
3. Select the **LogDetector** run profile and press **F5**. The profile uses the built-in ASP.NET Core server. No IIS configuration is included.
4. Register an account. Create **Web 1**, then click **Scan sample log**. The file list should show nine requests, five detections and zero skipped lines. Click **Overview** to review them.
5. Click **All projects → New project** and create **Web 2**. Upload **LogDetector/Samples/Web2.log**. Expect 1,000 requests and one skipped line. Switch back to Web 1 to see that its counts did not change.

The sample log is an adaptation of the repository's original sample. The login rule now requires three failures. Sample scans write real records into the selected project. Delete them from **Log files** if needed.

### Database

The default connection in **LogDetector/appsettings.json** uses the same SQL Server LocalDB instance type as the original repository, with Windows integrated authentication. In Visual Studio, expand **SQL Server Object Explorer → (localdb)\MSSQLLocalDB → Databases → LogDetectorProjects**.

This is a fresh project-aware schema. The first launch creates it automatically through EF Core EnsureCreated. **Database/SqlServer.sql** is a generated reference copy. There is no need to run it or to run Update-Database. Existing accounts, permissions and logs from the old global schema are not migrated. Use a new database name if LogDetectorProjects already contains other tables. EnsureCreated does not upgrade an existing schema.

If LocalDB is unavailable, the separate SQLite option can be selected by setting DatabaseProvider to Sqlite in appsettings.json or by environment variable. It writes a separate LogDetector.db file. Changing providers does not transfer records.

### Alternative with the .NET CLI

From the extracted solution directory, run the following commands.

```sh
dotnet restore LogDetector.slnx
dotnet run --project LogDetector
```

The development profile opens http://localhost:5178. The front-end libraries and fonts are included. Only the initial NuGet restore needs package access.

## Demonstrate access control and notifications

Use a second browser profile or private window to register a teammate. In the first window open **Project access** for Web 1, enter the registered email, select **Moderator** and save. Assign the same teammate **Viewer** in Web 2. Refresh the teammate's project list to see new memberships. Use the selector to switch sites.

| Permission within one project | Viewer | Moderator | Admin |
| --- | --- | --- | --- |
| Review findings, inspect activity and export CSV | Yes | Yes | Yes |
| Upload a log or run a sample scan | — | Yes | Yes |
| Resolve or reopen a finding | — | Yes | Yes |
| Add or remove an IP from the blocklist | — | Yes | Yes |
| Delete a file and associated analysis | — | — | Yes |
| Grant, change or revoke access | — | — | Yes |
| Rename or permanently delete a project | — | — | Yes |

Every registered user can create a project and becomes its sole admin. Project roles are independent of each other. There is no global admin selector at registration. Membership goes to an existing account. The classroom version does not send invitation or email verification messages, so verify the account with your teammate before granting access.

Open Web 1 in both windows. Keep **Live monitor** open in one window and import a file in the other. SignalR updates the feed on completion. Open the bell to see recent updates. Resolve a finding, filter by **Resolved**, reopen it, then try adding and removing an address. Return to Web 2 to confirm the teammate has read-only access. Removing someone from Web 1 leaves Web 2 unchanged.

[Project settings screenshot](docs/Access.png) · [Mobile screenshot](docs/Mobile.png)

## How the code fits together

| Requirement | Where to look | Purpose |
| --- | --- | --- |
| C# MVC and Razor | Controllers, Models, Views | Request handling, typed view data and server-rendered partials |
| Custom Identity | Models/ApplicationUser.cs, Controllers/AccountController.cs, Program.cs | First and last name, unique email, password sign-in, failed sign-in lockout and logout |
| Project roles | Repositories/ProjectRepository.cs, Controllers/ProjectsController.cs and WorkspaceController.cs | Validate the signed-in user's membership and permissions for each request |
| Generic repository | Repositories/Repository.cs | IRepository&lt;T&gt; and Repository&lt;T&gt; implement shared add, lookup and project-scoped delete operations |
| Four repositories and dependency injection | Repositories, Program.cs | Project, Log, Threat and Block interfaces with scoped implementations |
| Dapper | Repositories/LogRepository.cs, BlockRepository.cs, ThreatRepository.cs and Services/ImportWorker.cs | Parameterized queries, time buckets and transactional inserts |
| EF Core | Data/AppDb.cs | Identity, relationships, integrity constraints, filtering and updates |
| AJAX | wwwroot/js/workspace.js | $.get loads rows and details, $.post updates findings and addresses, $.ajax uploads multipart files with progress |
| SignalR | Hubs/NotificationHub.cs, Services/ProjectEvents.cs | Send import progress, project updates and access changes to the appropriate accounts |
| Memory cache | ThreatRepository.OverviewAsync and ProjectEvents.Publish | Project-specific, time-limited dashboard summaries, invalidated after changes |
| Session | WorkspaceController.Index and Views/Projects/Index.cshtml | Remember the last opened project for the current session. Access always comes from the database |
| View components | ViewComponents/Menus.cs and Views/Shared/Components | Project switcher and signed-in user menu |
| Layout, partials and section | Views/Shared/_Layout.cshtml and Views/Workspace/Index.cshtml | Shared page shell and page-specific Scripts section |
| Background processing | Services/AccessLog.cs and Services/ImportWorker.cs | Parse logs outside the upload request and persist analysis atomically |

## Analysis and limits

- Use plain-text Common or Combined Apache/Nginx access logs with an IP, two fields, a timestamp and numeric offset, a quoted HTTP request, and a status code. The upload limit is 25 MiB per .log or .txt file. Lines over 16,384 characters or outside the supported format are skipped. Uploads with no accepted rows show **No valid lines**.
- The scanner uses request-pattern heuristics for SQL injection, cross-site scripting and path traversal. For login or authentication requests it flags the third and later 401 or 403 responses from an IP within five minutes in one chronological file. Each line has at most one finding. Matches require human review.
- The application stores findings, paths without query strings, counts by minute, metadata, and up to 100 recent requests per file. Temporary upload copies are removed after processing. Keep original logs separately. Reimporting counts records again. Deleting a file removes its findings, feed and time buckets. Independent IP entries and project notices remain.
- The chart ends at the latest imported minute. Click a detection point or **Inspect peak** to see matching findings. Open counts exclude resolved findings. The explorer can also show findings from blocked IPs. Exported CSV timestamps use UTC.
- Live monitor shows the latest 100 requests by import order. SignalR delivers updates for completed imports and actions. There is no continuous web server collector or firewall integration. The blocklist records analyst decisions within the project.
- The application is designed for a single running instance. Sessions, cache and the eight-job import queue are in memory. A restart marks unfinished imports as interrupted. Re-upload those files. Use the browser's settings screen in the app to pick UTC or local display time and notification pop-ups.

## Verification

The solution was built with .NET 10. The functional and browser tests ran using SQLite. The SQL Server provider generated the included schema and translated the category summary query. Windows SQL Server LocalDB was unavailable in the test environment, so a full LocalDB execution remains unverified.

To repeat the HTTP integration checks, use a **disposable database**. The tests register three temporary accounts and clean up their projects, leaving the accounts in that test database. With the app running on a test database, execute the following from the solution folder using Python 3. No Python packages are required.

```sh
python tests/smoke.py http://localhost:5178
```

The script checks authentication, project boundaries, role rules, sample and multipart imports, CSV reports, date ranges, pagination, resolving and reopening, blocklist changes, deletion and revocation. The separate browser walkthrough used two sessions to verify real-time changes, the upload dialog, review actions and downloads. Screenshots are included under docs.
