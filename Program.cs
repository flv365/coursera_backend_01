// Safevault Project
// SafeVault backend code sample - ASP.NET Core web app with authentication, authorization, and security logging.

// Uses the SecurityHelpers for input validation and safe database operation demonstration.
// Input validation consists of checks for length, format, and suspicious characters, with detailed logging of all validation attempts.
// Authentication is implemented using cookie-based authentication with a simple in-memory user store for demonstration purposes.
// Authorization is role-based, with policies for admin-only and user-or-admin access.
// SQL injection prevention is demonstrated through a pseudo parameterized query builder in the SafeDatabaseOperations class, which validates inputs before constructing queries.
// All security-related events are logged using the SecurityLogger, which can be extended to log to a file or external system in a production environment.  
// XSS prevention is handled by validating and sanitizing user inputs, and by using Razor or other templating engines that automatically encode output in a real application.
// To test the application a request.http file is included with various test cases for login, registration, and access control.
// The two users are: admin@example.com / adminpass (with role Admin) and user@example.com / userpass (with role User). 
// You can test login, access to /admin and /profile, and registration of new users. The security log can be viewed at /securitylog.



using System.Security.Claims;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication;

var builder = WebApplication.CreateBuilder(args);

// Simple in-memory users for demonstration. Replace with a DB-backed store for production.
var users = new List<User>
{
    // validate sample accounts using our helper (should always pass)
    CreateValidatedUser("admin@example.com", "adminpass", "Admin"),
    CreateValidatedUser("user@example.com", "userpass", "User")
};

User CreateValidatedUser(string email, string pass, string role)
{
    var (isValid, sanitized, error) = FormValidator.ValidateEmail(email);
    if (!isValid)
    {
        // log a configuration issue – shouldn’t happen for hard‑coded demo users
        SecurityLogger.LogSecurityEvent("USER_CREATION", email, "REJECTED - " + error);
    }
    return new User(sanitized, BCrypt.Net.BCrypt.HashPassword(pass), role);
}

builder.Services.AddSingleton(users);

builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
	.AddCookie(options =>
	{
		options.LoginPath = "/login";
		options.AccessDeniedPath = "/accessdenied";
	});

builder.Services.AddAuthorization(options =>
{
	options.AddPolicy("AdminOnly", policy => policy.RequireRole("Admin"));
	options.AddPolicy("UserOrAdmin", policy => policy.RequireRole("User", "Admin"));
});

var app = builder.Build();

app.UseStaticFiles();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/", () => Results.Text("Hello World! Try /login to sign in."));

app.MapGet("/login", (HttpContext http) => Results.Content(@"<html><body>
<h2>Login</h2>
<form method='post' action='/login'>
<label>Email: <input name='email'></label><br/>
<label>Password: <input type='password' name='password'></label><br/>
<button type='submit'>Login</button>
</form>
</body></html>", "text/html"));

app.MapPost("/login", async (HttpContext http, List<User> usersList) =>
{
    var form = await http.Request.ReadFormAsync();
    var email = form["email"].ToString();
    var password = form["password"].ToString();

    // validate input before doing anything else
    var (isValid, sanitizedEmail, error) = FormValidator.ValidateEmail(email);
    if (!isValid)
    {
        SecurityLogger.LogSecurityEvent("LOGIN_ATTEMPT", email, "REJECTED - " + error);
        return Results.Redirect($"/login?error={Uri.EscapeDataString(error)}");
    }
    email = sanitizedEmail;

    SecurityLogger.LogSecurityEvent("LOGIN_ATTEMPT", email, "START");

    var user = usersList.FirstOrDefault(u => u.Email == email);
    if (user == null || !BCrypt.Net.BCrypt.Verify(password, user.Password))
    {
        SecurityLogger.LogSecurityEvent("LOGIN_FAILURE", email, "Invalid credentials");
        return Results.Redirect("/login?error=1");
    }

	var claims = new List<Claim>
	{
		new Claim(ClaimTypes.Name, user.Email),
		new Claim(ClaimTypes.Role, user.Role)
	};

	var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
    var principal = new ClaimsPrincipal(identity);
    await http.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, principal);
    SecurityLogger.LogSecurityEvent("LOGIN_SUCCESS", email, "User signed in");
    return Results.Redirect("/");
});

app.MapGet("/logout", async (HttpContext http) =>
{
    // log the principal that is signing out (if any)
    var name = http.User.Identity?.Name ?? "<anonymous>";
    SecurityLogger.LogSecurityEvent("LOGOUT", name, "User signed out");
    await http.SignOutAsync();
    return Results.Redirect("/");
});

// registration endpoints demonstrating SafeDatabaseOperations usage
app.MapGet("/register", () => Results.Content(@"<html><body>
<h2>Register</h2>
<form method='post' action='/register'>
<label>Email: <input name='email'></label><br/>
<label>Password: <input type='password' name='password'></label><br/>
<button type='submit'>Sign up</button>
</form>
</body></html>", "text/html"));

app.MapPost("/register", async (HttpContext http, List<User> usersList) =>
{
    var form = await http.Request.ReadFormAsync();
    var email = form["email"].ToString();
    var password = form["password"].ToString();

    // existing email validation
    var (isValid, sanitizedEmail, error) = FormValidator.ValidateEmail(email);
    if (!isValid)
    {
        SecurityLogger.LogSecurityEvent("REGISTRATION_ATTEMPT", email, "REJECTED - " + error);
        return Results.Redirect($"/register?error={Uri.EscapeDataString(error)}");
    }

    // additional safe database check (pseudo query builder)
    var query = SafeDatabaseOperations.BuildSafeInsertQuery(sanitizedEmail, sanitizedEmail);
    if (query == null)
    {
        SecurityLogger.LogSecurityEvent("REGISTRATION_ATTEMPT", sanitizedEmail, "REJECTED - SafeDB validation failed");
        return Results.Redirect("/register?error=1");
    }

    // for demo we just add to in-memory store
    usersList.Add(new User(sanitizedEmail, BCrypt.Net.BCrypt.HashPassword(password), "User"));
    SecurityLogger.LogSecurityEvent("REGISTRATION_SUCCESS", sanitizedEmail, "User created");
    return Results.Redirect("/login");
});

app.MapGet("/admin", (ClaimsPrincipal user) =>
{
    SecurityLogger.LogSecurityEvent("ADMIN_PAGE", user.Identity?.Name ?? "<unknown>", "Access granted");
    return Results.Text($"Hello admin {user.Identity?.Name}");
})
	.RequireAuthorization("AdminOnly");

app.MapGet("/profile", (ClaimsPrincipal user) => Results.Text($"Hello {user.Identity?.Name}, roles: {string.Join(',', user.Claims.Where(c=>c.Type==ClaimTypes.Role).Select(c=>c.Value))}"))
	.RequireAuthorization("UserOrAdmin");

app.MapGet("/accessdenied", () =>
{
    SecurityLogger.LogSecurityEvent("ACCESS_DENIED", "", "User attempted unauthorized access");
    return Results.Text("Access denied");
});

// temporary endpoint to dump the in-memory security log
app.MapGet("/securitylog", () =>
{
    SecurityLogger.DisplaySecurityLog();
    return Results.Text("Security log written to console");
});

app.Run();

internal class User
{
	public string Email { get; set; }
	public string Password { get; set; }
	public string Role { get; set; }
	public User(string e, string p, string r) { Email = e; Password = p; Role = r; }
}
