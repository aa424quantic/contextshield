using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Threading.RateLimiting;
using ContextShield.Core;
using ContextShield.Server;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);
var data = Path.GetFullPath(Environment.GetEnvironmentVariable("CONTEXTSHIELD_DATA") ?? ".local/server"); Directory.CreateDirectory(data);
var protection = builder.Services.AddDataProtection().SetApplicationName("ContextShield").PersistKeysToFileSystem(new DirectoryInfo(Path.Combine(data,"session-keys")));
if (OperatingSystem.IsWindows()) protection.ProtectKeysWithDpapi();
builder.Logging.ClearProviders(); builder.Logging.AddJsonConsole();
builder.Logging.AddFilter("Microsoft.AspNetCore.Hosting.Diagnostics", LogLevel.Warning);
builder.Logging.AddFilter("Microsoft.EntityFrameworkCore.Database.Command", LogLevel.Warning);
builder.WebHost.ConfigureKestrel(o => o.Limits.MaxRequestBodySize = 200_000);
builder.Services.AddDbContext<Database>(o => o.UseSqlite($"Data Source={Path.Combine(data, "contextshield.db")}"));
builder.Services.ConfigureHttpJsonOptions(o => { foreach (var c in Json.Options.Converters) o.SerializerOptions.Converters.Add(c); o.SerializerOptions.UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow; o.SerializerOptions.RespectRequiredConstructorParameters = true; o.SerializerOptions.RespectNullableAnnotations = true; });
builder.Services.AddAuthentication("admin").AddCookie("admin", o => { o.Cookie.Name = "ContextShield.Session"; o.Cookie.HttpOnly = true; o.Cookie.SameSite = SameSiteMode.Strict; o.Cookie.SecurePolicy = builder.Environment.IsDevelopment() ? CookieSecurePolicy.SameAsRequest : CookieSecurePolicy.Always; o.ExpireTimeSpan = TimeSpan.FromHours(4); o.SlidingExpiration = false; o.Events.OnRedirectToLogin = c => { c.Response.StatusCode = 401; return Task.CompletedTask; }; o.Events.OnRedirectToAccessDenied = c => { c.Response.StatusCode = 403; return Task.CompletedTask; }; });
builder.Services.AddAuthorization(o => { o.AddPolicy("read", p => p.RequireRole("SuperAdministrator", "SecurityAdministrator", "ReadOnlyAuditor")); o.AddPolicy("write", p => p.RequireRole("SuperAdministrator", "SecurityAdministrator")); o.AddPolicy("super", p => p.RequireRole("SuperAdministrator")); });
builder.Services.AddRateLimiter(o => { o.RejectionStatusCode = 429; o.AddPolicy("login", c => RateLimitPartition.GetFixedWindowLimiter(c.Connection.RemoteIpAddress?.ToString() ?? "unknown", _ => new() { PermitLimit = 8, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 })); o.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext,string>(c => RateLimitPartition.GetFixedWindowLimiter(c.Connection.RemoteIpAddress?.ToString() ?? "unknown", _ => new() { PermitLimit = 300, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 })); });
builder.Services.AddOpenApi();
var app = builder.Build();
using (var scope = app.Services.CreateScope()) {
    var db = scope.ServiceProvider.GetRequiredService<Database>(); db.Database.EnsureCreated();
    if (args.Contains("--seed-default-policies")) {
        foreach (var level in Enum.GetValues<Level>()) {
            var policy = PolicyDefaults.Create(level);
            policy.Validate();
            if (db.Policies.Any(p => p.Id == policy.Id)) continue;
            db.Policies.Add(new PolicyRow { Id = policy.Id, Draft = Json.Write(policy) });
        }
        db.SaveChanges();
        Console.WriteLine("Low, High and Strict policy drafts are available. Existing policies were preserved.");
        return;
    }
    if (args.Contains("--seed-default-policies")) {
        foreach (var level in Enum.GetValues<Level>()) {
            var policy = PolicyDefaults.Create(level);
            policy.Validate();
            if (db.Policies.Any(p => p.Id == policy.Id)) continue;
            db.Policies.Add(new PolicyRow { Id = policy.Id, Draft = Json.Write(policy) });
        }
        db.SaveChanges();
        Console.WriteLine("Low, High and Strict policy drafts are available. Existing policies were preserved.");
        return;
    }
    if (args.Contains("--reset-admin-password")) {
        var username = Environment.GetEnvironmentVariable("CONTEXTSHIELD_ADMIN") ?? throw new InvalidOperationException("Set CONTEXTSHIELD_ADMIN");
        var password = Environment.GetEnvironmentVariable("CONTEXTSHIELD_PASSWORD") ?? throw new InvalidOperationException("Set CONTEXTSHIELD_PASSWORD");
        if (password.Length < 16 || password.Length > 500) throw new ArgumentException("Use 16 to 500 characters");
        var admin = db.Admins.Find(username) ?? throw new InvalidOperationException("Administrator not found");
        admin.Hash = new PasswordHasher<Admin>().HashPassword(admin, password);
        db.SaveChanges();
        Console.WriteLine("Administrator password reset successfully.");
        return;
    }
    if (args.Contains("--reset-admin-password")) {
        var username = Environment.GetEnvironmentVariable("CONTEXTSHIELD_ADMIN") ?? throw new InvalidOperationException("Set CONTEXTSHIELD_ADMIN");
        var password = Environment.GetEnvironmentVariable("CONTEXTSHIELD_PASSWORD") ?? throw new InvalidOperationException("Set CONTEXTSHIELD_PASSWORD");
        if (password.Length < 16 || password.Length > 500) throw new ArgumentException("Use 16 to 500 characters");
        var admin = db.Admins.Find(username) ?? throw new InvalidOperationException("Administrator not found");
        admin.Hash = new PasswordHasher<Admin>().HashPassword(admin, password);
        db.SaveChanges();
        Console.WriteLine("Administrator password reset successfully.");
        return;
    }
    if (args.Contains("--bootstrap")) {
        var username = Environment.GetEnvironmentVariable("CONTEXTSHIELD_ADMIN") ?? throw new InvalidOperationException("Set CONTEXTSHIELD_ADMIN");
        var password = Environment.GetEnvironmentVariable("CONTEXTSHIELD_PASSWORD") ?? throw new InvalidOperationException("Set CONTEXTSHIELD_PASSWORD");
        if (password.Length < 16) throw new ArgumentException("Use at least 16 characters");
        if (db.Admins.Any()) throw new InvalidOperationException("Bootstrap already completed");
        var admin = new Admin { Id = username }; admin.Hash = new PasswordHasher<Admin>().HashPassword(admin, password); db.Add(admin); db.SaveChanges(); return;
    }
}
using var rsa = RSA.Create(3072); var keyFile = Path.Combine(data, "signing-key.pem");
if (File.Exists(keyFile)) rsa.ImportFromPem(File.ReadAllText(keyFile)); else File.WriteAllText(keyFile, rsa.ExportPkcs8PrivateKeyPem());
var kid = Convert.ToHexString(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo()))[..24];
app.Use(async (ctx, next) => {
    ctx.Response.Headers["X-Content-Type-Options"] = "nosniff"; ctx.Response.Headers["Cache-Control"] = "no-store";
    if (!app.Environment.IsDevelopment() && !ctx.Request.IsHttps) { ctx.Response.StatusCode = 400; return; }
    // Custom-header CSRF defense: same-origin UI proxy, no CORS, JSON only.
    if (ctx.Request.Path.StartsWithSegments("/api") && ctx.Request.Method != "GET" && ctx.Request.Headers["X-ContextShield"] != "1") { ctx.Response.StatusCode = 403; return; }
    try { await next(); } catch (Exception e) when (e is ArgumentException or System.Text.Json.JsonException) { ctx.Response.StatusCode = 400; await ctx.Response.WriteAsJsonAsync(new { error = "Invalid input" }); }
});
app.UseRateLimiter(); app.UseAuthentication(); app.UseAuthorization();
app.MapGet("/health", () => new { status = "ok" });
app.MapOpenApi().RequireAuthorization("read");
app.MapPost("/api/login", async (Login login, Database db, HttpContext ctx) => {
    if (login.Username.Length > 100 || login.Password.Length > 500) return Results.BadRequest();
    var user = await db.Admins.FindAsync(login.Username);
    if (user == null || new PasswordHasher<Admin>().VerifyHashedPassword(user, user.Hash, login.Password) == PasswordVerificationResult.Failed) return Results.Unauthorized();
    await ctx.SignInAsync("admin", new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Name, user.Id), new Claim(ClaimTypes.Role, user.Role)], "admin"))); return Results.Ok(new { user.Id, user.Role });
}).RequireRateLimiting("login");
app.MapPost("/api/logout", async (HttpContext ctx) => { await ctx.SignOutAsync("admin"); return Results.NoContent(); }).RequireAuthorization("read");
app.MapGet("/api/me", (HttpContext ctx) => new { id = ctx.User.Identity!.Name, role = ctx.User.FindFirstValue(ClaimTypes.Role) }).RequireAuthorization("read");
app.MapGet("/api/template", () => new Policy()).RequireAuthorization("read");
app.MapGet("/api/policies", async (Database db) => await db.Policies.OrderByDescending(x => x.Version).ToListAsync()).RequireAuthorization("read");
app.MapPost("/api/policies", async (Policy p, Database db) => { p.Validate(); var row = new PolicyRow { Id = Guid.NewGuid().ToString(), Draft = Json.Write(p with { Version = 0 }) }; db.Add(row); await db.SaveChangesAsync(); return Results.Ok(row); }).RequireAuthorization("write");
app.MapPut("/api/policies/{id}", async (string id, Policy p, Database db) => { p.Validate(); var row = await db.Policies.FindAsync(id); if (row == null) return Results.NotFound(); row.Draft = Json.Write(p); await db.SaveChangesAsync(); return Results.Ok(row); }).RequireAuthorization("write");
var publicationLock = new SemaphoreSlim(1);
app.MapPost("/api/policies/{id}/publish", async (string id, Database db, HttpContext ctx) => {
    await publicationLock.WaitAsync(); try {
        var row = await db.Policies.FindAsync(id); if (row == null) return Results.NotFound();
        var version = (await db.Policies.MaxAsync(p => (long?)p.Version) ?? 0) + 1;
        var p = Json.Read<Policy>(row.Draft) with { Id = row.Id, Version = version, AdministratorId = ctx.User.Identity!.Name!, CreatedAt = DateTimeOffset.UtcNow };
        p.Validate(); if (p.ExpiresAt <= DateTimeOffset.UtcNow || p.EffectiveAt > DateTimeOffset.UtcNow) return Results.BadRequest(new { error = "Publication must be currently effective" });
        row.Published = Json.Write(PolicySigning.Sign(p, rsa, kid)); row.Version = version; await db.SaveChangesAsync(); return Results.Ok(row);
    } finally { publicationLock.Release(); }
}).RequireAuthorization("write");
app.MapPost("/api/simulate", (Simulate request) => { request.Policy.Validate(); return Engine.Evaluate(request.Policy, request.Input); }).RequireAuthorization("read");
app.MapGet("/api/trust", () => new { keyId = kid, publicKey = rsa.ExportSubjectPublicKeyInfoPem() }).RequireAuthorization("read");
app.MapPost("/api/devices", async (Enroll input, Database db) => {
    if (input.Name.Length is < 1 or > 100 || input.Group.Length is < 1 or > 100) return Results.BadRequest();
    var token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)); var device = new Device { Id = Guid.NewGuid().ToString(), Name = input.Name, Group = input.Group, TokenHash = Hash(token) }; db.Add(device); await db.SaveChangesAsync(); return Results.Ok(new { device.Id, token, keyId = kid, publicKey = rsa.ExportSubjectPublicKeyInfoPem() });
}).RequireAuthorization("write");
app.MapGet("/api/devices", async (Database db) => await db.Devices.Select(d => new { d.Id, d.Name, d.Group, d.Revoked, d.LastSeen, d.AcknowledgedVersion }).ToListAsync()).RequireAuthorization("read");
app.MapPost("/api/devices/{id}/revoke", async (string id, Database db) => { var d = await db.Devices.FindAsync(id); if (d == null) return Results.NotFound(); d.Revoked = true; await db.SaveChangesAsync(); return Results.NoContent(); }).RequireAuthorization("write");
app.MapGet("/api/audit", async (Database db) => await db.Audits.OrderByDescending(a => a.Id).Take(500).ToListAsync()).RequireAuthorization("read");
app.MapGet("/endpoint/policy", async (HttpContext ctx, Database db) => { var device = await AuthenticateDevice(ctx, db); if (device == null) return Results.Unauthorized(); device.LastSeen = DateTime.UtcNow; await db.SaveChangesAsync(); var row = await db.Policies.Where(p => p.Published != null).OrderByDescending(p => p.Version).FirstOrDefaultAsync(); return row == null ? Results.NotFound() : Results.Content(row.Published!, "application/json"); });
app.MapPost("/endpoint/ack", async (Ack ack, HttpContext ctx, Database db) => { var device = await AuthenticateDevice(ctx, db); if (device == null) return Results.Unauthorized(); if (!await db.Policies.AnyAsync(p => p.Version == ack.Version && p.Published != null)) return Results.BadRequest(); device.AcknowledgedVersion = ack.Version; device.LastSeen = DateTime.UtcNow; await db.SaveChangesAsync(); return Results.NoContent(); });
app.MapPost("/endpoint/audit", async (Audit input, HttpContext ctx, Database db) => {
    var device = await AuthenticateDevice(ctx, db); if (device == null) return Results.Unauthorized();
    // Enumerated metadata only; never accept caller-selected free-form strings.
    if (!new[]{"notepad","word","word-online","excel","code","powershell","browser","unknown"}.Contains(input.Application) || !Enum.TryParse<Confidence>(input.Confidence, out var confidence) || !Enum.IsDefined(confidence) || !Enum.TryParse<Decision>(input.Decision, out var decision) || !Enum.IsDefined(decision) || !new[]{"demo","other"}.Contains(input.Destination)) return Results.BadRequest();
    input.Categories = string.Join(',', input.Categories.Split(',').Where(x => new[]{"SECRET","EMAIL","PHONE","IP","INTERNAL_HOST","CUSTOMER","PROPRIETARY"}.Contains(x)).Distinct());
    input.Id = 0; input.DeviceId = device.Id; input.Timestamp = DateTime.UtcNow; db.Add(input); await db.SaveChangesAsync(); return Results.NoContent();
});
app.Run();
static string Hash(string value) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
static async Task<Device?> AuthenticateDevice(HttpContext ctx, Database db) { var auth = ctx.Request.Headers.Authorization.ToString(); if (!auth.StartsWith("Bearer ") || auth.Length > 200) return null; var hash = Hash(auth[7..]); return await db.Devices.SingleOrDefaultAsync(d => d.TokenHash == hash && !d.Revoked); }
public partial class Program { }
