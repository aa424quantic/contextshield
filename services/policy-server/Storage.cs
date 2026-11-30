using Microsoft.EntityFrameworkCore;
namespace ContextShield.Server;
public class Database(DbContextOptions<Database> options) : DbContext(options) {
    public DbSet<Admin> Admins => Set<Admin>();
    public DbSet<PolicyRow> Policies => Set<PolicyRow>();
    public DbSet<Device> Devices => Set<Device>();
    public DbSet<Audit> Audits => Set<Audit>();
}
public class Admin { public string Id { get; set; } = ""; public string Hash { get; set; } = ""; public string Role { get; set; } = "SuperAdministrator"; }
public class PolicyRow { public string Id { get; set; } = ""; public string Draft { get; set; } = ""; public string? Published { get; set; } public long Version { get; set; } }
public class Device { public string Id { get; set; } = ""; public string Name { get; set; } = ""; public string Group { get; set; } = "default"; public string TokenHash { get; set; } = ""; public bool Revoked { get; set; } public long AcknowledgedVersion { get; set; } public DateTime LastSeen { get; set; } }
public class Audit { public long Id { get; set; } public DateTime Timestamp { get; set; } public string DeviceId { get; set; } = ""; public string Application { get; set; } = "unknown"; public string Confidence { get; set; } = "UNKNOWN"; public string Destination { get; set; } = ""; public string Categories { get; set; } = ""; public long PolicyVersion { get; set; } public string Decision { get; set; } = ""; }
public record Login(string Username, string Password);
public record Enroll(string Name, string Group);
public record Ack(long Version);
public record Simulate(ContextShield.Core.Policy Policy, ContextShield.Core.Inspection Input);
