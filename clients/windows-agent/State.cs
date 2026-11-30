using System.Security.Cryptography;
using System.Text;
using ContextShield.Core;

namespace ContextShield.Agent;
public record Enrollment(string Id, string Token, string KeyId, string PublicKey, string Server = "http://localhost:5080");
public record Cache(SignedPolicy Envelope, long HighestVersion);
public record ClipboardRecord(uint Sequence, string Fingerprint, DateTimeOffset Timestamp, Source Source);
public static class State {
    public static readonly string Root = Environment.GetEnvironmentVariable("CONTEXTSHIELD_CLIENT_DATA") ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ContextShield");
    public static void Write<T>(string name, T value) {
        Directory.CreateDirectory(Root); var path = Path.Combine(Root, name); var temporary = path + "." + Guid.NewGuid() + ".tmp";
        File.WriteAllBytes(temporary, ProtectedData.Protect(Encoding.UTF8.GetBytes(Json.Write(value)), null, DataProtectionScope.CurrentUser)); File.Move(temporary, path, true);
    }
    public static T? Read<T>(string name) {
        try { return Json.Read<T>(Encoding.UTF8.GetString(ProtectedData.Unprotect(File.ReadAllBytes(Path.Combine(Root, name)), null, DataProtectionScope.CurrentUser))); }
        catch (Exception e) when (e is IOException or CryptographicException or System.Text.Json.JsonException or ArgumentException) { return default; }
    }
    public static string Fingerprint(string text) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
    public static Source SourceFor(string text) {
        var c = Read<ClipboardRecord>("clipboard.bin"); var now = DateTimeOffset.UtcNow;
        if(c != null && (now < c.Timestamp || now - c.Timestamp >= TimeSpan.FromSeconds(45))) { Write<ClipboardRecord?>("clipboard.bin",null); return new Source(); }
        return c != null && Provenance.Matches(c.Sequence, ClipboardObserver.GetClipboardSequenceNumber(), c.Timestamp, now, c.Fingerprint, Fingerprint(text)) ? c.Source : new Source();
    }
}
public sealed class PolicyClient {
    public async Task<Policy?> Current() {
        Directory.CreateDirectory(State.Root);
        // File lock serializes cross-process activation and high-water updates without thread-affine mutexes.
        FileStream lease;
        try { lease = new FileStream(Path.Combine(State.Root,"sync.lock"),FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None); }
        catch(IOException) { return null; }
        using var heldLease = lease;
        var enrollment = State.Read<Enrollment>("enrollment.bin"); if(enrollment == null) return null;
        var cache = State.Read<Cache>("policy.bin");
        using var key = RSA.Create(); key.ImportFromPem(enrollment.PublicKey);
        using var client = new HttpClient { BaseAddress = new Uri(enrollment.Server), Timeout = TimeSpan.FromSeconds(3) };
        if(client.BaseAddress.Scheme != "https" && !client.BaseAddress.IsLoopback) return null;
        client.DefaultRequestHeaders.Authorization = new("Bearer", enrollment.Token);
        try {
            var response = await client.GetAsync("/endpoint/policy");
            if(response.StatusCode == System.Net.HttpStatusCode.Unauthorized) { State.Write("revoked.bin", true); return null; }
            response.EnsureSuccessStatusCode();
            if(response.Content.Headers.ContentLength > 200_000) return null;
            var envelope = Json.Read<SignedPolicy>(await response.Content.ReadAsStringAsync());
            var policy = PolicySigning.Verify(envelope, key, enrollment.KeyId, cache?.HighestVersion ?? 0, DateTimeOffset.UtcNow);
            State.Write("policy.bin", new Cache(envelope, policy.Version)); State.Write("revoked.bin", false);
            await client.PostAsync("/endpoint/ack", new StringContent(Json.Write(new { version = policy.Version }),Encoding.UTF8,"application/json"));
            await FlushAudit(client); return policy;
        } catch(Exception e) when (e is HttpRequestException or TaskCanceledException or CryptographicException or ArgumentException or System.Text.Json.JsonException or IOException) { /* No raw content or server responses in logs. */ }
        if(State.Read<bool>("revoked.bin")) return null;
        try { return cache == null ? null : PolicySigning.Verify(cache.Envelope,key,enrollment.KeyId,cache.HighestVersion,DateTimeOffset.UtcNow); }
        catch(Exception e) when(e is CryptographicException or ArgumentException or System.Text.Json.JsonException) { return null; }
    }
    public static void Audit(Evaluation result) {
        var queue = State.Read<List<AuditMetadata>>("audit.bin") ?? [];
        queue.Add(new(DateTimeOffset.UtcNow, result.Source.Application, result.Source.Confidence.ToString(), "demo", string.Join(',',result.Findings.Select(f=>f.Category).Distinct()),result.PolicyVersion,result.Decision.ToString()));
        State.Write("audit.bin", queue.Where(x => x.CreatedAt > DateTimeOffset.UtcNow.AddDays(-7)).TakeLast(200).ToList());
    }
    static async Task FlushAudit(HttpClient client) {
        var queue = State.Read<List<AuditMetadata>>("audit.bin") ?? []; var remaining = new List<AuditMetadata>();
        foreach(var item in queue.Where(x=>x.CreatedAt>DateTimeOffset.UtcNow.AddDays(-7))) {
            try { var r = await client.PostAsync("/endpoint/audit",new StringContent(Json.Write(new { item.Application, item.Confidence, item.Destination, item.Categories, item.PolicyVersion, item.Decision }),Encoding.UTF8,"application/json")); if(!r.IsSuccessStatusCode) remaining.Add(item); }
            catch(HttpRequestException) { remaining.Add(item); }
        }
        State.Write("audit.bin",remaining);
    }
}
public record AuditMetadata(DateTimeOffset CreatedAt, string Application, string Confidence, string Destination, string Categories, long PolicyVersion, string Decision);
