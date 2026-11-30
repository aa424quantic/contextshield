using System.Text.Json;
using System.Text.Json.Serialization;
using System.Security.Cryptography;

namespace ContextShield.Core;

public enum Level { LOW, HIGH, STRICT }
public enum Decision { ALLOW, SANITIZE, REQUIRE_REVIEW, BLOCK }
public enum Confidence { VERIFIED, INFERRED, UNKNOWN }
public record PatternRule(string Id, string Pattern, string Category, bool Mandatory, bool Block);
public record Policy {
    [JsonRequired] public int SchemaVersion { get; init; } = 1;
    [JsonRequired] public string Id { get; init; } = Guid.NewGuid().ToString();
    [JsonRequired] public long Version { get; init; }
    [JsonRequired] public string OrganizationId { get; init; } = "local-demo";
    [JsonRequired] public string Scope { get; init; } = "all";
    [JsonRequired] public DateTimeOffset CreatedAt { get; init; } = DateTimeOffset.UtcNow;
    [JsonRequired] public DateTimeOffset EffectiveAt { get; init; } = DateTimeOffset.UtcNow;
    [JsonRequired] public DateTimeOffset ExpiresAt { get; init; } = DateTimeOffset.UtcNow.AddDays(7);
    [JsonRequired] public string AdministratorId { get; init; } = "draft";
    [JsonRequired] public Dictionary<string, Level> Applications { get; init; } = new() { ["notepad"] = Level.LOW, ["word"] = Level.STRICT, ["word-online"] = Level.STRICT, ["excel"] = Level.HIGH, ["code"] = Level.HIGH, ["powershell"] = Level.HIGH, ["browser"] = Level.HIGH, ["unknown"] = Level.HIGH };
    [JsonRequired] public Dictionary<string, Decision> Labels { get; init; } = new() { ["Public"] = Decision.ALLOW, ["Internal"] = Decision.REQUIRE_REVIEW, ["Confidential"] = Decision.BLOCK, ["Highly Confidential"] = Decision.BLOCK };
    [JsonRequired] public string[] Destinations { get; init; } = ["http://localhost:5174"];
    [JsonRequired] public Decision UnknownSource { get; init; } = Decision.REQUIRE_REVIEW;
    [JsonRequired] public bool AllowSanitization { get; init; } = true;
    [JsonRequired] public bool AllowCloud { get; init; }
    [JsonRequired] public bool RequireLocalAi { get; init; }
    [JsonRequired] public string[] ForbiddenKeywords { get; init; } = ["DEMO-PROHIBITED-PROJECT"];
    [JsonRequired] public string[] BlockedDirectories { get; init; } = [];
    [JsonRequired] public PatternRule[] Patterns { get; init; } = [];
    public void Validate() {
        if (Applications == null || Labels == null || Destinations == null || Patterns == null || ForbiddenKeywords == null || BlockedDirectories == null || string.IsNullOrWhiteSpace(AdministratorId)) throw new ArgumentException("Null policy fields");
        if (SchemaVersion != 1 || Version < 0 || string.IsNullOrWhiteSpace(Id) || Id.Length > 100 || OrganizationId != "local-demo" || Scope != "all" || ExpiresAt <= EffectiveAt || ExpiresAt - EffectiveAt > TimeSpan.FromDays(30) || !Applications.ContainsKey("unknown") || Applications.Count > 30 || Labels.Count > 100 || Destinations.Length > 30 || Patterns.Length > 30 || ForbiddenKeywords.Length > 100 || BlockedDirectories.Length > 100 || !Enum.IsDefined(UnknownSource) || Applications.Values.Any(x => !Enum.IsDefined(x)) || Labels.Values.Any(x => !Enum.IsDefined(x))) throw new ArgumentException("Invalid policy schema or bounds");
        if (Destinations.Any(d => !Uri.TryCreate(d, UriKind.Absolute, out var u) || (u.Scheme != "https" && !(u.Scheme == "http" && u.IsLoopback)) || u.GetLeftPart(UriPartial.Authority) != d)) throw new ArgumentException("Destinations must be exact HTTPS origins (HTTP loopback allowed)");
        if (ForbiddenKeywords.Any(x => string.IsNullOrWhiteSpace(x) || x.Length > 200) || BlockedDirectories.Any(x => string.IsNullOrWhiteSpace(x) || x.Length > 500)) throw new ArgumentException("Invalid restrictions");
        foreach (var p in Patterns) { if (p == null || p.Id == null || p.Pattern == null || p.Category == null || p.Id.Length is < 1 or > 80 || p.Pattern.Length is < 1 or > 500 || p.Category.Length is < 1 or > 40) throw new ArgumentException("Invalid pattern"); _ = new System.Text.RegularExpressions.Regex(p.Pattern, System.Text.RegularExpressions.RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(50)); }
    }
}
public static class Json {
    public static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web) { Converters = { new JsonStringEnumConverter(null,false) }, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true, RespectNullableAnnotations = true };
    public static string Write<T>(T value) => JsonSerializer.Serialize(value, Options);
    public static T Read<T>(string value) => JsonSerializer.Deserialize<T>(value, Options) ?? throw new ArgumentException("Empty JSON");
}
// Canonical profile v1: UTF-8 JSON, ordinal property ordering recursively, no insignificant whitespace.
// Clients verify the exact signed bytes AND require canonical re-encoding equality.
public static class PolicySigning {
    public static byte[] Canonical(Policy policy) {
        using var doc = JsonDocument.Parse(Json.Write(policy)); using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream)) Write(writer, doc.RootElement);
        return stream.ToArray();
    }
    static void Write(Utf8JsonWriter w, JsonElement e) {
        if (e.ValueKind == JsonValueKind.Object) { w.WriteStartObject(); foreach (var p in e.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal)) { w.WritePropertyName(p.Name); Write(w, p.Value); } w.WriteEndObject(); }
        else if (e.ValueKind == JsonValueKind.Array) { w.WriteStartArray(); foreach (var x in e.EnumerateArray()) Write(w, x); w.WriteEndArray(); } else e.WriteTo(w);
    }
    public static SignedPolicy Sign(Policy p, RSA key, string kid) { p.Validate(); var bytes = Canonical(p); return new(Convert.ToBase64String(bytes), Convert.ToBase64String(key.SignData(bytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pss)), kid); }
    public static Policy Verify(SignedPolicy envelope, RSA publicKey, string kid, long highestVersion, DateTimeOffset now) {
        if (envelope.KeyId != kid) throw new CryptographicException("Unknown signing key");
        var bytes = Convert.FromBase64String(envelope.Payload);
        if (bytes.Length > 100_000 || !publicKey.VerifyData(bytes, Convert.FromBase64String(envelope.Signature), HashAlgorithmName.SHA256, RSASignaturePadding.Pss)) throw new CryptographicException("Invalid signature");
        var p = Json.Read<Policy>(System.Text.Encoding.UTF8.GetString(bytes)); p.Validate();
        if (!Canonical(p).SequenceEqual(bytes) || p.Version < highestVersion || p.Version < 1 || p.EffectiveAt > now || p.ExpiresAt <= now) throw new CryptographicException("Stale, noncanonical, expired or future policy");
        return p;
    }
}
public record SignedPolicy(string Payload, string Signature, string KeyId);
public record Source(string Application = "unknown", Confidence Confidence = Confidence.UNKNOWN, string? Label = null, string? Path = null);
public record Inspection(string Text, string Destination, Source Source, bool ScannerAvailable = true, bool LocalAiAvailable = false, bool Cloud = false);
public record Finding(string Id, string Category, int Start, int End, string Method, string Rule, string Handling);
public record Evaluation(Decision Decision, string[] Codes, Level Level, Finding[] Findings, string? OutgoingText, long PolicyVersion, Source Source);
