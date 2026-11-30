using System.Net;
using System.Text.RegularExpressions;

namespace ContextShield.Core;
public interface ILocalClassifier { Task<bool?> ContainsSensitiveMeaning(string text, CancellationToken cancellationToken); }
public static class Engine {
    public const int MaxText = 64_000;
    static readonly (string Category, string Pattern, bool Low)[] Detectors = [
        ("SECRET", @"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|$)", true),
        ("SECRET", @"\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[a-zA-Z0-9]{20,}|sk-[a-zA-Z0-9_-]{20,})\b", true),
        ("SECRET", "(?i)\\b(?:password|passwd|api[_-]?key|secret|access[_-]?token)\\s*[:=]\\s*[\"']?[^\\s\"';,]{4,}", true),
        ("SECRET", @"(?i)\bBearer\s+[a-zA-Z0-9._~+/-]{8,}=*", true),
        ("EMAIL", @"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", false),
        ("PHONE", @"(?<!\w)(?:\+\d{1,3}[ .-]?)?\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}(?!\w)", false),
        ("IP", @"(?<![\w:])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])|(?<![\w:])(?:[a-fA-F0-9]{0,4}:){2,}[a-fA-F0-9:]{0,4}(?!\w)", false),
        ("INTERNAL_HOST", @"\b[a-zA-Z0-9][a-zA-Z0-9.-]*\.(?:internal|local|corp)\b", false),
        ("CUSTOMER", @"\bCUST-\d{4,}\b", false)
    ];
    public static Finding[] Scan(string text, Level level, Policy policy) {
        if (text.Length > MaxText) throw new ArgumentException("Content too large");
        var findings = new List<Finding>();
        void Match(string category, string pattern, string rule, bool block = false) {
            foreach (Match m in Regex.Matches(text, pattern, RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(50))) {
                if (m.Length == 0 || (category == "IP" && !IPAddress.TryParse(m.Value, out _))) continue;
                findings.Add(new($"f{findings.Count + 1}", category, m.Index, m.Index + m.Length, "DETERMINISTIC", rule, block ? "BLOCK" : "REDACT"));
                if (findings.Count > 5000) throw new ArgumentException("Too many findings");
            }
        }
        foreach (var d in Detectors.Where(d => d.Low || level != Level.LOW)) Match(d.Category, d.Pattern, "builtin:" + d.Category);
        foreach (var keyword in policy.ForbiddenKeywords) Match("PROPRIETARY", Regex.Escape(keyword), "mandatory:keyword", true);
        foreach (var p in policy.Patterns.Where(p => p.Mandatory || level != Level.LOW)) Match(p.Category, p.Pattern, p.Id, p.Block);
        return findings.OrderBy(f => f.Start).ThenByDescending(f => f.End).ToArray();
    }
    public static string Sanitize(string text, Finding[] findings) {
        // Overlapping spans are merged; secret overlap never leaves part of a credential behind.
        var spans = new List<(int Start, int End, string Category)>();
        foreach (var f in findings.OrderBy(f => f.Start).ThenByDescending(f => f.End)) {
            if (spans.Count > 0 && f.Start < spans[^1].End) { var old = spans[^1]; spans[^1] = (old.Start, Math.Max(old.End, f.End), old.Category == "SECRET" || f.Category == "SECRET" ? "SECRET" : old.Category); }
            else spans.Add((f.Start, f.End, f.Category));
        }
        var mapping = new Dictionary<string, string>(StringComparer.Ordinal); var counts = new Dictionary<string, int>(); var output = new System.Text.StringBuilder(); int position = 0;
        foreach (var span in spans) {
            output.Append(text[position..span.Start]); string key = span.Category + ":" + text[span.Start..span.End];
            if (!mapping.TryGetValue(key, out var token)) { counts.TryGetValue(span.Category, out var count); counts[span.Category] = count + 1; token = span.Category == "SECRET" ? "[REDACTED_SECRET]" : $"[{span.Category}_{count + 1}]"; mapping[key] = token; }
            output.Append(token); position = span.End;
        }
        output.Append(text[position..]); return output.ToString(); // Mapping discarded, never persisted or restored.
    }
    public static Evaluation Evaluate(Policy? policy, Inspection input, DateTimeOffset? clock = null) {
        var now = clock ?? DateTimeOffset.UtcNow; var level = policy?.Applications.GetValueOrDefault(input.Source.Application, policy.Applications["unknown"]) ?? Level.STRICT;
        Evaluation Result(Decision d, string code, Finding[]? f = null, string? outgoing = null) => new(d, [code], level, f ?? [], outgoing, policy?.Version ?? 0, input.Source);
        if (policy == null || policy.ExpiresAt <= now || policy.EffectiveAt > now) return Result(Decision.BLOCK, "NO_VALID_POLICY");
        if (input.Text.Length > MaxText || !input.ScannerAvailable) return Result(Decision.BLOCK, "INSPECTION_UNAVAILABLE");
        if (!policy.Destinations.Contains(input.Destination, StringComparer.Ordinal)) return Result(Decision.BLOCK, "DESTINATION_PROHIBITED");
        if (input.Cloud && !policy.AllowCloud) return Result(Decision.BLOCK, "CLOUD_PROHIBITED");
        if (policy.RequireLocalAi && !input.LocalAiAvailable) return Result(Decision.BLOCK, "REQUIRED_LOCAL_AI_UNAVAILABLE");
        if (input.Source.Confidence == Confidence.VERIFIED && input.Source.Path != null && policy.BlockedDirectories.Any(d => input.Source.Path.StartsWith(d.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase))) return Result(Decision.BLOCK, "DIRECTORY_PROHIBITED");
        if (policy.BlockedDirectories.Length > 0 && (input.Source.Confidence != Confidence.VERIFIED || input.Source.Path == null)) return Result(Decision.REQUIRE_REVIEW, "DIRECTORY_UNVERIFIED");
        if (input.Source.Confidence == Confidence.VERIFIED && input.Source.Label != null && policy.Labels.TryGetValue(input.Source.Label, out var labelDecision) && labelDecision != Decision.ALLOW) return Result(labelDecision == Decision.SANITIZE ? Decision.REQUIRE_REVIEW : labelDecision, "LABEL_RESTRICTION");
        Finding[] findings;
        try { findings = Scan(input.Text, level, policy); } catch (Exception e) when (e is RegexMatchTimeoutException or ArgumentException) { return Result(Decision.BLOCK, "SCAN_FAILED"); }
        if (findings.Any(f => f.Handling == "BLOCK")) return Result(Decision.BLOCK, "MANDATORY_CONTENT_RESTRICTION", findings);
        if (input.Source.Confidence != Confidence.VERIFIED && policy.UnknownSource is Decision.BLOCK or Decision.REQUIRE_REVIEW) return Result(policy.UnknownSource, "SOURCE_UNVERIFIED", findings);
        if (level == Level.STRICT && (input.Source.Confidence != Confidence.VERIFIED || input.Source.Label == null || !policy.Labels.ContainsKey(input.Source.Label))) return Result(Decision.REQUIRE_REVIEW, "STRICT_CLASSIFICATION_UNVERIFIED", findings);
        if (findings.Length == 0) return Result(Decision.ALLOW, "CHECKS_COMPLETED", findings, input.Text);
        if (!policy.AllowSanitization) return Result(Decision.BLOCK, "SANITIZATION_DISABLED", findings);
        var sanitized = Sanitize(input.Text, findings);
        try { if (Scan(sanitized, level, policy).Length != 0) return Result(Decision.BLOCK, "RESIDUAL_FINDINGS", findings); }
        catch (Exception e) when (e is RegexMatchTimeoutException or ArgumentException) { return Result(Decision.BLOCK, "RESCAN_FAILED", findings); }
        return Result(Decision.SANITIZE, "REDACTED_AND_REINSPECTED", findings, sanitized);
    }
}
