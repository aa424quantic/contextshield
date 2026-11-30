using ContextShield.Core;
using Xunit;

namespace ContextShield.Tests;
public class PolicyDefaultsTests {
    [Theory]
    [InlineData(Level.LOW, Decision.ALLOW)]
    [InlineData(Level.HIGH, Decision.REQUIRE_REVIEW)]
    [InlineData(Level.STRICT, Decision.BLOCK)]
    public void UnknownSourceUsesPresetDecision(Level level, Decision expected) {
        var policy = PolicyDefaults.Create(level);
        policy.Validate();
        var result = Engine.Evaluate(policy, new Inspection("Explain a loop", "http://localhost:5174", new Source()));
        Assert.Equal(expected, result.Decision);
        Assert.Equal(level, result.Level);
        Assert.False(policy.AllowCloud);
    }
    [Theory]
    [InlineData(Level.LOW, Decision.SANITIZE)]
    [InlineData(Level.HIGH, Decision.SANITIZE)]
    [InlineData(Level.STRICT, Decision.BLOCK)]
    public void VerifiedPublicSecretsNeverLeaveUnchanged(Level level, Decision expected) {
        var result = Engine.Evaluate(PolicyDefaults.Create(level), new Inspection("password=synthetic-secret", "http://localhost:5174", new Source("notepad", Confidence.VERIFIED, "Public")));
        Assert.Equal(expected, result.Decision);
        Assert.DoesNotContain("synthetic-secret", result.OutgoingText ?? "");
    }
    [Theory]
    [InlineData(Level.LOW)] [InlineData(Level.HIGH)] [InlineData(Level.STRICT)]
    public void MandatoryProhibitionAppliesToAllPresets(Level level) {
        var result = Engine.Evaluate(PolicyDefaults.Create(level), new Inspection("DEMO-PROHIBITED-PROJECT", "http://localhost:5174", new Source()));
        Assert.Equal(Decision.BLOCK, result.Decision);
    }
}
