using ContextShield.Core;
using System.Security.Cryptography;
using Xunit;
namespace ContextShield.Tests;
public class EngineTests {
    static Policy P => new() { Version = 1, UnknownSource = Decision.ALLOW };
    static Inspection Input(string text, string app = "notepad", Confidence confidence = Confidence.INFERRED, string? label = null) => new(text,"http://localhost:5174",new Source(app,confidence,label));
    [Fact] public void NotepadCleanAllows() => Assert.Equal(Decision.ALLOW,Engine.Evaluate(P,Input("Explain a loop")).Decision);
    [Fact] public void LowSecretsAlwaysDetected() { var r=Engine.Evaluate(P,Input("password=synthetic-secret")); Assert.Equal(Decision.SANITIZE,r.Decision); Assert.DoesNotContain("synthetic-secret",r.OutgoingText); }
    [Fact] public void MandatoryKeywordsApplyAtLow() => Assert.Equal(Decision.BLOCK,Engine.Evaluate(P,Input("DEMO-PROHIBITED-PROJECT")).Decision);
    [Fact] public void ConfidentialVerifiedBlocks() => Assert.Equal(Decision.BLOCK,Engine.Evaluate(P,Input("hello","word",Confidence.VERIFIED,"Confidential")).Decision);
    [Fact] public void InferredPublicCannotBypassStrict() => Assert.Equal(Decision.REQUIRE_REVIEW,Engine.Evaluate(P,Input("hello","word",Confidence.INFERRED,"Public")).Decision);
    [Fact] public void VerifiedPublicInspected() => Assert.Equal(Decision.SANITIZE,Engine.Evaluate(P,Input("user@example.test","word",Confidence.VERIFIED,"Public")).Decision);
    [Theory][InlineData(Decision.BLOCK)][InlineData(Decision.REQUIRE_REVIEW)] public void UnknownFallback(Decision decision) => Assert.Equal(decision,Engine.Evaluate(P with{UnknownSource=decision},Input("hello")).Decision);
    [Fact] public void UnapprovedDestinationBlocked() => Assert.Equal(Decision.BLOCK,Engine.Evaluate(P,Input("hello") with{Destination="https://evil.test"}).Decision);
    [Fact] public void AbsentAndExpiredPolicyBlocks() { Assert.Equal(Decision.BLOCK,Engine.Evaluate(null,Input("hello")).Decision); Assert.Equal(Decision.BLOCK,Engine.Evaluate(P with{ExpiresAt=DateTimeOffset.UtcNow.AddMinutes(-1)},Input("hello")).Decision); }
    [Fact] public void MissingScannerAndRequiredAiBlock() { Assert.Equal(Decision.BLOCK,Engine.Evaluate(P,Input("hello") with{ScannerAvailable=false}).Decision); Assert.Equal(Decision.BLOCK,Engine.Evaluate(P with{RequireLocalAi=true},Input("hello")).Decision); }
    [Fact] public void CloudForbiddenRegardlessOfConsent() => Assert.Equal(Decision.BLOCK,Engine.Evaluate(P,Input("hello") with{Cloud=true}).Decision);
    [Fact] public void LogsKeepStructureAndIdentity() { var r=Engine.Evaluate(P,Input("12:01 ERROR api.internal at 10.1.2.3\n12:02 retry api.internal at 10.1.2.3","code")); Assert.Equal("12:01 ERROR [INTERNAL_HOST_1] at [IP_1]\n12:02 retry [INTERNAL_HOST_1] at [IP_1]",r.OutgoingText); }
    [Fact] public void InvalidIpv4NotDetected() => Assert.Empty(Engine.Scan("999.999.999.999",Level.HIGH,P));
    [Fact] public void UnicodeAndMultiline() { var r=Engine.Evaluate(P,Input("您好\nemail: user@example.test\n::1","code")); Assert.Contains("您好",r.OutgoingText); Assert.Equal(2,r.Findings.Length); }
    [Fact] public void LargeInputFailsClosed() => Assert.Equal(Decision.BLOCK,Engine.Evaluate(P,Input(new string('x',64001))).Decision);
    [Fact] public void PrivateKeyMultilineFullyRemoved() { var r=Engine.Evaluate(P,Input("-----BEGIN PRIVATE KEY-----\nsynthetic\n-----END PRIVATE KEY-----")); Assert.Equal("[REDACTED_SECRET]",r.OutgoingText); }
    [Fact] public void OverlappingSpansDoNotLeak() { var text="abcdefghijk"; var f=new[]{new Finding("1","EMAIL",0,6,"D","x","REDACT"),new Finding("2","SECRET",3,11,"D","x","REDACT")}; Assert.Equal("[REDACTED_SECRET]",Engine.Sanitize(text,f)); }
    [Fact] public void RescanStopsResidualProhibition() { var policy=P with{Patterns=[new("token-block",@"\[EMAIL_1\]","PROPRIETARY",true,true)]}; Assert.Equal(Decision.BLOCK,Engine.Evaluate(policy,Input("user@example.test","code")).Decision); }
    [Fact] public void PolicyValidationRejectsMalformed() { Assert.Throws<ArgumentException>(()=>(P with{SchemaVersion=9}).Validate()); Assert.Throws<ArgumentException>(()=>(P with{Destinations=["https://example.test/path"]}).Validate()); }
    [Fact] public void JsonRejectsMissingFieldsAndNumericEnums() { Assert.Throws<System.Text.Json.JsonException>(()=>Json.Read<Policy>("{}")); Assert.Throws<System.Text.Json.JsonException>(()=>Json.Read<Policy>(Json.Write(P).Replace("\"unknownSource\":\"ALLOW\"","\"unknownSource\":0"))); }
    [Fact] public void SignatureTamperWrongKeyRollbackAndExpiryRejected() {
        using var rsa=RSA.Create(2048); using var other=RSA.Create(2048); var signed=PolicySigning.Sign(P,rsa,"test");
        Assert.Equal(1,PolicySigning.Verify(signed,rsa,"test",1,DateTimeOffset.UtcNow).Version);
        Assert.Throws<CryptographicException>(()=>PolicySigning.Verify(signed,other,"test",1,DateTimeOffset.UtcNow));
        Assert.Throws<CryptographicException>(()=>PolicySigning.Verify(signed,rsa,"test",2,DateTimeOffset.UtcNow));
        Assert.Throws<CryptographicException>(()=>PolicySigning.Verify(signed,rsa,"test",1,DateTimeOffset.UtcNow.AddDays(9)));
        Assert.Throws<CryptographicException>(()=>PolicySigning.Verify(signed with{Payload=Convert.ToBase64String("{}"u8.ToArray())},rsa,"test",0,DateTimeOffset.UtcNow));
    }
    [Fact] public void SignedCachedPolicyWorksOffline() { using var rsa=RSA.Create(2048); var envelope=PolicySigning.Sign(P,rsa,"key"); var cache=PolicySigning.Verify(envelope,rsa,"key",1,DateTimeOffset.UtcNow); Assert.Equal(Decision.ALLOW,Engine.Evaluate(cache,Input("hello")).Decision); }
    [Fact] public void ForbiddenDirectoryRequiresProof() => Assert.Equal(Decision.REQUIRE_REVIEW,Engine.Evaluate(P with{BlockedDirectories=[@"C:\Private"]},Input("hello")).Decision);
    [Fact] public void ClipboardChangesAndStaleRecordsInvalidateProvenance() {
        var now=DateTimeOffset.UtcNow;
        Assert.True(Provenance.Matches(1,1,now,now,"abc","abc"));
        Assert.False(Provenance.Matches(1,2,now,now,"abc","abc"));
        Assert.False(Provenance.Matches(1,1,now.AddSeconds(-46),now,"abc","abc"));
        Assert.False(Provenance.Matches(1,1,now,now,"abc","def"));
        Assert.False(Provenance.Matches(1,1,now.AddSeconds(1),now,"abc","abc"));
    }
}
