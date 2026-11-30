namespace ContextShield.Core;
public static class Provenance {
    public static bool Matches(uint recordedSequence, uint currentSequence, DateTimeOffset recordedAt, DateTimeOffset now, string recordedFingerprint, string currentFingerprint) =>
        recordedSequence == currentSequence && now >= recordedAt && now - recordedAt < TimeSpan.FromSeconds(45) && recordedFingerprint == currentFingerprint;
}
