namespace ContextShield.Core;

public static class PolicyDefaults {
    public static Policy Create(Level level) {
        if (!Enum.IsDefined(level)) throw new ArgumentOutOfRangeException(nameof(level));
        var baseline = new Policy();
        return baseline with {
            Id = "default-" + level.ToString().ToLowerInvariant(),
            Applications = baseline.Applications.ToDictionary(x => x.Key, _ => level),
            UnknownSource = level switch {
                Level.LOW => Decision.ALLOW,
                Level.HIGH => Decision.REQUIRE_REVIEW,
                _ => Decision.BLOCK
            },
            AllowSanitization = level != Level.STRICT,
            AllowCloud = false,
            RequireLocalAi = false
        };
    }
}
