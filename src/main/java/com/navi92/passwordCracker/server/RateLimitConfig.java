package com.navi92.passwordCracker.server;

public class RateLimitConfig {

    public final boolean enabled;

    public final int maxAttempts;
    public final long windowMs;
    public final long lockTimeMs;
    public final long baseDelayMs;

    public RateLimitConfig(boolean enabled,
                           int maxAttempts,
                           long windowMs,
                           long lockTimeMs,
                           long baseDelayMs) {
        this.enabled = enabled;
        this.maxAttempts = maxAttempts;
        this.windowMs = windowMs;
        this.lockTimeMs = lockTimeMs;
        this.baseDelayMs = baseDelayMs;
    }

    public static RateLimitConfig disabled() {
        return new RateLimitConfig(false, 0, 0, 0, 0);
    }

    public static RateLimitConfig defaultConfig() {
        return new RateLimitConfig(true, 5, 10_000, 10_000, 50);
    }
}