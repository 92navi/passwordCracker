package com.navi92.passwordCracker.attack.generators;

public enum AttackType {
    BRUTE_FORCE("Brute Force"),
    DICTIONARY("Dictionary"),
    HYBRID("Hybrid"),
    PROFILING("Profiling");

    private final String displayName;

    AttackType(String displayName) {
        this.displayName = displayName;
    }

    public String getDisplayName() {
        return displayName;
    }
}