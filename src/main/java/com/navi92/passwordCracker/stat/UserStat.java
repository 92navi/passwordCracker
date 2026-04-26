package com.navi92.passwordCracker.stat;

public record UserStat(String username, String password, long attempts, long timeMillis, boolean success) {
}
