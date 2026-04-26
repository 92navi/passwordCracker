package com.navi92.passwordCracker.server.security;

public interface PasswordEncoder {

    Credentials encode(String rawPassword);

    boolean matches(String rawPassword, Credentials stored);
}