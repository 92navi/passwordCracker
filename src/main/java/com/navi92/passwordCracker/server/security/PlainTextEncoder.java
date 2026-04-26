package com.navi92.passwordCracker.server.security;

public class PlainTextEncoder implements PasswordEncoder {

    @Override
    public Credentials encode(String rawPassword) {
        return new Credentials(null, rawPassword, null);
    }

    @Override
    public boolean matches(String rawPassword, Credentials stored) {
        return rawPassword.equals(stored.getPassword());
    }
}