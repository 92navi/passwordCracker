package com.navi92.passwordCracker.server.security;

import org.mindrot.jbcrypt.BCrypt;

public class BCryptEncoder implements PasswordEncoder {

    @Override
    public Credentials encode(String rawPassword) {
        String hash = BCrypt.hashpw(rawPassword, BCrypt.gensalt());
        return new Credentials(null, hash, null);
    }

    @Override
    public boolean matches(String rawPassword, Credentials stored) {
        return BCrypt.checkpw(rawPassword, stored.getPassword());
    }
}