package com.navi92.passwordCracker.server.security;

import org.apache.shiro.crypto.hash.Sha256Hash;

public class Sha256Encoder implements PasswordEncoder {

    @Override
    public Credentials encode(String rawPassword) {
        String hash = new Sha256Hash(rawPassword).toBase64();
        return new Credentials(null, hash, null);
    }

    @Override
    public boolean matches(String rawPassword, Credentials stored) {
        String hash = new Sha256Hash(rawPassword).toBase64();
        return hash.equals(stored.getPassword());
    }
}