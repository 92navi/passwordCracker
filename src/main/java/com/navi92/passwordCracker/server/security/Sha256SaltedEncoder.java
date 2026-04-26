package com.navi92.passwordCracker.server.security;

import org.apache.shiro.crypto.RandomNumberGenerator;
import org.apache.shiro.crypto.SecureRandomNumberGenerator;
import org.apache.shiro.crypto.hash.Sha256Hash;

public class Sha256SaltedEncoder implements PasswordEncoder {

    private static final RandomNumberGenerator rng = new SecureRandomNumberGenerator();

    @Override
    public Credentials encode(String rawPassword) {
        var saltBytes = rng.nextBytes();
        String salt = saltBytes.toHex();

        String hash = new Sha256Hash(rawPassword, salt).toBase64();

        return new Credentials(null, hash, salt);
    }

    @Override
    public boolean matches(String rawPassword, Credentials stored) {
        String hash = new Sha256Hash(rawPassword, stored.getSalt()).toBase64();
        return hash.equals(stored.getPassword());
    }
}