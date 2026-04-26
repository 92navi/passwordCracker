package com.navi92.passwordCracker.server.security;

public class PasswordEncoderFactory {

    public static PasswordEncoder getEncoder(EncodingType type) {
        return switch (type) {
            case PLAIN -> new PlainTextEncoder();
            case SHA256 -> new Sha256Encoder();
            case SHA256_SALT -> new Sha256SaltedEncoder();
            case BCRYPT -> new BCryptEncoder();
        };
    }
}