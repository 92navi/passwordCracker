package com.navi92.passwordCracker.attack;

public enum Charset {
    DECIMAL("1234567890"),
    ALPHABETICAL("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"),
    ALPHABETICAL_LOWER("abcdefghijklmnopqrstuvwxyz"),
    ALPHABETICAL_UPPER("ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
    SYMBOL("!@#$%^&*"),
    FULL("1234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ!@#$%^&*");

    private final String sequence;

    Charset(String sequence) {
        this.sequence = sequence;
    }

    public char[] charArray() {
        return sequence.toCharArray();
    }

    @Override
    public String toString() {
        return sequence;
    }
}
