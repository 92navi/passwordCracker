package com.navi92.passwordCracker.attack.generators;

import java.util.function.Consumer;

public interface PasswordGenerator {
    void generate(Consumer<String> consumer);

    void stop();

    void reset();

    boolean isStopped();

    AttackType getType();
}
