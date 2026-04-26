package com.navi92.passwordCracker.attack.generators;

import com.navi92.passwordCracker.attack.AttackExecutor;
import com.navi92.passwordCracker.attack.Charset;

import java.util.function.Consumer;

public class BruteForceGenerator implements PasswordGenerator {

    private final char[] charset;
    private final int maxLength;
    private final AttackExecutor executor; // nullable
    private volatile boolean stop = false;

    public BruteForceGenerator(Charset charset, int maxLength, AttackExecutor executor) {
        this.charset = charset.charArray();
        this.maxLength = maxLength;
        this.executor = executor;
    }

    public BruteForceGenerator(Charset charset, int maxLength) {
        this(charset, maxLength, null);
    }

    @Override
    public void generate(Consumer<String> consumer) {
        Consumer<String> stoppableConsumer = (a) -> {
            if (!stop) consumer.accept(a);
        };

        for (int length = 1; length <= maxLength; length++) {
            if (stop) break; // Early exit if stopped
            generateLength(length, stoppableConsumer);
        }

        if (executor != null && !stop) {
            executor.awaitCompletion();
        }
    }

    @Override
    public void stop() {
        stop = true;
        if (executor != null) executor.shutdown();
    }

    @Override
    public void reset() {
        if (!stop) return;
        if (executor != null) executor.reset();
        stop = false;
    }

    @Override
    public boolean isStopped() {
        return stop;
    }

    @Override
    public AttackType getType() {
        return AttackType.BRUTE_FORCE;
    }

    private void generateLength(int length, Consumer<String> consumer) {
        if (executor == null) {
            // Single-thread
            char[] buffer = new char[length];
            generateRecursive(0, buffer, consumer);
        } else {
            // Multi-thread
            for (char c : charset) {
                if (stop) break; // Don't submit more tasks if stopped
                executor.submit(() -> {
                    char[] buffer = new char[length];
                    buffer[0] = c;
                    generateRecursive(1, buffer, consumer);
                });
            }
        }
    }

    private void generateRecursive(int depth,
                                   char[] buffer,
                                   Consumer<String> consumer) {
        if (stop) return;

        if (depth == buffer.length) {
            consumer.accept(new String(buffer));
            return;
        }

        for (char c : charset) {
            if (stop) return;
            buffer[depth] = c;
            generateRecursive(depth + 1, buffer, consumer);
        }
    }
}
