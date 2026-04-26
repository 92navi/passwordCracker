package com.navi92.passwordCracker.attack.generators;

import com.navi92.passwordCracker.attack.AttackExecutor;
import com.navi92.passwordCracker.attack.Charset;
import com.navi92.passwordCracker.attack.util.DictionaryLoader;

import java.io.IOException;
import java.util.function.Consumer;

public class HybridGenerator implements PasswordGenerator {

    private final DictionaryLoader dictionaryLoader;
    private final Charset charset;
    private final int maxLength;
    private final AttackExecutor executor; // nullable
    private volatile boolean stop = false;

    public HybridGenerator(DictionaryLoader dictionaryLoader,
                           Charset charset,
                           int maxLength,
                           AttackExecutor executor) {
        this.dictionaryLoader = dictionaryLoader;
        this.charset = charset;
        this.maxLength = maxLength;
        this.executor = executor;
    }

    public HybridGenerator(DictionaryLoader dictionaryLoader,
                           Charset charset,
                           int maxLength) {
        this(dictionaryLoader, charset, maxLength, null);
    }

    @Override
    public void generate(Consumer<String> consumer) {
        Consumer<String> stoppableConsumer = (a) -> {
            if (!stop) consumer.accept(a);
        };

        if (executor == null) {
            // Single-thread mode
            BruteForceGenerator brute = new BruteForceGenerator(charset, maxLength, null);

            try {
                dictionaryLoader.stream(base -> {
                    brute.generate(suffix -> stoppableConsumer.accept(base + suffix));
                }, stop);
            } catch (IOException e) {
                IO.println("Failed to load dictionary, aborting.");
            }

            return;
        }

        // Multi-thread mode
        try {
            dictionaryLoader.streamParallel(base -> {

                // Each worker gets its own brute generator
                BruteForceGenerator brute = new BruteForceGenerator(charset, maxLength, null);

                brute.generate(suffix -> stoppableConsumer.accept(base + suffix));

            }, executor);

            executor.awaitCompletion();
        } catch (IOException e) {
            IO.println("Failed to load dictionary, aborting.");
        }
    }

    @Override
    public void stop() {
        if (executor != null) executor.shutdown();
        stop = true;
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
        return AttackType.HYBRID;
    }
}