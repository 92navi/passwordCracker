package com.navi92.passwordCracker.attack.generators;

import com.navi92.passwordCracker.attack.AttackExecutor;
import com.navi92.passwordCracker.attack.util.DictionaryLoader;

import java.io.IOException;
import java.util.function.Consumer;

public class DictionaryGenerator implements PasswordGenerator {

    private final DictionaryLoader dictionaryLoader;
    private final AttackExecutor executor; // nullable
    private volatile boolean stop = false;

    public DictionaryGenerator(DictionaryLoader dictionaryLoader, AttackExecutor executor) {

        this.dictionaryLoader = dictionaryLoader;
        this.executor = executor;
    }

    public DictionaryGenerator(DictionaryLoader dictionaryLoader) {
        this(dictionaryLoader, null);
    }

    @Override
    public void generate(Consumer<String> consumer) {
        Consumer<String> stoppableConsumer = (a) -> {
            if (!stop) consumer.accept(a);
        };

        if (executor == null) {
            // Single-thread
            try {
                dictionaryLoader.stream(stoppableConsumer, stop);
            } catch (IOException e) {
                IO.println("Failed to load dictionary, aborting.");
            }
            return;
        }

        // Multi-thread
        try {
            dictionaryLoader.streamParallel(stoppableConsumer, executor);
            executor.awaitCompletion();
        } catch (IOException e) {
            IO.println("Failed to load dictionary, aborting.");
        }
    }

    @Override
    public void stop() {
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
        return AttackType.DICTIONARY;
    }
}
