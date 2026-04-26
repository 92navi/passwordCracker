package com.navi92.passwordCracker.attack.generators;

import com.navi92.passwordCracker.attack.AttackExecutor;
import com.navi92.passwordCracker.attack.Charset;

import java.util.List;
import java.util.function.Consumer;

public class ProfilingGenerator implements PasswordGenerator {

    private final List<String> personalData;
    private final BruteForceGenerator suffixGenerator;
    private final AttackExecutor executor; // nullable
    private volatile boolean stop = false;

    public ProfilingGenerator(List<String> personalData,
                              Charset suffixCharset,
                              int suffixLength,
                              AttackExecutor executor) {
        this.personalData = capitalize(personalData);
        this.suffixGenerator = new BruteForceGenerator(suffixCharset, suffixLength);
        this.executor = executor;
    }

    public ProfilingGenerator(List<String> personalData,
                              Charset suffixCharset,
                              int suffixLength) {
        this(personalData, suffixCharset, suffixLength, null);
    }

    @Override
    public void generate(Consumer<String> consumer) {
        int size = personalData.size();

        Consumer<String> stoppableConsumer = (a) -> {
            if (!stop) consumer.accept(a);
        };

        for (int length = 1; length <= size; length++) {
            for (int i = 0; i < size; i++) {

                final int startIndex = i;
                final int targetLength = length;

                if (executor == null) {
                    // Single-thread
                    boolean[] used = new boolean[size];
                    StringBuilder builder = new StringBuilder(32);

                    used[startIndex] = true;
                    builder.append(personalData.get(startIndex));

                    generateRecursive(targetLength, 1, used, builder, stoppableConsumer);
                } else {
                    // Multi-thread
                    executor.submit(() -> {
                        boolean[] used = new boolean[size];
                        StringBuilder builder = new StringBuilder(32);

                        used[startIndex] = true;
                        builder.append(personalData.get(startIndex));

                        generateRecursive(targetLength, 1, used, builder, stoppableConsumer);
                    });

                    executor.awaitCompletion();
                }
            }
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
        return AttackType.PROFILING;
    }

    private void generateRecursive(int targetLength,
                                   int depth,
                                   boolean[] used,
                                   StringBuilder builder,
                                   Consumer<String> consumer) {
        if (stop) return;

        if (depth == targetLength) {
            String base = builder.toString();

            suffixGenerator.generate(suffix -> {
                consumer.accept(base + suffix);
                consumer.accept(base.toLowerCase() + suffix);
            });
            return;
        }

        for (int i = 0; i < personalData.size(); i++) {
            if (stop) return;
            if (used[i]) continue;

            int prevLength = builder.length();

            builder.append(personalData.get(i));
            used[i] = true;

            generateRecursive(targetLength, depth + 1, used, builder, consumer);

            // backtrack
            used[i] = false;
            builder.setLength(prevLength);
        }
    }

    private List<String> capitalize(List<String> list) {
        return list.parallelStream().map((s) -> s.substring(0, 1).toUpperCase() + s.substring(1)).toList();
    }
}