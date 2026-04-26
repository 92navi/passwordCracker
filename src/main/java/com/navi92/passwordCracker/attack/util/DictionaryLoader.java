package com.navi92.passwordCracker.attack.util;

import com.navi92.passwordCracker.attack.AttackExecutor;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

public class DictionaryLoader {

    private final Path path;

    public DictionaryLoader(Path path) {
        this.path = path;
    }

    public void stream(Consumer<String> consumer, boolean stop) throws IOException {
        try (BufferedReader reader = Files.newBufferedReader(path)) {
            String line;
            while ((line = reader.readLine()) != null && !stop) {
                if (!line.isEmpty()) {
                    consumer.accept(line);
                }
            }
        }
    }

    public void streamParallel(Consumer<String> consumer, AttackExecutor executor) throws IOException {
        final int CHUNK_SIZE = 2048; // tune this (1024–8192 usually good)

        try (BufferedReader reader = Files.newBufferedReader(path)) {
            String line;
            List<String> chunk = new ArrayList<>(CHUNK_SIZE);

            while ((line = reader.readLine()) != null) {
                if (!line.isEmpty()) {
                    chunk.add(line);
                }

                if (chunk.size() >= CHUNK_SIZE) {
                    submitChunk(chunk, consumer, executor);
                    chunk = new ArrayList<>(CHUNK_SIZE); // avoid reuse issues
                }
            }

            if (!chunk.isEmpty()) {
                submitChunk(chunk, consumer, executor);
            }
        }
    }

    private void submitChunk(List<String> chunk,
                             Consumer<String> consumer,
                             AttackExecutor executor) {

        try {
            executor.submit(() -> {
                for (String line : chunk) {
                    if (Thread.currentThread().isInterrupted()) return;
                    consumer.accept(line);
                }
            });
        } catch (Exception e) {
            IO.println("Failed to submit chunk: " + e.getMessage());
        }
    }
}