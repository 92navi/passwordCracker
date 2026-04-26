package com.navi92.passwordCracker.attack;

import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

public class AttackExecutor {

    private final int cores = Runtime.getRuntime().availableProcessors();
    private ThreadPoolExecutor pool;

    public AttackExecutor() {
        createExecutor();
    }

    public void submit(Runnable task) {
        pool.submit(task);
    }

    public void awaitCompletion() {
        while (pool.getActiveCount() > 0 || pool.getQueue().size() > 0) {
            try {
                Thread.sleep(1);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }

    public void reset() {
        pool.shutdownNow();
        createExecutor();
    }

    public void shutdown() {
        pool.shutdownNow();
    }

    private void createExecutor() {
        this.pool = new ThreadPoolExecutor(
                cores,
                cores,
                0L,
                TimeUnit.MILLISECONDS,
                new LinkedBlockingQueue<>(),
                new ThreadPoolExecutor.AbortPolicy()
        );
    }
}
