package com.xebyte.headless;

import ghidra.framework.client.RepositoryAdapter;

import java.io.IOException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/** Readiness checks share one native probe; a hung RMI call never accumulates work. */
final class RepositoryHealthProbe implements AutoCloseable {
    // Leave room for TLS/RMI round trips on remote links, below the launcher's 3 s limit.
    private static final long WAIT_MILLIS = 1_000;
    private static final long CACHE_NANOS = TimeUnit.SECONDS.toNanos(1);

    private final ExecutorService worker = Executors.newSingleThreadExecutor(task -> {
        Thread thread = new Thread(task, "ghidra-mcp-repository-health");
        thread.setDaemon(true);
        return thread;
    });
    private RepositoryAdapter target;
    private Future<Sample> pending;

    private record Sample(boolean reachable, long expiresAt) {}

    boolean reachable(RepositoryAdapter repository) {
        Future<Sample> current = select(repository);
        if (current == null) return false;
        try {
            return current.get(WAIT_MILLIS, TimeUnit.MILLISECONDS).reachable();
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return false;
        } catch (ExecutionException | TimeoutException unavailable) {
            return false;
        }
    }

    private synchronized Future<Sample> select(RepositoryAdapter repository) {
        if (worker.isShutdown()) return null;
        if (pending != null) {
            // Don't cancel on an HTTP timeout: RMI may still be blocked in native I/O.
            if (!pending.isDone()) return target == repository ? pending : null;
            if (target == repository && pending.state() == Future.State.SUCCESS
                    && System.nanoTime() - pending.resultNow().expiresAt() < 0) {
                return pending;
            }
        }
        target = repository;
        pending = worker.submit(() -> {
            boolean reachable;
            try {
                // isConnected only checks for a cached handle. This is a real
                // repository read without enumerating files or loading a program.
                reachable = repository.isConnected() && repository.folderExists("/");
            } catch (IOException | IllegalStateException unavailable) {
                reachable = false;
            }
            return new Sample(reachable, System.nanoTime() + CACHE_NANOS);
        });
        return pending;
    }

    @Override
    public synchronized void close() {
        worker.shutdownNow();
    }
}
