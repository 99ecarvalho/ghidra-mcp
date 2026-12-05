package com.xebyte.headless;

import ghidra.framework.client.RepositoryAdapter;
import ghidra.framework.model.Project;

import java.io.IOException;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

/** Samples the shared repository off the HTTP pool, even when no health clients are polling. */
final class RepositoryHealthProbe implements AutoCloseable {
    private static final long REFRESH_SECONDS = 1;
    private static final long MAX_AGE_NANOS = TimeUnit.SECONDS.toNanos(3);
    private static final long INITIAL_RECONNECT_SECONDS = 2;
    private static final long MAX_RECONNECT_SECONDS = 30;

    private final ScheduledExecutorService worker = Executors.newSingleThreadScheduledExecutor(task -> {
        Thread thread = new Thread(task, "ghidra-mcp-repository-health");
        thread.setDaemon(true);
        return thread;
    });
    private volatile Sample lastSuccess;

    // Worker-owned retry state, scoped to the active shared project.
    private Project retryProject;
    private long failedAt;
    private long retryDelaySeconds;

    private record Sample(Project project, long completedAt) {}

    void start(Supplier<Project> activeProject) {
        // Fixed delay: a stuck native call occupies only this worker and never queues another probe.
        worker.scheduleWithFixedDelay(() -> refresh(activeProject), 0, REFRESH_SECONDS, TimeUnit.SECONDS);
    }

    boolean reachable(Project project) {
        Sample sample = lastSuccess;
        return sample != null && sample.project() == project
            && System.nanoTime() - sample.completedAt() < MAX_AGE_NANOS;
    }

    private void refresh(Supplier<Project> activeProject) {
        Project project = activeProject.get();
        if (retryProject != project) {
            retryProject = project;
            retryDelaySeconds = 0;
        }
        boolean attemptedReconnect = false;
        try {
            RepositoryAdapter repository = project == null ? null : project.getProjectData().getRepository();
            // Once the SDK drops its handle, folderExists has nothing to recover.
            // Reconnect on this worker, and space out failed logins/network calls during an outage.
            if (repository != null && !repository.isConnected()) {
                lastSuccess = null;
                if (retryDelaySeconds != 0
                        && System.nanoTime() - failedAt < TimeUnit.SECONDS.toNanos(retryDelaySeconds)) {
                    return;
                }
                attemptedReconnect = true;
                repository.connect();
            }
            if (repository != null && repository.isConnected() && repository.folderExists("/")) {
                retryDelaySeconds = 0;
                lastSuccess = new Sample(project, System.nanoTime());
                return;
            }
        } catch (IOException | RuntimeException unavailable) {
            // Report failure without stopping future samples (including during a project close).
        }
        if (attemptedReconnect) {
            failedAt = System.nanoTime();
            retryDelaySeconds = retryDelaySeconds == 0 ? INITIAL_RECONNECT_SECONDS
                : Math.min(MAX_RECONNECT_SECONDS, retryDelaySeconds * 2);
        }
        lastSuccess = null;
    }

    @Override
    public void close() {
        worker.shutdownNow();
    }
}
