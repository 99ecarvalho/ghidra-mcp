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

    private final ScheduledExecutorService worker = Executors.newSingleThreadScheduledExecutor(task -> {
        Thread thread = new Thread(task, "ghidra-mcp-repository-health");
        thread.setDaemon(true);
        return thread;
    });
    private volatile Sample lastSuccess;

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
        try {
            RepositoryAdapter repository = project == null ? null : project.getProjectData().getRepository();
            // After a full disconnect the SDK clears its handle, so folderExists
            // has nothing to recover. Reconnect on this worker, never on HTTP threads.
            if (repository != null && !repository.isConnected()) {
                repository.connect();
            }
            if (repository != null && repository.isConnected() && repository.folderExists("/")) {
                lastSuccess = new Sample(project, System.nanoTime());
                return;
            }
        } catch (IOException | RuntimeException unavailable) {
            // Report failure without stopping future samples (including during a project close).
        }
        lastSuccess = null;
    }

    @Override
    public void close() {
        worker.shutdownNow();
    }
}
