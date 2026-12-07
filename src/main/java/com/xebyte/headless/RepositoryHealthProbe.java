package com.xebyte.headless;

import ghidra.framework.client.RepositoryAdapter;
import ghidra.framework.model.Project;
import ghidra.util.Msg;

import javax.security.auth.login.LoginException;
import java.io.IOException;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

/**
 * Samples the shared repository off the HTTP pool, even when no health clients are polling.
 *
 * <p>A sample that waits on a silent route (a firewall that dropped the connection) has its sockets
 * closed after {@link #STALL_MILLIS} by the guard's watch, so that the worker is free for the next
 * sample and health recovers as soon as the route returns, instead of staying stuck on a connection the
 * operating system gives up on after many minutes. Health is already {@code unavailable} by then: a
 * sample older than three seconds is not a success.
 */
final class RepositoryHealthProbe implements AutoCloseable {
    private static final long REFRESH_SECONDS = 1;
    private static final long MAX_AGE_NANOS = TimeUnit.SECONDS.toNanos(3);
    private static final long NETWORK_RECONNECT_SECONDS = 2;
    private static final long MAX_LOGIN_RECONNECT_SECONDS = 30;
    private static final long STALL_MILLIS = 10_000;

    private final ScheduledExecutorService worker = Executors.newSingleThreadScheduledExecutor(task -> {
        Thread thread = new Thread(task, "ghidra-mcp-repository-health");
        thread.setDaemon(true);
        return thread;
    });
    private final RepositoryOperationGuard guard;
    private volatile Sample lastSuccess;
    private boolean lastSampleAborted;

    // Worker-owned retry state, scoped to the active shared project.
    private Project retryProject;
    private long failedAt;
    private long retryDelaySeconds;
    private long loginDelaySeconds;

    private record Sample(Project project, long completedAt) {}

    RepositoryHealthProbe(RepositoryOperationGuard guard) {
        this.guard = guard;
    }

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
        long stall = Math.min(STALL_MILLIS, guard.readStallMillis());
        try (RepositoryOperationGuard.Watch watch = guard.watch("Repository health probe", stall)) {
            sample(activeProject);
            // Report an outage once, not every sample: the route stays down for as long as it stays down.
            boolean aborted = watch.abortResult() != null;
            if (aborted && !lastSampleAborted) {
                Msg.warn(this, "Repository health sample aborted: the route to the server is silent");
            }
            lastSampleAborted = aborted;
        }
    }

    private void sample(Supplier<Project> activeProject) {
        Project project = activeProject.get();
        if (retryProject != project) {
            retryProject = project;
            retryDelaySeconds = 0;
            loginDelaySeconds = 0;
        }
        boolean attemptedReconnect = false;
        boolean loginRejected = false;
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
                loginDelaySeconds = 0;
                lastSuccess = new Sample(project, System.nanoTime());
                return;
            }
        } catch (IOException | RuntimeException unavailable) {
            loginRejected = isLoginRejection(unavailable);
        }
        if (attemptedReconnect) {
            failedAt = System.nanoTime();
            loginDelaySeconds = loginRejected
                ? Math.min(MAX_LOGIN_RECONNECT_SECONDS, Math.max(NETWORK_RECONNECT_SECONDS, loginDelaySeconds * 2))
                : 0;
            retryDelaySeconds = loginRejected ? loginDelaySeconds : NETWORK_RECONNECT_SECONDS;
        }
        lastSuccess = null;
    }

    private static boolean isLoginRejection(Throwable failure) {
        // RepositoryServerAdapter wraps the SDK's rejected login as the cause of NotConnectedException.
        for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
            if (cause instanceof LoginException) return true;
        }
        return false;
    }

    @Override
    public void close() {
        worker.shutdownNow();
    }
}
