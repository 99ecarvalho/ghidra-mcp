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
 *
 * <p>Closing the sample's socket is not harmless: the SDK takes the failed call for a lost connection,
 * checks the server, and when the check cannot get through either (the watch refuses new sockets for the
 * thread until the sample is over) drops the session, which invalidates the remote buffers of every open
 * Program. So the bound is the time the Ghidra Server itself keeps a client that has gone quiet. The server
 * disposes a repository handle when its client did not come back for events between two consecutive checks
 * ({@code RepositoryHandleImpl.checkHandle}, every {@code CLIENT_CHECK_PERIOD} = 30 s), i.e. after 30 to
 * 60 s of silence depending on where the stall falls between the checks. A shorter stall leaves the
 * connections, which resume when the route returns, and the session intact; a longer one has most likely
 * cost the session on the server side anyway. 45 s sits in the middle of that range.
 */
final class RepositoryHealthProbe implements AutoCloseable {
    private static final long REFRESH_SECONDS = 1;
    private static final long MAX_AGE_NANOS = TimeUnit.SECONDS.toNanos(3);
    private static final long NETWORK_RECONNECT_SECONDS = 2;
    private static final long MAX_LOGIN_RECONNECT_SECONDS = 30;
    private static final long STALL_MILLIS = 45_000;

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

    /** The silence after which a sample gives up: the server's tolerance, or the configured stall bound if lower. */
    static long stallMillis(RepositoryOperationGuard guard) {
        return Math.min(STALL_MILLIS, guard.transferStallMillis());
    }

    private void refresh(Supplier<Project> activeProject) {
        long stall = stallMillis(guard);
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
