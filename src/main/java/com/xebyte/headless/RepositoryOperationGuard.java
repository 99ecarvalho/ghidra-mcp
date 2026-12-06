package com.xebyte.headless;

import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.ConsoleTaskMonitor;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Function;
import java.util.function.IntSupplier;
import java.util.function.Supplier;

/**
 * Bounds every Ghidra Server call made on behalf of an HTTP request.
 *
 * <p>An RMI call whose peer went silent (typically a client behind a firewall whose grant expired)
 * never returns on its own: the JDK has no response timeout by default, and a global one would cut the
 * repository's event long-poll. The operation therefore runs on a worker thread and the request waits for
 * it only while it makes progress: a stall is the time since the operation started or last reported
 * progress (the {@link #monitor()} that check-out/check-in/add receive ticks on every transferred
 * buffer). On a stall the guard closes the repository sockets so that the blocked worker unwinds and
 * releases its locks, and answers with a structured {@code repository_unreachable} result. It never
 * reports success for an operation it gave up on, and never retries one.
 *
 * <p>While an abandoned worker is still unwinding, new guarded operations are refused at once with
 * {@code repository_operation_pending} instead of queueing behind its locks.
 */
final class RepositoryOperationGuard {
    static final String UNREACHABLE = "repository_unreachable";
    static final String PENDING = "repository_operation_pending";

    private static final String STALL_ENV = "GHIDRA_MCP_REPOSITORY_STALL_SECONDS";
    private static final long DEFAULT_MUTATION_STALL_SECONDS = 60;
    private static final long DEFAULT_READ_STALL_SECONDS = 20;
    private static final long DEFAULT_HARD_CAP_SECONDS = 1200;
    private static final long ABORT_GRACE_MILLIS = 2000;
    private static final long REAP_INTERVAL_MILLIS = 500;
    private static final long REAP_LIMIT_MILLIS = 600_000;

    /** READ: short metadata calls. TRANSFER: may move data but changes no server state. MUTATION: changes server state. */
    enum Kind { READ, TRANSFER, MUTATION }

    private static final ThreadLocal<Operation> CURRENT = new ThreadLocal<>();

    private final long readStallNanos;
    private final long mutationStallNanos;
    private final long hardCapNanos;
    private final long graceMillis;
    private final IntSupplier abort;
    private final ActivityMonitor monitor = new ActivityMonitor();
    private Operation abandoned;

    /**
     * @param abort closes the repository's sockets and returns how many it closed
     */
    RepositoryOperationGuard(long readStallMillis, long mutationStallMillis, long hardCapMillis,
            long graceMillis, IntSupplier abort) {
        this.readStallNanos = TimeUnit.MILLISECONDS.toNanos(readStallMillis);
        this.mutationStallNanos = TimeUnit.MILLISECONDS.toNanos(mutationStallMillis);
        this.hardCapNanos = TimeUnit.MILLISECONDS.toNanos(hardCapMillis);
        this.graceMillis = graceMillis;
        this.abort = abort;
    }

    /** Production bounds; {@code GHIDRA_MCP_REPOSITORY_STALL_SECONDS} lowers the mutation stall (and reads with it). */
    static RepositoryOperationGuard fromEnvironment(IntSupplier abort) {
        long mutation = DEFAULT_MUTATION_STALL_SECONDS;
        String configured = System.getenv(STALL_ENV);
        if (configured != null && !configured.isBlank()) {
            try {
                long seconds = Long.parseLong(configured.trim());
                if (seconds > 0) mutation = seconds;
            } catch (NumberFormatException e) {
                Msg.warn(RepositoryOperationGuard.class, STALL_ENV + " is not a number; using the default");
            }
        }
        long read = Math.min(DEFAULT_READ_STALL_SECONDS, mutation);
        return new RepositoryOperationGuard(read * 1000, mutation * 1000,
            DEFAULT_HARD_CAP_SECONDS * 1000, ABORT_GRACE_MILLIS, abort);
    }

    /** Progress sink for the SDK calls of the running guarded operation; inert on other threads. */
    ConsoleTaskMonitor monitor() {
        return monitor;
    }

    /**
     * Run {@code body}, giving up when it stalls. A nested call on a worker thread runs inline,
     * under the outer operation's bound.
     *
     * @param failure turns a structured failure into the caller's result type
     */
    <T> T run(String operation, Kind kind, Supplier<T> body, Function<Map<String, Object>, T> failure) {
        if (CURRENT.get() != null) {
            return body.get();
        }
        synchronized (this) {
            if (abandoned != null) {
                if (abandoned.task.isDone()) {
                    abandoned = null;
                } else {
                    return failure.apply(pending(operation, abandoned));
                }
            }
        }
        Operation op = new Operation(operation, kind);
        FutureTask<T> task = new FutureTask<>(() -> {
            CURRENT.set(op);
            try {
                return body.get();
            } finally {
                CURRENT.remove();
            }
        });
        op.task = task;
        Thread worker = new Thread(task, "ghidra-mcp-repository-" + operation.replace(' ', '-'));
        worker.setDaemon(true);
        worker.start();

        long stallNanos = kind == Kind.READ ? readStallNanos : mutationStallNanos; // transfers tick the monitor
        boolean interrupted = false;
        try {
            while (true) {
                long now = System.nanoTime();
                long wait = Math.min(op.lastActivity - now + stallNanos, op.startedAt - now + hardCapNanos);
                if (wait <= 0) break;
                try {
                    return task.get(wait, TimeUnit.NANOSECONDS);
                } catch (TimeoutException stillRunning) {
                    // Re-evaluate: progress may have moved the deadline.
                } catch (ExecutionException failed) {
                    Throwable cause = failed.getCause();
                    if (cause instanceof RuntimeException runtime) throw runtime;
                    if (cause instanceof Error error) throw error;
                    throw new IllegalStateException(cause);
                } catch (InterruptedException e) {
                    interrupted = true;
                    break;
                }
            }
        } finally {
            if (interrupted) Thread.currentThread().interrupt();
        }
        return failure.apply(abandon(op, stallNanos, interrupted));
    }

    private Map<String, Object> abandon(Operation op, long stallNanos, boolean interrupted) {
        long now = System.nanoTime();
        long silentSeconds = Math.max(0, TimeUnit.NANOSECONDS.toSeconds(now - op.lastActivity));
        synchronized (this) {
            abandoned = op;
        }
        int closed = abort.getAsInt();
        // A worker that still holds a lock may reach another dead call while it unwinds (the SDK
        // verifies the connection after a failed call), so keep closing until it is gone.
        Thread reaper = new Thread(() -> reap(op), "ghidra-mcp-repository-reaper");
        reaper.setDaemon(true);
        reaper.start();
        boolean finished = false;
        try {
            op.task.get(graceMillis, TimeUnit.MILLISECONDS);
            finished = true;
        } catch (ExecutionException e) {
            finished = true;
        } catch (TimeoutException | InterruptedException e) {
            if (e instanceof InterruptedException) Thread.currentThread().interrupt();
        }
        Msg.warn(this, "Repository call '" + op.name + "' made no progress for " + silentSeconds
            + " s; aborted " + closed + " socket(s)");
        boolean mutation = op.kind == Kind.MUTATION;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("success", false);
        out.put("code", UNREACHABLE);
        out.put("operation", op.name);
        out.put("silent_seconds", silentSeconds);
        out.put("aborted_sockets", closed);
        out.put("operation_unwound", finished);
        if (mutation) {
            // The server may have acted before it went silent (a checkout it created is not recorded locally).
            out.put("mutation_may_have_applied", true);
            out.put("do_not_replay", true);
        }
        out.put("error", "The repository did not answer " + (interrupted ? "(request interrupted) " : "for "
            + silentSeconds + " s ") + "during '" + op.name + "'; the call was aborted and its outcome is unknown.");
        out.put("hint", "Refresh admission to the server (SPA: ./tke ghidra-mcp access), then inspect "
            + "get_program_version_control_status before retrying"
            + (mutation ? "; a checkout, check-in or release is never retried automatically, and a "
                + "server checkout that this project did not record is reported as orphaned_server_checkout "
                + "and released with release_orphaned_checkout." : "."));
        return out;
    }

    private void reap(Operation op) {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(REAP_LIMIT_MILLIS);
        try {
            while (!op.task.isDone() && System.nanoTime() - deadline < 0) {
                Thread.sleep(REAP_INTERVAL_MILLIS);
                if (!op.task.isDone()) abort.getAsInt();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        if (!op.task.isDone()) {
            Msg.error(this, "Repository call '" + op.name + "' is still blocked after "
                + (REAP_LIMIT_MILLIS / 1000) + " s; further repository calls stay refused until it ends");
        }
    }

    private Map<String, Object> pending(String operation, Operation previous) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("success", false);
        out.put("code", PENDING);
        out.put("operation", operation);
        out.put("pending_operation", previous.name);
        out.put("mutation_applied", false);
        out.put("error", "An aborted repository call ('" + previous.name + "') has not finished unwinding; "
            + "'" + operation + "' was not started.");
        out.put("hint", "Wait a few seconds, refresh admission to the server (SPA: ./tke ghidra-mcp access) "
            + "and inspect get_program_version_control_status before retrying.");
        return out;
    }

    private static final class Operation {
        final String name;
        final Kind kind;
        final long startedAt = System.nanoTime();
        volatile long lastActivity = startedAt;
        FutureTask<?> task;

        Operation(String name, Kind kind) {
            this.name = name;
            this.kind = kind;
        }
    }

    /** Reports SDK progress to the operation running on the calling thread. */
    private static final class ActivityMonitor extends ConsoleTaskMonitor {
        private static void touch() {
            Operation op = CURRENT.get();
            if (op != null) op.lastActivity = System.nanoTime();
        }

        @Override
        public void setMessage(String message) {
            touch();
            super.setMessage(message);
        }

        @Override
        public void setProgress(long value) {
            touch();
            super.setProgress(value);
        }

        @Override
        public void incrementProgress(long incrementAmount) {
            touch();
            super.incrementProgress(incrementAmount);
        }

        @Override
        public void initialize(long max) {
            touch();
            super.initialize(max);
        }

        @Override
        public void setMaximum(long max) {
            touch();
            super.setMaximum(max);
        }

        @Override
        public void checkCancelled() throws CancelledException {
            touch();
            super.checkCancelled();
        }
    }
}
