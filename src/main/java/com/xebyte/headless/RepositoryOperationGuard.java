package com.xebyte.headless;

import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.ConsoleTaskMonitor;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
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
 *
 * <p>Bytes that move on a repository socket count as progress too: the SDK reports no progress for the
 * upload of a new file or for a lazy page fetch, so a slow link that keeps moving data must not look
 * like a silent one. Work that runs on a thread the guard did not start (the HTTP request thread of a
 * read, the repository health probe) is bounded by {@link #watch}: the thread keeps running, and when it
 * sits inside one socket call without a single byte for the stall time, only the sockets it waits on are
 * closed.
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
    private static final long WATCH_POLL_MILLIS = 250;
    private static final long REAP_LIMIT_MILLIS = 600_000;

    /**
     * What the guard knows about repository socket traffic, per thread. The production implementation is
     * {@link TrackingSSLSocketFactory}; none means progress is reported only through {@link #monitor()}.
     */
    interface SocketActivity {
        /** Time the thread has spent inside one socket call that has not returned; 0 when it is in none. */
        long blockedNanos(Thread thread);

        /** {@link System#nanoTime()} at which bytes last moved for the thread, or {@link Long#MIN_VALUE}. */
        long lastProgressNanos(Thread thread);

        /** Close the sockets the thread has been blocked on for at least {@code minBlockedNanos}; returns how many. */
        int abortBlocked(Thread thread, long minBlockedNanos);

        /** The thread may use sockets again. */
        void release(Thread thread);

        SocketActivity NONE = new SocketActivity() {
            @Override public long blockedNanos(Thread thread) { return 0; }
            @Override public long lastProgressNanos(Thread thread) { return Long.MIN_VALUE; }
            @Override public int abortBlocked(Thread thread, long minBlockedNanos) { return 0; }
            @Override public void release(Thread thread) { }
        };

        SocketActivity TRACKED = new SocketActivity() {
            @Override public long blockedNanos(Thread thread) {
                return TrackingSSLSocketFactory.blockedNanos(thread);
            }
            @Override public long lastProgressNanos(Thread thread) {
                return TrackingSSLSocketFactory.lastProgressNanos(thread);
            }
            @Override public int abortBlocked(Thread thread, long minBlockedNanos) {
                return TrackingSSLSocketFactory.abortBlocked(thread, minBlockedNanos);
            }
            @Override public void release(Thread thread) {
                TrackingSSLSocketFactory.release(thread);
            }
        };
    }

    /** READ: short metadata calls. TRANSFER: may move data but changes no server state. MUTATION: changes server state. */
    enum Kind { READ, TRANSFER, MUTATION }

    private static final ThreadLocal<Operation> CURRENT = new ThreadLocal<>();

    private final long readStallNanos;
    private final long mutationStallNanos;
    private final long hardCapNanos;
    private final long graceMillis;
    private final IntSupplier abort;
    private final SocketActivity sockets;
    private final long pollMillis;
    private final ActivityMonitor monitor = new ActivityMonitor();
    private final Set<Watch> watches = new LinkedHashSet<>();
    private Thread watcher;
    private Operation abandoned;

    /**
     * @param abort closes the repository's sockets and returns how many it closed
     */
    RepositoryOperationGuard(long readStallMillis, long mutationStallMillis, long hardCapMillis,
            long graceMillis, IntSupplier abort) {
        this(readStallMillis, mutationStallMillis, hardCapMillis, graceMillis, abort, SocketActivity.NONE);
    }

    /**
     * @param sockets per-thread socket traffic: progress for guarded operations, stall detection for {@link #watch}
     */
    RepositoryOperationGuard(long readStallMillis, long mutationStallMillis, long hardCapMillis,
            long graceMillis, IntSupplier abort, SocketActivity sockets) {
        this.sockets = sockets;
        this.pollMillis = Math.max(20, Math.min(WATCH_POLL_MILLIS, readStallMillis / 4));
        this.readStallNanos = TimeUnit.MILLISECONDS.toNanos(readStallMillis);
        this.mutationStallNanos = TimeUnit.MILLISECONDS.toNanos(mutationStallMillis);
        this.hardCapNanos = TimeUnit.MILLISECONDS.toNanos(hardCapMillis);
        this.graceMillis = graceMillis;
        this.abort = abort;
    }

    /** Production bounds; {@code GHIDRA_MCP_REPOSITORY_STALL_SECONDS} lowers the mutation stall (and reads with it). */
    static RepositoryOperationGuard fromEnvironment(IntSupplier abort, SocketActivity sockets) {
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
            DEFAULT_HARD_CAP_SECONDS * 1000, ABORT_GRACE_MILLIS, abort, sockets);
    }

    /** The bound for a read, see {@link #watch}. */
    long readStallMillis() {
        return TimeUnit.NANOSECONDS.toMillis(readStallNanos);
    }

    /** The bound for operations that move data or change the server, see {@link #run}. */
    long transferStallMillis() {
        return TimeUnit.NANOSECONDS.toMillis(mutationStallNanos);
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
        op.worker = worker;
        worker.start();

        long stallNanos = kind == Kind.READ ? readStallNanos : mutationStallNanos; // transfers tick the monitor
        boolean interrupted = false;
        try {
            while (true) {
                long now = System.nanoTime();
                op.noteSocketProgress(sockets.lastProgressNanos(worker));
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

    /**
     * Bound the repository traffic of the calling thread without moving the work to another thread: a read
     * of an open versioned Program fetches database pages from the server on the request thread, and the
     * repository health probe calls the server on its own thread. When the thread waits inside one socket
     * call for {@code stallMillis} without a byte, the watchdog closes the sockets it waits on, which
     * frees it with an I/O error, and the watch reports {@code repository_unreachable}
     * ({@link Watch#abortResult()}). Sockets of other threads, including the repository event long-poll,
     * are not touched, and the thread cannot start a new connection until the watch is closed.
     * Threads that are not blocked on a socket (a long decompilation) are never aborted.
     *
     * <p>A thread the guard itself runs (see {@link #run}) is bounded by that call; watching it is a no-op.
     */
    Watch watch(String operation, long stallMillis) {
        Watch watch = new Watch(operation, Thread.currentThread(), TimeUnit.MILLISECONDS.toNanos(stallMillis));
        if (CURRENT.get() != null) return watch;
        synchronized (watches) {
            watches.add(watch);
            if (watcher == null) {
                watcher = new Thread(this::watchLoop, "ghidra-mcp-repository-watchdog");
                watcher.setDaemon(true);
                watcher.start();
            }
            watches.notifyAll();
        }
        return watch;
    }

    /** {@link #watch} with the bound for reads. */
    Watch watchRead(String operation) {
        return watch(operation, readStallMillis());
    }

    private void watchLoop() {
        try {
            while (true) {
                List<Watch> active;
                synchronized (watches) {
                    while (watches.isEmpty()) watches.wait();
                    active = new ArrayList<>(watches);
                }
                for (Watch watch : active) watch.check();
                synchronized (watches) {
                    if (!watches.isEmpty()) watches.wait(pollMillis);
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static final int BLOCKED_IN_FRAMES = 60;
    private static final int BLOCKED_IN_REPLY_FRAMES = 25;

    /** The frames of a stack as {@code class.method(File:line)}: code locations only, no arguments or values. */
    static List<String> frames(StackTraceElement[] stack) {
        List<String> out = new ArrayList<>();
        for (StackTraceElement frame : stack) {
            if (out.size() >= BLOCKED_IN_FRAMES) break;
            out.add(frame.getClassName() + "." + frame.getMethodName()
                + "(" + frame.getFileName() + ":" + frame.getLineNumber() + ")");
        }
        return out;
    }

    /** A thread under {@link #watch}; close it when the bounded work ends. */
    final class Watch implements AutoCloseable {
        private final String operation;
        private final Thread thread;
        private final long stallNanos;
        private Map<String, Object> aborted;
        private boolean closed;

        private Watch(String operation, Thread thread, long stallNanos) {
            this.operation = operation;
            this.thread = thread;
            this.stallNanos = stallNanos;
        }

        // Held across the abort: the freed thread asks for the result at once, and must find it.
        private synchronized void check() {
            if (aborted != null || closed) return;
            long blocked = sockets.blockedNanos(thread);
            if (blocked < stallNanos) return;
            // Read before the sockets are closed: after the abort the thread unwinds and the frames are gone.
            List<String> blockedIn = frames(thread.getStackTrace());
            int closedSockets = sockets.abortBlocked(thread, stallNanos);
            if (closedSockets == 0) return;
            long silentSeconds = TimeUnit.NANOSECONDS.toSeconds(blocked);
            Msg.warn(RepositoryOperationGuard.this, "Repository traffic of '" + operation + "' made no progress for "
                + silentSeconds + " s; aborted " + closedSockets + " socket(s); thread '" + thread.getName()
                + "' was blocked in:\n  " + String.join("\n  ", blockedIn));
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("success", false);
            out.put("code", UNREACHABLE);
            out.put("operation", operation);
            out.put("silent_seconds", silentSeconds);
            out.put("aborted_sockets", closedSockets);
            out.put("blocked_in", blockedIn.subList(0, Math.min(blockedIn.size(), BLOCKED_IN_REPLY_FRAMES)));
            out.put("read_only", true);
            out.put("error", "The repository did not answer for " + silentSeconds + " s while '" + operation
                + "' read data from the server; the call was aborted. Nothing was written, and the open "
                + "Program was not changed.");
            out.put("hint", "Refresh admission to the server (SPA: ./tke ghidra-mcp access), then repeat the "
                + "request: pages already fetched stay cached, and the Program needs no reopening.");
            aborted = out;
        }

        /** The structured failure when the watchdog aborted this thread's sockets, else null. */
        synchronized Map<String, Object> abortResult() {
            return aborted;
        }

        @Override
        public void close() {
            synchronized (watches) {
                watches.remove(this);
            }
            boolean wasAborted;
            synchronized (this) {
                closed = true;
                wasAborted = aborted != null;
            }
            if (wasAborted) sockets.release(thread);
        }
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
        Thread worker;

        void noteSocketProgress(long movedAt) {
            if (movedAt != Long.MIN_VALUE && movedAt - lastActivity > 0) lastActivity = movedAt;
        }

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
