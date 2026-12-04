package com.xebyte.headless;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.LongSupplier;
import java.util.logging.Level;
import java.util.logging.Logger;

/** Process-local capability lease. Native Ghidra checkouts are never changed here. */
public final class WriteBatchManager {
    public static final int DEFAULT_TTL_SECONDS = 300;
    public static final int MAX_TTL_SECONDS = 300;
    public static final int YIELD_AFTER_SECONDS = 1800;
    // Queue priority proves recent interest, not ownership or an inactivity allowance.
    private static final int WAITER_TTL_SECONDS = 5;
    private static final long SECOND = 1_000_000_000L;
    private static final Logger LOG = Logger.getLogger(WriteBatchManager.class.getName());
    private static final String ACTIVE_HINT =
        "Wait for the active operation to finish. If it hangs, an operator must restart "
        + "the MCP process and begin with recover=true after inspecting pending work. "
        + "Native checkouts and changes are not automatically released or undone.";

    @FunctionalInterface
    public interface PendingWorkInspector {
        List<Map<String, Object>> inspect() throws Exception;
    }

    @FunctionalInterface
    public interface BusyWorkInspector {
        List<Map<String, Object>> inspect() throws Exception;
    }

    private final PendingWorkInspector inspector;
    private final BusyWorkInspector busyInspector;
    private final LongSupplier clock;
    private final SecureRandom random = new SecureRandom();
    private String owner;
    private byte[] token;
    private long acquiredAt;
    private long expiresAt;
    private long lastProgressAt;
    private int inactivitySeconds;
    private boolean nativeWorkPossible;
    private boolean scopedNativeWork;
    private Ticket nativeScope;
    // Labels schedule cooperative handoff only; they never authenticate a writer.
    private final Map<String, Long> waiters = new LinkedHashMap<>();
    private volatile Ticket active;
    private List<Map<String, Object>> pending = List.of();
    private boolean pendingInspected;
    private List<Map<String, Object>> busyWork = List.of();
    private boolean busyInspected;

    public WriteBatchManager(PendingWorkInspector inspector, BusyWorkInspector busyInspector) {
        this(inspector, busyInspector, System::nanoTime);
    }

    /** The injected clock supplies monotonic nanoseconds, not wall-clock time. */
    public WriteBatchManager(PendingWorkInspector inspector, BusyWorkInspector busyInspector,
                             LongSupplier clock) {
        this.inspector = Objects.requireNonNull(inspector);
        this.busyInspector = Objects.requireNonNull(busyInspector);
        this.clock = Objects.requireNonNull(clock);
    }

    public synchronized Map<String, Object> begin(String requestedOwner, int ttlSeconds,
                                                   boolean recover) {
        try {
            validateTtl(ttlSeconds);
            if (requestedOwner == null || requestedOwner.isBlank()) {
                throw failure("write_batch_invalid_owner", "owner must be a non-empty diagnostic label.");
            }
            long now = clock.getAsLong();
            expireWaiters(now);
            if (active != null) {
                recordWaiter(requestedOwner, now);
                throw failure("write_batch_operation_active", ACTIVE_HINT);
            }
            inspectBusy();
            if (!busyWork.isEmpty()) {
                recordWaiter(requestedOwner, now);
                throw failure("write_batch_operation_active", ACTIVE_HINT);
            }
            if (token != null && !expired(now)) {
                recordWaiter(requestedOwner, now);
                throw failure("write_batch_busy", "Another write batch holds this MCP process.");
            }
            if (!waiters.isEmpty() && !waiters.keySet().iterator().next().equals(requestedOwner)) {
                recordWaiter(requestedOwner, now);
                throw failure("write_batch_waiting_turn",
                    "A live waiting actor has priority. Retry after it acquires or its wait expires.");
            }
            inspectPending();
            if (!pending.isEmpty() && !recover) {
                throw failure("write_batch_recovery_required",
                    "Pending local work requires explicit adoption with recover=true; no data is changed.");
            }
            requireIdle();
            byte[] secret = new byte[32];
            random.nextBytes(secret);
            String encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(secret);
            token = encoded.getBytes(StandardCharsets.UTF_8);
            owner = requestedOwner;
            acquiredAt = clock.getAsLong();
            lastProgressAt = acquiredAt;
            inactivitySeconds = ttlSeconds;
            expiresAt = acquiredAt + ttlSeconds * SECOND;
            nativeWorkPossible = false;
            scopedNativeWork = false;
            waiters.remove(requestedOwner);
            Map<String, Object> result = snapshot(acquiredAt);
            result.put("write_token", encoded);
            result.put("recovered", recover && !pending.isEmpty());
            return result;
        } catch (Denied e) {
            return e.result();
        }
    }

    public synchronized Map<String, Object> renew(String suppliedToken, int ttlSeconds) {
        try {
            validateTtl(ttlSeconds);
            long now = clock.getAsLong();
            authenticate(suppliedToken, now);
            // A control request is not progress. Even repeated renewals cannot move
            // the inactivity origin beyond actual completed work.
            inactivitySeconds = ttlSeconds;
            expiresAt = lastProgressAt + ttlSeconds * SECOND;
            return snapshot(now);
        } catch (Denied e) {
            return e.result();
        }
    }

    public synchronized Map<String, Object> end(String suppliedToken) {
        try {
            authenticate(suppliedToken, clock.getAsLong());
            requireIdle();
            inspectPending();
            requireIdle();
            token = null;
            owner = null;
            return snapshot(clock.getAsLong());
        } catch (Denied e) {
            return e.result();
        }
    }

    public synchronized Map<String, Object> status() {
        try {
            // A handler may hang inside native locks: report its ticket without touching them.
            if (active == null) {
                inspectBusy();
                if (busyWork.isEmpty()) inspectPending();
            }
            return snapshot(clock.getAsLong());
        } catch (Denied e) {
            return e.result();
        }
    }

    /** Reserve under the monitor, execute outside it, and close in a finally block. */
    public synchronized Ticket admit(String suppliedToken, String registeredPath) {
        authenticate(suppliedToken, clock.getAsLong());
        requireIdle();
        active = new Ticket(registeredPath, clock.getAsLong());
        busyInspected = false;
        pendingInspected = false;
        return active;
    }

    private void validateTtl(int ttlSeconds) {
        if (ttlSeconds < 1 || ttlSeconds > MAX_TTL_SECONDS) {
            throw failure("write_batch_invalid_ttl", "ttl_seconds must be between 1 and 300.");
        }
    }

    private boolean expired(long now) {
        return active == null && !scopedNativeWork && now - expiresAt >= 0;
    }

    private void authenticate(String suppliedToken, long now) {
        if (suppliedToken == null || suppliedToken.isEmpty()) {
            throw failure("write_batch_token_required", "A write token is required for this operation.");
        }
        if (token == null || !MessageDigest.isEqual(token,
                suppliedToken.getBytes(StandardCharsets.UTF_8))) {
            throw failure("write_batch_invalid_token", "The write token is invalid for this MCP process.");
        }
        if (active == null && nativeWorkPossible) inspectBusy();
        if (expired(now)) {
            throw failure("write_batch_expired", "The write batch expired; begin a new batch to adopt pending work.");
        }
    }

    private void requireIdle() {
        if (active != null) {
            throw failure("write_batch_operation_active", ACTIVE_HINT);
        }
        inspectBusy();
        if (!busyWork.isEmpty()) {
            throw failure("write_batch_operation_active", ACTIVE_HINT);
        }
    }

    private void inspectBusy() {
        busyInspected = false;
        try {
            busyWork = List.copyOf(busyInspector.inspect());
            busyInspected = true;
            if (nativeWorkPossible && !busyWork.isEmpty()) scopedNativeWork = true;
            if (scopedNativeWork && busyWork.isEmpty()) {
                // Only a real native-work scope can produce this one completion.
                scopedNativeWork = false;
                nativeWorkPossible = false;
                nativeScope = null;
                progress(clock.getAsLong());
            }
            if (busyWork.isEmpty()) nativeWorkPossible = false;
            if (!busyWork.isEmpty()) pendingInspected = false;
        } catch (Exception e) {
            LOG.log(Level.WARNING, "Native background write work inspection failed", e);
            throw failure("write_batch_inspection_failed",
                "Native background work could not be inspected. See the Ghidra application log.");
        }
    }

    private void inspectPending() {
        pendingInspected = false;
        try {
            pending = List.copyOf(inspector.inspect());
            pendingInspected = true;
        } catch (Exception e) {
            // Fail closed. In particular, an inaccessible project is not a clean project.
            LOG.log(Level.WARNING, "Pending local write work inspection failed", e);
            throw failure("write_batch_inspection_failed",
                "Pending local work could not be inspected. See the Ghidra application log.");
        }
    }

    private void progress(long now) {
        lastProgressAt = now;
        expiresAt = now + inactivitySeconds * SECOND;
    }

    private void expireWaiters(long now) {
        waiters.entrySet().removeIf(entry -> now - entry.getValue() >= 0);
    }

    private void recordWaiter(String requestedOwner, long now) {
        if (!requestedOwner.equals(owner)) {
            waiters.put(requestedOwner, now + WAITER_TTL_SECONDS * SECOND);
        }
    }

    /**
     * Capture a generation-fenced signal for one deferred program. The checkpoint
     * worker invokes it at actual native idle, not on a later client request.
     */
    public Runnable captureNativeWorkCompletion() {
        Ticket scope = active;
        return scope == null ? null : scope.captureNativeWorkCompletion();
    }

    private Map<String, Object> snapshot(long now) {
        expireWaiters(now);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("success", true);
        out.put("state", token == null ? "idle" : expired(now) ? "expired" : "active");
        if (owner != null) out.put("owner", owner);
        out.put("expires_in_seconds", token == null ? 0 : Math.max(0, (expiresAt - now) / SECOND));
        out.put("held_age_seconds", token == null ? 0 : Math.max(0, (now - acquiredAt) / SECOND));
        out.put("yield_requested", token != null && now - acquiredAt >= YIELD_AFTER_SECONDS * SECOND
            && !waiters.isEmpty());
        out.put("waiting_owners", List.copyOf(waiters.keySet()));
        out.put("operation_active", active != null || !busyWork.isEmpty());
        out.put("mutation_ticket_active", active != null);
        out.put("busy_work", busyWork);
        out.put("busy_work_inspected", busyInspected);
        if (active != null) {
            out.put("active_operation", active.path);
            out.put("operation_elapsed_seconds", Math.max(0, (now - active.startedAt) / SECOND));
        }
        if (active != null || !busyWork.isEmpty()) {
            out.put("operator_recovery", ACTIVE_HINT);
        }
        out.put("pending_work", pending);
        out.put("pending_work_inspected", pendingInspected);
        out.put("recovery_required", !pending.isEmpty());
        return out;
    }

    private Denied failure(String code, String message) {
        Map<String, Object> result = snapshot(clock.getAsLong());
        result.put("success", false);
        result.put("code", code);
        result.put("error", message);
        return new Denied(result);
    }

    public static final class Denied extends RuntimeException {
        private final Map<String, Object> result;

        private Denied(Map<String, Object> result) {
            super((String) result.get("error"));
            this.result = result;
        }

        public Map<String, Object> result() {
            return result;
        }
    }

    public final class Ticket implements AutoCloseable {
        private final String path;
        private final long startedAt;
        private boolean completed;
        private final byte[] generation;
        private volatile AtomicInteger pendingNativeScopes;

        /**
         * Called from a checkpoint under the provider lock. Capture is lock-free
         * to avoid provider-to-manager / manager-to-provider lock inversion.
         */
        public Runnable captureNativeWorkCompletion() {
            AtomicInteger scopes = pendingNativeScopes;
            if (scopes == null) {
                scopes = new AtomicInteger();
                pendingNativeScopes = scopes;
            }
            scopes.incrementAndGet();
            AtomicInteger capturedScopes = scopes;
            return () -> {
                synchronized (WriteBatchManager.this) {
                    if (token != generation) return;
                    if (capturedScopes.decrementAndGet() != 0) return;
                    if (nativeScope == this && scopedNativeWork) {
                        scopedNativeWork = false;
                        nativeWorkPossible = false;
                        nativeScope = null;
                        if (active == null) progress(clock.getAsLong());
                    }
                }
            };
        }

        private boolean nativeCompletionObserved() {
            AtomicInteger scopes = pendingNativeScopes;
            return scopes != null && scopes.get() == 0;
        }

        /** Called once actual protected work has completed, not on transport heartbeats. */
        public void complete() {
            synchronized (WriteBatchManager.this) {
                if (active == this) completed = true;
            }
        }

        /** The response checkpoint found genuine native work still running. */
        public void markNativeWork() {
            synchronized (WriteBatchManager.this) {
                if (active == this) {
                    nativeWorkPossible = !nativeCompletionObserved();
                    scopedNativeWork = !nativeCompletionObserved();
                    nativeScope = scopedNativeWork ? this : null;
                }
            }
        }

        private Ticket(String path, long startedAt) {
            this.path = path;
            this.startedAt = startedAt;
            this.generation = token;
        }

        @Override
        public void close() {
            synchronized (WriteBatchManager.this) {
                if (active == this) {
                    if (completed) progress(clock.getAsLong());
                    nativeWorkPossible = !nativeCompletionObserved();
                    AtomicInteger scopes = pendingNativeScopes;
                    if (scopes != null && scopes.get() > 0) scopedNativeWork = true;
                    if (!nativeWorkPossible) scopedNativeWork = false;
                    nativeScope = nativeWorkPossible ? this : null;
                    active = null;
                }
            }
        }
    }
}
