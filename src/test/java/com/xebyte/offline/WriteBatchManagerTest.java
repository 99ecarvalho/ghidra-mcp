package com.xebyte.offline;

import com.xebyte.core.JsonHelper;
import com.xebyte.headless.WriteBatchManager;
import junit.framework.TestCase;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/** Lease behavior without a Ghidra application, sleeping, or wall-clock timing. */
public class WriteBatchManagerTest extends TestCase {
    private final AtomicLong clock = new AtomicLong();
    private List<Map<String, Object>> pending = List.of();
    private List<Map<String, Object>> busyWork = List.of();
    private boolean busyInspectionFails;
    private boolean inspectionFails;
    private int inspections;

    private WriteBatchManager manager() {
        return new WriteBatchManager(() -> {
            inspections++;
            if (inspectionFails) throw new IOException("local project unavailable");
            return pending;
        }, () -> {
            if (busyInspectionFails) throw new IOException("native state unavailable");
            return busyWork;
        }, clock::get);
    }

    private void advance(long seconds) {
        clock.addAndGet(TimeUnit.SECONDS.toNanos(seconds));
    }

    private String acquire(WriteBatchManager manager, int ttl) {
        Map<String, Object> result = manager.begin("agent A", ttl, false);
        assertEquals(Boolean.TRUE, result.get("success"));
        return (String) result.get("write_token");
    }

    private void code(String expected, Map<String, Object> result) {
        assertEquals(Boolean.FALSE, result.get("success"));
        assertEquals(expected, result.get("code"));
        assertFalse(result.containsKey("write_token"));
    }

    private void denied(String expected, Runnable operation) {
        try {
            operation.run();
            fail("Mutation must be denied");
        } catch (WriteBatchManager.Denied e) {
            code(expected, e.result());
        }
    }

    public void testAcquireContentionGrantsExactlyOneOwner() throws Exception {
        WriteBatchManager manager = manager();
        ExecutorService executor = Executors.newFixedThreadPool(2);
        CountDownLatch start = new CountDownLatch(1);
        try {
            Future<Map<String, Object>> first = executor.submit(() -> {
                start.await();
                return manager.begin("first", 120, false);
            });
            Future<Map<String, Object>> second = executor.submit(() -> {
                start.await();
                return manager.begin("second", 120, false);
            });
            start.countDown();
            Map<String, Object> a = first.get(2, TimeUnit.SECONDS);
            Map<String, Object> b = second.get(2, TimeUnit.SECONDS);
            assertTrue(Boolean.TRUE.equals(a.get("success")) != Boolean.TRUE.equals(b.get("success")));
            code("write_batch_busy", Boolean.TRUE.equals(a.get("success")) ? b : a);
            assertEquals(Boolean.TRUE, manager.status().get("success"));
        } finally {
            executor.shutdownNow();
        }
    }

    public void testMissingWrongAndStaleTokensCannotMutateOrRelease() {
        WriteBatchManager manager = manager();
        String first = acquire(manager, 120);
        denied("write_batch_token_required", () -> manager.admit(null, "/rename_function"));
        denied("write_batch_invalid_token", () -> manager.admit("wrong", "/rename_function"));
        code("write_batch_invalid_token", manager.renew("wrong", 120));
        code("write_batch_invalid_token", manager.end("wrong"));
        assertEquals(Boolean.TRUE, manager.end(first).get("success"));
        String second = acquire(manager, 120);
        assertFalse(first.equals(second));
        denied("write_batch_invalid_token", () -> manager.admit(first, "/rename_function"));
        try (WriteBatchManager.Ticket ignored = manager.admit(second, "/rename_function")) {
            assertEquals("/rename_function", manager.status().get("active_operation"));
        }
    }

    public void testTtlExpiresAtExactBoundary() {
        WriteBatchManager manager = manager();
        String token = acquire(manager, 1);
        clock.set(TimeUnit.SECONDS.toNanos(1) - 1);
        try (WriteBatchManager.Ticket ignored = manager.admit(token, "/save_program")) {
            assertEquals("active", manager.status().get("state"));
        }
        clock.incrementAndGet();
        denied("write_batch_expired", () -> manager.admit(token, "/save_program"));
        code("write_batch_expired", manager.renew(token, 120));
        code("write_batch_expired", manager.end(token));
        assertEquals("expired", manager.status().get("state"));
        assertEquals(Boolean.TRUE, manager.begin("replacement", 120, false).get("success"));
    }

    public void testHoursOfGenuineActivityHaveNoHardLifetimeCutoff() {
        WriteBatchManager manager = manager();
        String token = acquire(manager, 300);
        for (int i = 0; i < 72; i++) {
            advance(250);
            try (WriteBatchManager.Ticket ticket = manager.admit(token, "/rename_function")) {
                ticket.complete();
            }
            assertEquals(300L, manager.status().get("expires_in_seconds"));
        }
        assertEquals(18000L, manager.status().get("held_age_seconds"));
        assertEquals(Boolean.FALSE, manager.status().get("yield_requested"));
    }

    public void testStaleRenewalsCannotKeepIdleOwnershipAlive() {
        WriteBatchManager manager = manager();
        String token = acquire(manager, 300);
        for (int i = 0; i < 5; i++) {
            advance(50);
            assertEquals(Boolean.TRUE, manager.renew(token, 300).get("success"));
        }
        assertEquals(50L, manager.status().get("expires_in_seconds"));
        advance(50);
        code("write_batch_expired", manager.renew(token, 300));
        denied("write_batch_expired", () -> manager.admit(token, "/open_project"));
    }

    public void testCompletionRefreshesInactivityButFailedWorkDoesNot() {
        WriteBatchManager manager = manager();
        String token = acquire(manager, 300);
        advance(250);
        try (WriteBatchManager.Ticket ticket = manager.admit(token, "/rename_function")) {
            ticket.complete();
        }
        assertEquals(300L, manager.status().get("expires_in_seconds"));
        advance(250);
        try (WriteBatchManager.Ticket ignored = manager.admit(token, "/rename_function")) {
            // An exception or error response never calls complete().
        }
        assertEquals(50L, manager.status().get("expires_in_seconds"));
        advance(50);
        code("write_batch_expired", manager.renew(token, 300));
    }

    public void testContenderRequestsCooperativeYieldAndGetsSafeHandoffPriority() {
        WriteBatchManager manager = manager();
        String token = acquire(manager, 300);
        for (int i = 0; i < 7; i++) {
            advance(250);
            try (WriteBatchManager.Ticket ticket = manager.admit(token, "/rename_function")) {
                ticket.complete();
            }
        }
        code("write_batch_busy", manager.begin("waiting actor", 300, false));
        assertEquals(Boolean.FALSE, manager.status().get("yield_requested"));
        advance(50);
        code("write_batch_busy", manager.begin("waiting actor", 300, false));
        Map<String, Object> status = manager.status();
        assertEquals(Boolean.TRUE, status.get("yield_requested"));
        assertEquals(List.of("waiting actor"), status.get("waiting_owners"));
        // Yield is advisory: an already admitted coherent group can finish.
        try (WriteBatchManager.Ticket ticket = manager.admit(token, "/save_program")) {
            ticket.complete();
            code("write_batch_operation_active", manager.end(token));
        }
        assertEquals(Boolean.TRUE, manager.end(token).get("success"));
        code("write_batch_waiting_turn", manager.begin("agent A", 300, false));
        Map<String, Object> next = manager.begin("waiting actor", 300, false);
        assertEquals(Boolean.TRUE, next.get("success"));
        denied("write_batch_invalid_token", () -> manager.admit(token, "/save_program"));
    }

    public void testAbandonedWaitersExpireWithoutThreadsOrBlockingNewOwners() {
        WriteBatchManager manager = manager();
        String token = acquire(manager, 300);
        code("write_batch_busy", manager.begin("abandoned", 300, false));
        assertEquals(Boolean.TRUE, manager.end(token).get("success"));
        assertEquals("idle", manager.status().get("state"));
        advance(4);
        code("write_batch_waiting_turn", manager.begin("successor", 300, false));
        advance(1);
        assertEquals(List.of("successor"), manager.status().get("waiting_owners"));
        assertEquals(Boolean.TRUE, manager.begin("successor", 300, false).get("success"));
    }

    public void testWaitingActorsRetainOrderWhileRefreshingTheirLiveness() {
        WriteBatchManager manager = manager();
        String token = acquire(manager, 300);
        code("write_batch_busy", manager.begin("first waiter", 300, false));
        advance(2);
        code("write_batch_busy", manager.begin("second waiter", 300, false));
        advance(2);
        code("write_batch_busy", manager.begin("first waiter", 300, false));
        assertEquals(List.of("first waiter", "second waiter"), manager.status().get("waiting_owners"));
        assertEquals(Boolean.TRUE, manager.end(token).get("success"));
        code("write_batch_waiting_turn", manager.begin("second waiter", 300, false));
        assertEquals(Boolean.TRUE, manager.begin("first waiter", 300, false).get("success"));
    }

    public void testDeferredNativeScopeSurvivesHoursThenExpiresAfterOneCompletion() {
        WriteBatchManager manager = manager();
        String token = acquire(manager, 300);
        try (WriteBatchManager.Ticket ticket = manager.admit(token, "/run_analysis")) {
            busyWork = List.of(Map.of("path", "/program", "reasons", List.of("auto_analysis")));
            ticket.markNativeWork();
            ticket.complete();
        }
        // No status requests or renewal heartbeat are needed to protect the scope.
        advance(7200);
        assertEquals("active", manager.status().get("state"));
        code("write_batch_operation_active", manager.begin("waiting actor", 300, true));
        assertEquals(Boolean.TRUE, manager.status().get("yield_requested"));
        busyWork = List.of();
        assertEquals(300L, manager.status().get("expires_in_seconds"));
        advance(250);
        assertEquals(50L, manager.renew(token, 300).get("expires_in_seconds"));
        advance(50);
        code("write_batch_expired", manager.renew(token, 300));
        denied("write_batch_expired", () -> manager.admit(token, "/rename_function"));
    }

    public void testStaleCapabilityCannotBorrowNewHoldersNativeWork() {
        WriteBatchManager manager = manager();
        String old = acquire(manager, 300);
        assertEquals(Boolean.TRUE, manager.end(old).get("success"));
        String current = acquire(manager, 300);
        try (WriteBatchManager.Ticket ticket = manager.admit(current, "/run_analysis")) {
            ticket.markNativeWork();
            ticket.complete();
        }
        busyWork = List.of(Map.of("path", "/program", "reasons", List.of("auto_analysis")));
        advance(7200);
        code("write_batch_invalid_token", manager.renew(old, 300));
        code("write_batch_invalid_token", manager.end(old));
        assertEquals("active", manager.status().get("state"));
    }

    public void testNativeCompletionCallbackDoesNotRefreshOnLaterIdleRenewal() {
        WriteBatchManager manager = manager();
        String token = acquire(manager, 300);
        Runnable completed;
        try (WriteBatchManager.Ticket ticket = manager.admit(token, "/run_analysis")) {
            completed = manager.captureNativeWorkCompletion();
            ticket.markNativeWork();
            ticket.complete();
        }
        advance(7200);
        completed.run();
        // The scoped worker reports actual completion without any client traffic.
        advance(3600);
        code("write_batch_expired", manager.renew(token, 300));
        assertEquals("expired", manager.status().get("state"));
    }

    public void testCompletionRacingBeforeDeferredResponseDoesNotLeaveIdleHold() {
        WriteBatchManager manager = manager();
        String token = acquire(manager, 300);
        try (WriteBatchManager.Ticket ticket = manager.admit(token, "/run_analysis")) {
            Runnable completed = manager.captureNativeWorkCompletion();
            completed.run();
            ticket.markNativeWork();
            ticket.complete();
        }
        advance(300);
        code("write_batch_expired", manager.renew(token, 300));
    }

    public void testCompletionRacingAfterDeferredResponseBeforeCloseDoesNotLeaveIdleHold() {
        WriteBatchManager manager = manager();
        String token = acquire(manager, 300);
        try (WriteBatchManager.Ticket ticket = manager.admit(token, "/run_analysis")) {
            Runnable completed = manager.captureNativeWorkCompletion();
            ticket.markNativeWork();
            completed.run();
            ticket.complete();
        }
        advance(300);
        code("write_batch_expired", manager.renew(token, 300));
    }

    public void testNativeScopeWaitsForEveryProgramBeforeRefreshingCompletion() {
        WriteBatchManager manager = manager();
        String token = acquire(manager, 300);
        Runnable first;
        Runnable second;
        try (WriteBatchManager.Ticket ticket = manager.admit(token, "/run_script_inline")) {
            first = manager.captureNativeWorkCompletion();
            second = manager.captureNativeWorkCompletion();
            ticket.markNativeWork();
            ticket.complete();
        }
        busyWork = List.of(Map.of("path", "/second", "reasons", List.of("auto_analysis")));
        advance(3600);
        first.run();
        assertEquals("active", manager.status().get("state"));
        advance(3600);
        busyWork = List.of();
        second.run();
        advance(300);
        code("write_batch_expired", manager.renew(token, 300));
    }

    public void testOldNativeCallbackCannotExtendReplacementGeneration() {
        WriteBatchManager manager = manager();
        String old = acquire(manager, 300);
        Runnable completed;
        try (WriteBatchManager.Ticket ticket = manager.admit(old, "/run_analysis")) {
            completed = manager.captureNativeWorkCompletion();
            ticket.markNativeWork();
            ticket.complete();
        }
        // Native idle may be observed synchronously before its worker callback.
        assertEquals(Boolean.TRUE, manager.end(old).get("success"));
        String replacement = acquire(manager, 300);
        advance(250);
        completed.run();
        assertEquals(50L, manager.status().get("expires_in_seconds"));
        advance(50);
        code("write_batch_expired", manager.renew(replacement, 300));
    }

    public void testInvalidOwnerAndTtlNeverAcquireOrExtendLease() {
        WriteBatchManager manager = manager();
        code("write_batch_invalid_owner", manager.begin(" ", 120, false));
        code("write_batch_invalid_ttl", manager.begin("agent", 0, false));
        code("write_batch_invalid_ttl", manager.begin("agent", 301, false));
        String token = acquire(manager, 1);
        code("write_batch_invalid_ttl", manager.renew(token, 0));
        code("write_batch_invalid_ttl", manager.renew(token, 301));
        advance(1);
        code("write_batch_expired", manager.renew(token, 120));
    }

    public void testInFlightMutationSurvivesExpiryWithoutParallelHandoff() throws Exception {
        WriteBatchManager manager = manager();
        String token = acquire(manager, 1);
        WriteBatchManager.Ticket ticket = manager.admit(token, "/run_script_inline");
        int beforeStatus = inspections;
        try {
            denied("write_batch_operation_active", () -> manager.admit(token, "/save_program"));
            code("write_batch_operation_active", manager.end(token));
            assertEquals(Boolean.TRUE, manager.renew(token, 1).get("success"));
            advance(7200);
            code("write_batch_operation_active", manager.begin("replacement", 120, true));
            denied("write_batch_operation_active", () -> manager.admit(token, "/save_program"));
            ExecutorService reader = Executors.newSingleThreadExecutor();
            try {
                Map<String, Object> status = reader.submit(manager::status).get(2, TimeUnit.SECONDS);
                assertEquals("active", status.get("state"));
                assertEquals(Boolean.TRUE, status.get("operation_active"));
                assertEquals("/run_script_inline", status.get("active_operation"));
                assertEquals(Boolean.FALSE, status.get("pending_work_inspected"));
                assertTrue(status.get("operator_recovery").toString().contains("restart"));
            } finally {
                reader.shutdownNow();
            }
            assertEquals(beforeStatus, inspections);
            ticket.complete();
        } finally {
            ticket.close();
            ticket.close();
        }
        assertEquals(1L, manager.status().get("expires_in_seconds"));
        try (WriteBatchManager.Ticket ignored = manager.admit(token, "/save_program")) {
            assertEquals("active", manager.status().get("state"));
        }
        assertEquals(Boolean.TRUE, manager.end(token).get("success"));
        assertEquals(Boolean.TRUE, manager.begin("replacement", 120, false).get("success"));
    }

    public void testThrowingHandlerReleasesAdmissionTicket() {
        WriteBatchManager manager = manager();
        String token = acquire(manager, 120);
        try {
            try (WriteBatchManager.Ticket ignored = manager.admit(token, "/rename_function")) {
                throw new IllegalStateException("handler failed");
            }
        } catch (IllegalStateException expected) {
            assertEquals("handler failed", expected.getMessage());
        }
        try (WriteBatchManager.Ticket ignored = manager.admit(token, "/save_program")) {
            assertEquals("/save_program", manager.status().get("active_operation"));
        }
        assertEquals(Boolean.TRUE, manager.end(token).get("success"));
    }

    public void testAbandonedAndRestartedWorkRequiresExplicitAdoption() {
        WriteBatchManager manager = manager();
        String token = acquire(manager, 1);
        pending = List.of(Map.of("project", "/projects/session", "path", "/nested/exact.bin",
            "checked_out", true, "dirty", true, "recovery_available", true));
        advance(1);
        code("write_batch_recovery_required", manager.begin("replacement", 120, false));
        Map<String, Object> adopted = manager.begin("replacement", 120, true);
        assertEquals(Boolean.TRUE, adopted.get("success"));
        assertEquals(Boolean.TRUE, adopted.get("recovered"));
        assertEquals(pending, adopted.get("pending_work"));
        denied("write_batch_invalid_token", () -> manager.admit(token, "/save_program"));

        WriteBatchManager restarted = manager();
        denied("write_batch_invalid_token",
            () -> restarted.admit((String) adopted.get("write_token"), "/save_program"));
        code("write_batch_recovery_required", restarted.begin("after restart", 120, false));
        assertEquals(Boolean.TRUE, restarted.begin("after restart", 120, true).get("success"));
        assertEquals(pending, restarted.status().get("pending_work"));
    }

    public void testNormalEndLeavesPendingWorkUntouchedForNextOwner() {
        WriteBatchManager manager = manager();
        String token = acquire(manager, 120);
        pending = List.of(Map.of("path", "/not-open/checkout.bin", "checked_out", true));
        Map<String, Object> ended = manager.end(token);
        assertEquals(Boolean.TRUE, ended.get("success"));
        assertEquals("idle", ended.get("state"));
        assertEquals(pending, ended.get("pending_work"));
        assertEquals(Boolean.TRUE, ended.get("recovery_required"));
        code("write_batch_recovery_required", manager.begin("next", 120, false));
        pending = List.of();
        assertEquals(Boolean.TRUE, manager.begin("next", 120, false).get("success"));
    }

    public void testInspectionFailureFailsClosedWithoutDroppingLiveLease() {
        WriteBatchManager manager = manager();
        inspectionFails = true;
        code("write_batch_inspection_failed", manager.begin("agent", 120, true));
        assertEquals("idle", manager.status().get("state"));
        inspectionFails = false;
        String token = acquire(manager, 120);
        inspectionFails = true;
        code("write_batch_inspection_failed", manager.end(token));
        assertEquals(Boolean.TRUE, manager.renew(token, 120).get("success"));
        code("write_batch_busy", manager.begin("other", 120, true));
        inspectionFails = false;
        assertEquals(Boolean.TRUE, manager.end(token).get("success"));
    }

    public void testStatusRenewalAndErrorsNeverExposeToken() {
        WriteBatchManager manager = manager();
        String token = acquire(manager, 1);
        assertRedacted(token, manager.status());
        assertRedacted(token, manager.renew(token, 1));
        assertRedacted(token, manager.begin("other", 120, false));
        assertRedacted(token, manager.end("wrong"));
        try (WriteBatchManager.Ticket ignored = manager.admit(token, "/rename_function")) {
            assertRedacted(token, manager.status());
            try {
                manager.admit(token, "/save_program");
                fail("Concurrent mutation must be denied");
            } catch (WriteBatchManager.Denied expected) {
                assertRedacted(token, expected.result());
                assertFalse(expected.getMessage().contains(token));
            }
        }
        advance(1);
        assertRedacted(token, manager.renew(token, 120));
        assertRedacted(token, manager.status());
    }

    public void testBackgroundWorkBlocksMutationEndAndExpiredHandoffAfterTicketCloses() {
        WriteBatchManager manager = manager();
        String token = acquire(manager, 1);
        try (WriteBatchManager.Ticket ignored = manager.admit(token, "/run_analysis")) {
            busyWork = List.of(Map.of("path", "/program", "reasons", List.of("auto_analysis")));
        }
        int beforeStatus = inspections;
        denied("write_batch_operation_active", () -> manager.admit(token, "/save_program"));
        code("write_batch_operation_active", manager.end(token));
        Map<String, Object> status = manager.status();
        assertEquals(Boolean.TRUE, status.get("operation_active"));
        assertEquals(Boolean.FALSE, status.get("mutation_ticket_active"));
        assertEquals(busyWork, status.get("busy_work"));
        assertEquals(Boolean.FALSE, status.get("pending_work_inspected"));
        assertEquals(beforeStatus, inspections);
        advance(1);
        assertEquals("active", manager.status().get("state"));
        code("write_batch_operation_active", manager.begin("new owner", 120, true));
        busyWork = List.of();
        pending = List.of(Map.of("path", "/program", "dirty", true));
        assertEquals(Boolean.TRUE, manager.status().get("success"));
        assertEquals(1L, manager.status().get("expires_in_seconds"));
        advance(1);
        code("write_batch_recovery_required", manager.begin("new owner", 120, false));
        assertEquals(Boolean.TRUE, manager.begin("new owner", 120, true).get("success"));
        assertEquals(pending, manager.status().get("pending_work"));
    }

    public void testStartupBusyWorkCannotBeAdoptedUntilNativeWorkFinishes() {
        WriteBatchManager manager = manager();
        busyWork = List.of(Map.of("path", "/nested/program", "reasons", List.of("active_transaction")));
        code("write_batch_operation_active", manager.begin("recovering", 120, true));
        assertEquals(busyWork, manager.status().get("busy_work"));
        assertEquals(0, inspections);
        busyWork = List.of();
        assertEquals(Boolean.TRUE, manager.begin("recovering", 120, true).get("success"));
    }

    public void testBusyInspectionFailureNeverGrantsOrReleasesAdmission() {
        WriteBatchManager manager = manager();
        busyInspectionFails = true;
        code("write_batch_inspection_failed", manager.begin("agent", 120, true));
        busyInspectionFails = false;
        String token = acquire(manager, 120);
        busyInspectionFails = true;
        denied("write_batch_inspection_failed", () -> manager.admit(token, "/save_program"));
        code("write_batch_inspection_failed", manager.end(token));
        assertEquals(Boolean.FALSE, manager.status().get("busy_work_inspected"));
        busyInspectionFails = false;
        assertEquals(Boolean.TRUE, manager.end(token).get("success"));
    }

    public void testActiveTicketStatusDoesNotTouchPotentiallyHungNativeInspection() {
        WriteBatchManager manager = manager();
        String token = acquire(manager, 120);
        try (WriteBatchManager.Ticket ignored = manager.admit(token, "/run_script_inline")) {
            busyInspectionFails = true;
            Map<String, Object> status = manager.status();
            assertEquals(Boolean.TRUE, status.get("success"));
            assertEquals(Boolean.TRUE, status.get("operation_active"));
            assertEquals(Boolean.FALSE, status.get("busy_work_inspected"));
            code("write_batch_operation_active", manager.begin("other", 120, true));
            code("write_batch_operation_active", manager.end(token));
        }
        busyInspectionFails = false;
        assertEquals(Boolean.TRUE, manager.end(token).get("success"));
    }

    private void assertRedacted(String token, Map<String, Object> result) {
        assertFalse(result.containsKey("write_token"));
        assertFalse(JsonHelper.toJson(result).contains(token));
    }
}
