package com.xebyte.headless;

import junit.framework.TestCase;

import javax.net.ssl.SSLSocket;
import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * A repository call that never answers must end in a structured error inside the bound, must not
 * leave its lease marked busy, and must not be replayed or overlapped by the next request.
 */
public class RepositoryOperationGuardTest extends TestCase {
    private static final long STALL_MILLIS = 300;
    private static final long NEVER_MILLIS = 60_000;

    private final AtomicInteger aborts = new AtomicInteger();
    private final CountDownLatch release = new CountDownLatch(1);

    @Override
    protected void tearDown() {
        release.countDown();
    }

    private RepositoryOperationGuard guard(boolean abortUnblocks) {
        return new RepositoryOperationGuard(STALL_MILLIS, STALL_MILLIS, NEVER_MILLIS, 1000, () -> {
            aborts.incrementAndGet();
            if (abortUnblocks) release.countDown();
            return 1;
        });
    }

    private Map<String, Object> run(RepositoryOperationGuard guard, String name,
            RepositoryOperationGuard.Kind kind, java.util.function.Supplier<Map<String, Object>> body) {
        return guard.run(name, kind, body, failure -> failure);
    }

    private static Map<String, Object> blockUntil(CountDownLatch latch) {
        try {
            latch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        return Map.of("success", false, "error", "Checkout failed (SocketException): Socket closed");
    }

    public void testSilentMutationEndsInStructuredErrorWithinTheBound() {
        RepositoryOperationGuard guard = guard(true);
        long started = System.nanoTime();
        Map<String, Object> result = run(guard, "Checkout", RepositoryOperationGuard.Kind.MUTATION,
            () -> blockUntil(release));
        long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);

        assertTrue("returned after " + elapsed + " ms", elapsed < STALL_MILLIS + 3000);
        assertEquals(Boolean.FALSE, result.get("success"));
        assertEquals("repository_unreachable", result.get("code"));
        assertEquals("Checkout", result.get("operation"));
        assertEquals(Boolean.TRUE, result.get("mutation_may_have_applied"));
        assertEquals(Boolean.TRUE, result.get("do_not_replay"));
        // Never a positive "nothing changed": a plan would treat that as safe to replay.
        assertFalse(result.containsKey("mutation_applied"));
        assertTrue((String) result.get("hint"), ((String) result.get("hint")).contains("./tke ghidra-mcp access"));
        assertTrue((String) result.get("hint"), ((String) result.get("hint")).contains("get_program_version_control_status"));
        assertTrue(aborts.get() >= 1);
        assertEquals(Boolean.TRUE, result.get("operation_unwound"));
    }

    public void testSilentReadCarriesNoMutationFlags() {
        Map<String, Object> result = run(guard(true), "Version control status",
            RepositoryOperationGuard.Kind.READ, () -> blockUntil(release));
        assertEquals("repository_unreachable", result.get("code"));
        assertFalse(result.containsKey("mutation_may_have_applied"));
        assertFalse(result.containsKey("do_not_replay"));
    }

    public void testLeaseIsNotBusyAfterTheGuardGaveUp() {
        WriteBatchManager manager = new WriteBatchManager(List::of, List::of);
        String token = (String) manager.begin("agent", 60, false).get("write_token");
        WriteBatchManager.Ticket ticket = manager.admit(token, "/server/version_control/checkout");
        assertEquals(Boolean.TRUE, manager.status().get("operation_active"));

        // The guard answers while the worker is still blocked (abort cannot unblock it).
        RepositoryOperationGuard guard = guard(false);
        Map<String, Object> result = run(guard, "Checkout", RepositoryOperationGuard.Kind.MUTATION,
            () -> blockUntil(release));
        assertEquals("repository_unreachable", result.get("code"));
        assertEquals(Boolean.FALSE, result.get("operation_unwound"));
        ticket.close();

        Map<String, Object> status = manager.status();
        assertEquals(Boolean.FALSE, status.get("operation_active"));
        assertEquals(Boolean.FALSE, status.get("mutation_ticket_active"));
        assertEquals("active", status.get("state"));
    }

    public void testNextOperationIsRefusedWhileAnAbortedOneStillUnwinds() throws Exception {
        RepositoryOperationGuard guard = guard(false);
        run(guard, "Checkout", RepositoryOperationGuard.Kind.MUTATION, () -> blockUntil(release));

        AtomicInteger started = new AtomicInteger();
        Map<String, Object> refused = run(guard, "Checkin", RepositoryOperationGuard.Kind.MUTATION, () -> {
            started.incrementAndGet();
            return Map.of("success", true);
        });
        assertEquals("repository_operation_pending", refused.get("code"));
        assertEquals(Boolean.FALSE, refused.get("mutation_applied"));
        assertEquals("Checkout", refused.get("pending_operation"));
        assertEquals(0, started.get());

        release.countDown();
        Map<String, Object> after = null;
        for (int i = 0; i < 50; i++) {
            after = run(guard, "Checkin", RepositoryOperationGuard.Kind.MUTATION, () -> Map.of("success", true));
            if (Boolean.TRUE.equals(after.get("success"))) break;
            Thread.sleep(50);
        }
        assertEquals(Boolean.TRUE, after.get("success"));
    }

    public void testProgressKeepsALongTransferAlive() {
        RepositoryOperationGuard guard = guard(true);
        Map<String, Object> result = run(guard, "Checkin", RepositoryOperationGuard.Kind.MUTATION, () -> {
            for (int i = 0; i < 12; i++) {
                try {
                    Thread.sleep(100);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                guard.monitor().incrementProgress(1);
            }
            return Map.of("success", true);
        });
        assertEquals(Boolean.TRUE, result.get("success"));
        assertEquals(0, aborts.get());
    }

    public void testNestedGuardedCallRunsInlineOnTheWorker() {
        RepositoryOperationGuard guard = guard(true);
        AtomicReference<Thread> outer = new AtomicReference<>();
        AtomicReference<Thread> inner = new AtomicReference<>();
        Map<String, Object> result = run(guard, "Outer", RepositoryOperationGuard.Kind.READ, () -> {
            outer.set(Thread.currentThread());
            return run(guard, "Inner", RepositoryOperationGuard.Kind.READ, () -> {
                inner.set(Thread.currentThread());
                return Map.of("success", true);
            });
        });
        assertEquals(Boolean.TRUE, result.get("success"));
        assertSame(outer.get(), inner.get());
        assertNotSame(Thread.currentThread(), outer.get());
    }

    public void testBodyFailuresPropagateUnchanged() {
        try {
            run(guard(true), "Checkout", RepositoryOperationGuard.Kind.MUTATION, () -> {
                throw new IllegalStateException("boom");
            });
            fail("an unchecked failure of the body must not be hidden");
        } catch (IllegalStateException expected) {
            assertEquals("boom", expected.getMessage());
        }
    }

    /** The real socket path: closing the tracked socket frees a thread blocked in an SSL handshake read. */
    public void testAbortAllFreesAThreadBlockedOnASilentPeer() throws Exception {
        try (ServerSocket silent = new ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress())) {
            Socket accepted;
            SSLSocket client = (SSLSocket) new TrackingSSLSocketFactory().createSocket(
                "127.0.0.1", silent.getLocalPort());
            accepted = silent.accept();
            AtomicReference<Throwable> outcome = new AtomicReference<>();
            CountDownLatch finished = new CountDownLatch(1);
            Thread handshake = new Thread(() -> {
                try {
                    client.startHandshake();
                } catch (IOException e) {
                    outcome.set(e);
                } finally {
                    finished.countDown();
                }
            });
            handshake.setDaemon(true);
            handshake.start();
            assertFalse("the peer never answers", finished.await(300, TimeUnit.MILLISECONDS));

            assertTrue(TrackingSSLSocketFactory.openSockets() >= 1);
            assertTrue(TrackingSSLSocketFactory.abortAll() >= 1);

            assertTrue("the blocked thread must be freed", finished.await(5, TimeUnit.SECONDS));
            assertTrue(String.valueOf(outcome.get()), outcome.get() instanceof SocketException);
            accepted.close();
        }
    }
}
