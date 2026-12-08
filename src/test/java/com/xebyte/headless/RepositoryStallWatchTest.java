package com.xebyte.headless;

import junit.framework.TestCase;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Reads of an open versioned Program and the repository health probe run on threads the guard does not
 * own. A silent route must free exactly the blocked thread inside the bound; a slow route that keeps
 * moving bytes must not be cut; the sockets of other threads (the event long-poll) must be left alone.
 */
public class RepositoryStallWatchTest extends TestCase {
    private static final long STALL_MILLIS = 400;

    private final RepositoryOperationGuard guard = new RepositoryOperationGuard(
        STALL_MILLIS, STALL_MILLIS, 60_000, 1000, TrackingSSLSocketFactory::abortAll,
        RepositoryOperationGuard.SocketActivity.TRACKED);
    private ServerSocket peer;

    @Override
    protected void setUp() throws Exception {
        peer = new ServerSocket(0, 8, InetAddress.getLoopbackAddress());
    }

    @Override
    protected void tearDown() throws Exception {
        peer.close();
        TrackingSSLSocketFactory.abortAll();
    }

    private Socket connect() throws IOException {
        return TrackingSSLSocketFactory.connectPlain(new InetSocketAddress(
            InetAddress.getLoopbackAddress(), peer.getLocalPort()));
    }

    /** A reader that waits for one byte on a peer that says nothing, inside a watch. */
    private static final class Reader extends Thread {
        final RepositoryOperationGuard guard;
        final Socket socket;
        final long stallMillis;
        final CountDownLatch started = new CountDownLatch(1);
        final CountDownLatch finished = new CountDownLatch(1);
        final AtomicReference<Throwable> failure = new AtomicReference<>();
        volatile Map<String, Object> aborted;
        volatile long elapsedMillis;

        Reader(RepositoryOperationGuard guard, Socket socket, long stallMillis) {
            super("test-reader");
            setDaemon(true);
            this.guard = guard;
            this.socket = socket;
            this.stallMillis = stallMillis;
        }

        @Override
        public void run() {
            long begin = System.nanoTime();
            try (RepositoryOperationGuard.Watch watch = guard.watch("Read /decompile_function", stallMillis)) {
                started.countDown();
                try {
                    socket.getInputStream().read();
                } catch (IOException e) {
                    failure.set(e);
                }
                aborted = watch.abortResult();
                elapsedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - begin);
            } finally {
                finished.countDown();
            }
        }
    }

    public void testSilentPeerFreesOnlyTheWatchedThreadWithinTheBound() throws Exception {
        Socket watchedSocket = connect();
        Socket accepted1 = peer.accept();
        Socket pollSocket = connect();
        Socket accepted2 = peer.accept();

        // A thread outside any watch blocks on its own socket for much longer than the bound,
        // as the repository event long-poll does.
        Reader longPoll = new Reader(new RepositoryOperationGuard(60_000, 60_000, 60_000, 1000,
            TrackingSSLSocketFactory::abortAll, RepositoryOperationGuard.SocketActivity.NONE), pollSocket, 60_000);
        longPoll.start();
        Reader reader = new Reader(guard, watchedSocket, STALL_MILLIS);
        reader.start();

        assertTrue("the watched read must be freed", reader.finished.await(5, TimeUnit.SECONDS));
        assertTrue(String.valueOf(reader.failure.get()), reader.failure.get() instanceof SocketException);
        assertNotNull("the watch reports the abort", reader.aborted);
        assertEquals("repository_unreachable", reader.aborted.get("code"));
        assertEquals(Boolean.FALSE, reader.aborted.get("success"));
        assertEquals(Boolean.TRUE, reader.aborted.get("read_only"));
        assertEquals(1, reader.aborted.get("aborted_sockets"));
        assertFalse(reader.aborted.containsKey("mutation_may_have_applied"));
        // Where the thread stood when the watch aborted it (TKE #1262): the socket read and the code
        // that waited in it, as locations only.
        @SuppressWarnings("unchecked")
        java.util.List<String> blockedIn = (java.util.List<String>) reader.aborted.get("blocked_in");
        assertNotNull(blockedIn);
        assertTrue(blockedIn.toString(), blockedIn.stream().anyMatch(frame -> frame.contains("SocketInputStream.read")));
        assertTrue(blockedIn.toString(), blockedIn.stream().anyMatch(frame ->
            frame.startsWith(Reader.class.getName() + ".run(")));
        assertTrue(blockedIn.stream().allMatch(frame -> frame.matches("[\\w.$]+\\([^()]*:-?\\d+\\)")));
        assertTrue("answered after " + reader.elapsedMillis + " ms",
            reader.elapsedMillis >= STALL_MILLIS && reader.elapsedMillis < STALL_MILLIS + 2500);

        assertFalse("the other thread's socket stays open", longPoll.finished.await(300, TimeUnit.MILLISECONDS));
        assertFalse(pollSocket.isClosed());
        accepted1.close();
        accepted2.close();
    }

    public void testAbortedThreadCannotReconnectUntilTheWatchIsClosedThenRecovers() throws Exception {
        AtomicReference<Throwable> during = new AtomicReference<>();
        AtomicReference<Throwable> after = new AtomicReference<>();
        CountDownLatch done = new CountDownLatch(1);
        Thread worker = new Thread(() -> {
            try (RepositoryOperationGuard.Watch watch = guard.watch("Read /list_functions", STALL_MILLIS)) {
                Socket silent = connect();
                try {
                    silent.getInputStream().read();
                } catch (IOException expected) {
                    // freed by the watchdog
                }
                assertNotNull(watch.abortResult());
                // An SDK retry loop must not start a new connection under the same request.
                try {
                    connect().close();
                } catch (IOException refused) {
                    during.set(refused);
                }
            } catch (IOException e) {
                during.set(e);
            }
            try {
                connect().close(); // the next request on this thread may use the route again
            } catch (IOException e) {
                after.set(e);
            } finally {
                done.countDown();
            }
        });
        worker.setDaemon(true);
        worker.start();
        Socket accepted = peer.accept();
        assertTrue(done.await(8, TimeUnit.SECONDS));
        assertTrue(String.valueOf(during.get()), during.get() instanceof SocketException);
        assertNull(after.get());
        accepted.close();
    }

    public void testComputationAndSlowTransferAreNotAborted() throws Exception {
        Socket socket = connect();
        Socket accepted = peer.accept();
        Thread trickle = new Thread(() -> {
            try (OutputStream out = accepted.getOutputStream()) {
                for (int i = 0; i < 12; i++) { // 1.2 s in total: three times the stall bound
                    out.write(i);
                    out.flush();
                    Thread.sleep(100);
                }
            } catch (IOException | InterruptedException ignored) {
                // the reader reports the failure
            }
        });
        trickle.setDaemon(true);
        trickle.start();

        AtomicInteger received = new AtomicInteger();
        AtomicReference<Map<String, Object>> aborted = new AtomicReference<>();
        try (RepositoryOperationGuard.Watch watch = guard.watch("Read /get_xrefs_to", STALL_MILLIS)) {
            Thread.sleep(2 * STALL_MILLIS); // CPU-bound work is not a stalled route
            InputStream in = socket.getInputStream();
            while (in.read() >= 0) received.incrementAndGet();
            aborted.set(watch.abortResult());
        }
        assertNull(aborted.get());
        assertEquals(12, received.get());
    }

    public void testGuardedTransferWithoutMonitorTicksSurvivesWhileBytesMove() throws Exception {
        Socket socket = connect();
        Socket accepted = peer.accept();
        Thread trickle = new Thread(() -> {
            try (OutputStream out = accepted.getOutputStream()) {
                for (int i = 0; i < 14; i++) { // a slow link: 1.4 s in total, three times the stall bound
                    out.write(i);
                    out.flush();
                    Thread.sleep(100);
                }
            } catch (IOException | InterruptedException ignored) {
                // the reader reports the failure
            }
        });
        trickle.setDaemon(true);
        trickle.start();

        // The SDK reports no progress while a new file moves (no monitor ticks at all).
        Map<String, Object> result = guard.run("Publish", RepositoryOperationGuard.Kind.MUTATION, () -> {
            try {
                InputStream in = socket.getInputStream();
                int count = 0;
                while (in.read() >= 0) count++;
                return Map.<String, Object>of("success", count == 14, "count", count);
            } catch (IOException e) {
                return Map.<String, Object>of("success", false, "error", String.valueOf(e));
            }
        }, failure -> failure);
        assertEquals(result.toString(), Boolean.TRUE, result.get("success"));
    }

    public void testGuardedTransferThatGoesSilentIsStillAborted() throws Exception {
        Socket socket = connect();
        Socket accepted = peer.accept();
        long started = System.nanoTime();
        Map<String, Object> result = guard.run("Publish", RepositoryOperationGuard.Kind.MUTATION, () -> {
            try {
                socket.getInputStream().read(); // the server stopped answering
                return Map.<String, Object>of("success", true);
            } catch (IOException e) {
                return Map.<String, Object>of("success", false, "error", String.valueOf(e));
            }
        }, failure -> failure);
        assertEquals("repository_unreachable", result.get("code"));
        assertEquals(Boolean.TRUE, result.get("mutation_may_have_applied"));
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) < STALL_MILLIS + 3000);
        accepted.close();
    }
}
