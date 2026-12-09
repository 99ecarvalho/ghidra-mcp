package com.xebyte.headless;

import ghidra.framework.client.RepositoryAdapter;
import ghidra.framework.client.RepositoryServerAdapter;
import ghidra.framework.remote.RepositoryChangeEvent;
import ghidra.framework.remote.RepositoryHandle;
import ghidra.framework.remote.RepositoryServerHandle;
import junit.framework.TestCase;

import java.io.IOException;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.rmi.RemoteException;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;

/**
 * TKE #1407: one stall of the route must not cost the session twice.
 *
 * <p>Runs the SDK's own {@link RepositoryAdapter} and its event reader thread over repository handles whose
 * {@code getEvents} long poll waits in a real socket read, as RMI's does. After the connection is dropped
 * and rebuilt, the reader of the dropped one is still blocked in its read; the route returns and the server
 * answers it. That reader used to ask the adapter for events again, and the adapter handed it the handle of
 * the new connection: two threads then polled one handle, and at the server's next check the one that lost
 * the wake-up failed the new session ("Handle disposed by server").
 */
public class RepositoryEventReaderTest extends TestCase {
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

    /** A repository handle whose long poll waits for one byte on a socket (an interrupt does not end the read). */
    private final class LongPoll implements InvocationHandler {
        final Socket client;
        final Socket server;
        final AtomicInteger waiting = new AtomicInteger();
        final AtomicInteger mostWaiting = new AtomicInteger();
        volatile Thread reader;

        LongPoll() throws IOException {
            client = TrackingSSLSocketFactory.connectPlain(new InetSocketAddress(
                InetAddress.getLoopbackAddress(), peer.getLocalPort()));
            server = peer.accept();
        }

        RepositoryHandle handle() {
            return (RepositoryHandle) Proxy.newProxyInstance(RepositoryHandle.class.getClassLoader(),
                new Class<?>[] {RepositoryHandle.class}, this);
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            switch (method.getName()) {
                case "getEvents":
                    return poll();
                case "close":
                    return null;
                case "getName":
                    return "repo";
                case "toString":
                    return "LongPoll";
                case "hashCode":
                    return System.identityHashCode(proxy);
                case "equals":
                    return proxy == args[0];
                default:
                    throw new UnsupportedOperationException(method.getName());
            }
        }

        private RepositoryChangeEvent[] poll() throws IOException {
            reader = Thread.currentThread();
            mostWaiting.accumulateAndGet(waiting.incrementAndGet(), Math::max);
            try {
                if (client.getInputStream().read() < 0) throw new RemoteException("the server closed the connection");
                return new RepositoryChangeEvent[0];
            } catch (SocketException lost) {
                throw new RemoteException("connection lost", lost);
            } finally {
                waiting.decrementAndGet();
            }
        }

        /** The server answers the outstanding long poll (the route is back). */
        void answer() {
            try {
                server.getOutputStream().write(1);
                server.getOutputStream().flush();
            } catch (IOException connectionAlreadyClosed) {
                // the reader's socket was closed locally: nothing is left to answer
            }
        }
    }

    private static RepositoryAdapter adapterOver(LongPoll... connections) {
        Deque<RepositoryHandle> handles = new ArrayDeque<>();
        for (LongPoll connection : connections) handles.add(connection.handle());
        RepositoryServerHandle server = (RepositoryServerHandle) Proxy.newProxyInstance(
            RepositoryServerHandle.class.getClassLoader(), new Class<?>[] {RepositoryServerHandle.class},
            (proxy, method, args) -> switch (method.getName()) {
                case "connected" -> null;
                case "getRepository" -> handles.remove();
                case "toString" -> "server";
                case "hashCode" -> System.identityHashCode(proxy);
                case "equals" -> proxy == args[0];
                default -> throw new UnsupportedOperationException(method.getName());
            });
        RepositoryServerAdapter serverAdapter = new RepositoryServerAdapter(server, "test server") { };
        return new RepositoryAdapter(serverAdapter, "repo");
    }

    private static void await(String what, BooleanSupplier condition) throws InterruptedException {
        for (int i = 0; i < 500 && !condition.getAsBoolean(); i++) Thread.sleep(10);
        assertTrue("timed out waiting for " + what, condition.getAsBoolean());
    }

    public void testAReaderOfADroppedConnectionNeverJoinsTheRebuiltOne() throws Exception {
        LongPoll dropped = new LongPoll();
        LongPoll rebuilt = new LongPoll();
        RepositoryAdapter adapter = adapterOver(dropped, rebuilt);
        RepositorySessionTracker sessions = new RepositorySessionTracker(RepositoryEventThreads.ofProcess());
        sessions.attach(adapter);

        adapter.connect();
        await("the first reader to wait for events", () -> dropped.waiting.get() == 1);
        Thread oldReader = dropped.reader;
        assertEquals(1, sessions.eventReaders());

        adapter.disconnect();   // the stall made the SDK drop the session ...
        assertEquals(1, sessions.sessionLosses());
        adapter.connect();      // ... and the health probe rebuilt it
        await("the new reader to wait for events", () -> rebuilt.waiting.get() == 1);

        dropped.answer();       // the route is back: the old long poll gets its answer
        await("the old reader to end", () -> !oldReader.isAlive());
        assertEquals("one event reader for the one connection", 1, sessions.eventReaders());
        assertEquals("nobody else polled the new handle", 1, rebuilt.mostWaiting.get());
        assertEquals(1, rebuilt.waiting.get());
        assertEquals("the stall cost one session, not two", 1, sessions.sessionLosses());
        assertTrue(adapter.isConnected());
    }

    public void testTheReaderOfADroppedConnectionIsEndedWhileTheRouteIsStillSilent() throws Exception {
        LongPoll dropped = new LongPoll();
        RepositoryAdapter adapter = adapterOver(dropped);
        RepositorySessionTracker sessions = new RepositorySessionTracker(RepositoryEventThreads.ofProcess());
        sessions.attach(adapter);
        adapter.connect();
        await("the reader to wait for events", () -> dropped.waiting.get() == 1);
        Thread oldReader = dropped.reader;

        adapter.disconnect();   // nobody answers the long poll: the server is not heard from at all
        await("the stale reader to end by itself", () -> !oldReader.isAlive());
        assertEquals(0, sessions.eventReaders());
        assertFalse(adapter.isConnected());
    }
}
