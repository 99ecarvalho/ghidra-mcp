package com.xebyte.headless;

import ghidra.util.Msg;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocketFactory;
import java.io.FilterInputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.net.UnknownHostException;
import java.security.NoSuchAlgorithmException;
import java.security.Security;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.WeakHashMap;

/**
 * Process-wide default {@link SSLSocketFactory} for the headless server. The Ghidra Server client
 * opens every RMI connection through it (the stubs carry a {@code SslRMIClientSocketFactory}, which asks
 * for the default factory), and a call that has lost its peer behind a closed firewall would otherwise
 * wait on the operating system: SYN retries on connect, and no read timeout at all afterwards (a global
 * RMI response timeout is not an option, it would cut the repository's event long-poll).
 *
 * <p>This factory (1) bounds the TCP connect, (2) remembers the sockets it creates, so that
 * {@link RepositoryOperationGuard} can close them when a repository call has stalled: the blocked
 * thread then fails with a {@link java.net.SocketException} instead of holding its locks forever, and
 * (3) records, per socket, which thread is inside a read or write and when bytes last moved. That lets
 * a watchdog tell a thread that waits on a silent peer (a read or write call that does not return) from
 * one that computes or from a slow transfer that still makes progress, and close only the sockets that
 * thread waits on, which leaves every other repository connection alone (the event long-poll is a
 * deliberate, unbounded wait of another thread). Everything else is delegated to the factory the JDK
 * would have used.
 */
public final class TrackingSSLSocketFactory extends SSLSocketFactory {
    private static final String PROVIDER_PROPERTY = "ssl.SocketFactory.provider";
    private static final int CONNECT_TIMEOUT_MILLIS = 10_000;
    /**
     * Send buffer of every repository connection. A blocked write wakes when a good part of the buffer has
     * drained, so with the multi-megabyte buffer the kernel autotunes (and a link that moves data all the
     * time) one write call stays blocked for (buffer / 2) / rate seconds: 20 s at 100 KiB/s, and the call
     * reports nothing until it returns. 512 KiB wakes the writer every 100 to 250 KiB, which a stall bound
     * of seconds can tell from a dead route down to a few KiB/s; it still fills a link of 40 Mbit/s at 100 ms.
     */
    private static final int SEND_BUFFER_BYTES = 512 * 1024;

    // Sockets created by this factory. Weak keys: an abandoned socket must stay collectable.
    private static final Set<Socket> LIVE = Collections.newSetFromMap(new WeakHashMap<>());
    private static volatile String previousProvider;
    private static volatile SSLSocketFactory previousFactory;

    /** Never-blocked / never-moved marker for the per-socket timestamps. */
    private static final long NONE = Long.MIN_VALUE;
    // Threads whose socket was closed by abortBlocked and that have not been released yet: any further
    // socket use by them fails at once, so that an SDK retry loop cannot extend the abort.
    private static final Set<Thread> ABORTED = Collections.newSetFromMap(new WeakHashMap<>());
    private static volatile int abortedCount;

    /** Instantiated reflectively by {@link SSLSocketFactory#getDefault()}. */
    public TrackingSSLSocketFactory() {}

    /**
     * Make this the default factory. Must run before the first SSL connection of the process;
     * an already cached default cannot be replaced, which is reported and leaves calls bounded
     * only by their watchdog.
     *
     * @return true when the process default is now this factory
     */
    public static synchronized boolean install() {
        String current = Security.getProperty(PROVIDER_PROPERTY);
        if (!TrackingSSLSocketFactory.class.getName().equals(current)) {
            previousProvider = current;
            previousFactory = null;
            Security.setProperty(PROVIDER_PROPERTY, TrackingSSLSocketFactory.class.getName());
        }
        boolean active = SSLSocketFactory.getDefault() instanceof TrackingSSLSocketFactory;
        if (!active) {
            Msg.warn(TrackingSSLSocketFactory.class, "Repository sockets cannot be tracked: another "
                + "SSL socket factory was already cached. Stalled repository calls cannot be aborted.");
        }
        return active;
    }

    /** Close every socket this factory created and that is still open; returns how many were closed. */
    public static int abortAll() {
        List<Socket> sockets;
        synchronized (LIVE) {
            sockets = new ArrayList<>(LIVE);
            LIVE.clear();
        }
        int closed = 0;
        for (Socket socket : sockets) {
            if (socket.isClosed()) continue;
            try {
                socket.close();
                closed++;
            } catch (IOException ignored) {
                // Closing is the point; a socket that refuses is already unusable.
            }
        }
        return closed;
    }

    /** Number of tracked sockets that are still open. */
    public static int openSockets() {
        synchronized (LIVE) {
            LIVE.removeIf(Socket::isClosed);
            return LIVE.size();
        }
    }

    /**
     * How long {@code thread} has been inside one read or write call on a tracked socket; 0 when it is in
     * none. A call returns as soon as any byte moved, so this is the time without a byte, not the time of
     * a transfer.
     */
    public static long blockedNanos(Thread thread) {
        long now = System.nanoTime();
        long longest = 0;
        synchronized (LIVE) {
            for (Socket socket : LIVE) {
                if (socket instanceof WatchedSocket watched) {
                    longest = Math.max(longest, watched.input.blockedFor(thread, now));
                    longest = Math.max(longest, watched.output.blockedFor(thread, now));
                }
            }
        }
        return longest;
    }

    /** {@link System#nanoTime()} at which bytes last moved on a tracked socket for {@code thread}; {@link Long#MIN_VALUE} if never. */
    public static long lastProgressNanos(Thread thread) {
        long latest = NONE;
        synchronized (LIVE) {
            for (Socket socket : LIVE) {
                if (socket instanceof WatchedSocket watched) {
                    latest = Math.max(latest, watched.input.progressOf(thread));
                    latest = Math.max(latest, watched.output.progressOf(thread));
                }
            }
        }
        return latest;
    }

    /**
     * Close the tracked sockets {@code thread} is blocked on for at least {@code minBlockedNanos}, and make
     * the thread's further socket use fail until {@link #release}. Other threads' sockets stay open.
     *
     * @return how many sockets were closed
     */
    public static int abortBlocked(Thread thread, long minBlockedNanos) {
        long now = System.nanoTime();
        List<Socket> victims = new ArrayList<>();
        synchronized (LIVE) {
            for (Socket socket : LIVE) {
                if (socket instanceof WatchedSocket watched && !socket.isClosed()) {
                    long blocked = Math.max(watched.input.blockedFor(thread, now),
                        watched.output.blockedFor(thread, now));
                    if (blocked > 0 && blocked >= minBlockedNanos) victims.add(socket);
                }
            }
        }
        if (victims.isEmpty()) return 0;
        synchronized (ABORTED) {
            ABORTED.add(thread);
            abortedCount = ABORTED.size();
        }
        int closed = 0;
        for (Socket socket : victims) {
            try {
                socket.close();
                closed++;
            } catch (IOException ignored) {
                // Closing is the point; a socket that refuses is already unusable.
            }
        }
        return closed;
    }

    /** Let {@code thread} use tracked sockets again after {@link #abortBlocked}. */
    public static void release(Thread thread) {
        if (abortedCount == 0) return;
        synchronized (ABORTED) {
            ABORTED.remove(thread);
            abortedCount = ABORTED.size();
        }
    }

    private static void refuseIfAborted() throws SocketException {
        if (abortedCount == 0) return;
        synchronized (ABORTED) {
            if (ABORTED.contains(Thread.currentThread())) {
                throw new SocketException("Repository access was aborted by the stall watchdog");
            }
        }
    }

    /** The plain socket under every connection: reports which thread waits in it and when bytes move. */
    private static final class WatchedSocket extends Socket {
        final Activity input = new Activity();
        final Activity output = new Activity();
        private InputStream rawIn;
        private InputStream watchedIn;
        private OutputStream rawOut;
        private OutputStream watchedOut;

        @Override
        public synchronized InputStream getInputStream() throws IOException {
            InputStream base = super.getInputStream();
            if (base != rawIn) {
                rawIn = base;
                watchedIn = new FilterInputStream(base) {
                    @Override
                    public int read() throws IOException {
                        byte[] one = new byte[1];
                        int count = read(one, 0, 1);
                        return count <= 0 ? -1 : one[0] & 0xff;
                    }

                    @Override
                    public int read(byte[] buffer) throws IOException {
                        return read(buffer, 0, buffer.length);
                    }

                    @Override
                    public int read(byte[] buffer, int offset, int length) throws IOException {
                        input.enter();
                        try {
                            int count = in.read(buffer, offset, length);
                            if (count > 0) input.moved();
                            return count;
                        } finally {
                            input.leave();
                        }
                    }
                };
            }
            return watchedIn;
        }

        @Override
        public synchronized OutputStream getOutputStream() throws IOException {
            OutputStream base = super.getOutputStream();
            if (base != rawOut) {
                rawOut = base;
                watchedOut = new FilterOutputStream(base) {
                    @Override
                    public void write(int value) throws IOException {
                        write(new byte[] {(byte) value}, 0, 1);
                    }

                    @Override
                    public void write(byte[] buffer) throws IOException {
                        write(buffer, 0, buffer.length);
                    }

                    @Override
                    public void write(byte[] buffer, int offset, int length) throws IOException {
                        output.enter();
                        try {
                            out.write(buffer, offset, length);
                            output.moved();
                        } finally {
                            output.leave();
                        }
                    }
                };
            }
            return watchedOut;
        }
    }

    /** Direction state of a {@link WatchedSocket}: the thread inside a call, since when, and the last bytes. */
    private static final class Activity {
        private volatile Thread thread;
        private volatile long since = NONE;
        private volatile Thread movedBy;
        private volatile long movedAt = NONE;

        void enter() throws SocketException {
            refuseIfAborted();
            thread = Thread.currentThread();
            since = System.nanoTime();
        }

        void moved() {
            movedBy = Thread.currentThread();
            movedAt = System.nanoTime();
        }

        void leave() {
            since = NONE;
        }

        long blockedFor(Thread candidate, long now) {
            long start = since;
            return start != NONE && thread == candidate ? Math.max(1, now - start) : 0;
        }

        long progressOf(Thread candidate) {
            return movedBy == candidate ? movedAt : NONE;
        }
    }

    private static <S extends Socket> S track(S socket) {
        synchronized (LIVE) {
            LIVE.add(socket);
        }
        return socket;
    }

    private static SSLSocketFactory delegate() throws IOException {
        String provider = previousProvider;
        if (provider != null) {
            SSLSocketFactory cached = previousFactory;
            if (cached != null) return cached;
            try {
                cached = (SSLSocketFactory) Class.forName(provider, true, ClassLoader.getSystemClassLoader())
                    .getDeclaredConstructor().newInstance();
                previousFactory = cached;
                return cached;
            } catch (ReflectiveOperationException | ClassCastException e) {
                throw new IOException("Configured SSL socket factory is unusable: " + provider, e);
            }
        }
        try {
            // What SSLSocketFactory.getDefault() returns without a provider property.
            return SSLContext.getDefault().getSocketFactory();
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("No default SSL context", e);
        }
    }

    /** A connected, tracked, watched TCP socket; the connect is bounded. */
    static Socket connectPlain(InetSocketAddress target) throws IOException {
        refuseIfAborted();
        Socket raw = track(new WatchedSocket());
        try {
            if (target.isUnresolved()) throw new UnknownHostException(target.getHostString());
            raw.setSendBufferSize(SEND_BUFFER_BYTES);
            raw.connect(target, CONNECT_TIMEOUT_MILLIS);
            return raw;
        } catch (IOException | RuntimeException e) {
            try {
                raw.close();
            } catch (IOException ignored) {
                // Report the original failure.
            }
            throw e;
        }
    }

    private Socket connected(String host, InetAddress address, int port) throws IOException {
        InetSocketAddress target = address != null ? new InetSocketAddress(address, port)
            : new InetSocketAddress(host, port);
        Socket raw = connectPlain(target);
        try {
            // SO_TIMEOUT stays 0: RMI derives its response timeout from it, and the event poll waits for ever.
            return delegate().createSocket(raw, host != null ? host : address.getHostName(), port, true);
        } catch (IOException | RuntimeException e) {
            try {
                raw.close();
            } catch (IOException ignored) {
                // Report the original failure.
            }
            throw e;
        }
    }

    @Override
    public Socket createSocket() throws IOException {
        return track(delegate().createSocket());
    }

    @Override
    public Socket createSocket(String host, int port) throws IOException {
        return connected(host, null, port);
    }

    @Override
    public Socket createSocket(InetAddress host, int port) throws IOException {
        return connected(null, host, port);
    }

    @Override
    public Socket createSocket(String host, int port, InetAddress localHost, int localPort)
            throws IOException {
        return track(delegate().createSocket(host, port, localHost, localPort));
    }

    @Override
    public Socket createSocket(InetAddress address, int port, InetAddress localAddress, int localPort)
            throws IOException {
        return track(delegate().createSocket(address, port, localAddress, localPort));
    }

    @Override
    public Socket createSocket(Socket socket, String host, int port, boolean autoClose)
            throws IOException {
        track(socket);
        return track(delegate().createSocket(socket, host, port, autoClose));
    }

    @Override
    public String[] getDefaultCipherSuites() {
        try {
            return delegate().getDefaultCipherSuites();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public String[] getSupportedCipherSuites() {
        try {
            return delegate().getSupportedCipherSuites();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
