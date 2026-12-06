package com.xebyte.headless;

import ghidra.util.Msg;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocketFactory;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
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
 * <p>This factory (1) bounds the TCP connect, and (2) remembers the sockets it creates, so that
 * {@link RepositoryOperationGuard} can close them when a repository call has stalled: the blocked
 * thread then fails with a {@link java.net.SocketException} instead of holding its locks forever.
 * Everything else is delegated to the factory the JDK would have used.
 */
public final class TrackingSSLSocketFactory extends SSLSocketFactory {
    private static final String PROVIDER_PROPERTY = "ssl.SocketFactory.provider";
    private static final int CONNECT_TIMEOUT_MILLIS = 10_000;

    // Sockets created by this factory. Weak keys: an abandoned socket must stay collectable.
    private static final Set<Socket> LIVE = Collections.newSetFromMap(new WeakHashMap<>());
    private static volatile String previousProvider;
    private static volatile SSLSocketFactory previousFactory;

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

    private Socket connected(String host, InetAddress address, int port) throws IOException {
        Socket raw = track(new Socket());
        try {
            InetSocketAddress target = address != null ? new InetSocketAddress(address, port)
                : new InetSocketAddress(host, port);
            if (target.isUnresolved()) throw new UnknownHostException(host);
            raw.connect(target, CONNECT_TIMEOUT_MILLIS);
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
