package com.xebyte.headless;

import ghidra.framework.client.RemoteAdapterListener;
import ghidra.framework.client.RepositoryAdapter;

import java.util.Collections;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Counts the repository sessions of the active shared project and remembers in which one each
 * published-version snapshot was opened.
 *
 * <p>A snapshot reads its pages on demand through a remote buffer file owned by one repository
 * handle. Whenever that handle is replaced (the server disposed it, restarted, or the connection was
 * dropped and rebuilt) every remote buffer file of the old one is gone, but the open Program keeps
 * its stub and fails on the next page it has not cached. The SDK announces each replacement
 * through {@link RemoteAdapterListener}, so a snapshot whose recorded session is not the current one
 * is known to be stale before any read reaches it.
 *
 * <p>A replaced session also ends the event readers of the connection it replaces
 * ({@link RepositoryEventThreads}): left alone, such a reader would later join the new session and make it
 * fail a second time.
 */
final class RepositorySessionTracker {
    private final AtomicLong epoch = new AtomicLong();
    private final AtomicLong losses = new AtomicLong();
    private final AtomicLong recoveries = new AtomicLong();
    private final Map<Object, Long> openedIn = Collections.synchronizedMap(new WeakHashMap<>());
    private final RemoteAdapterListener listener = this::stateChanged;
    private final RepositoryEventThreads eventThreads;
    private RepositoryAdapter watched;

    RepositorySessionTracker() {
        this(RepositoryEventThreads.ofProcess());
    }

    RepositorySessionTracker(RepositoryEventThreads eventThreads) {
        this.eventThreads = eventThreads;
    }

    /** Follow the repository of the project that was just made active (null: a local project). */
    synchronized void attach(RepositoryAdapter repository) {
        if (watched == repository) return;
        detach();
        if (repository != null) {
            watched = repository;
            repository.addListener(listener);
        }
    }

    synchronized void detach() {
        if (watched != null) watched.removeListener(listener);
        watched = null;
    }

    void stateChanged(Object source) {
        epoch.incrementAndGet();
        if (source instanceof RepositoryAdapter repository) {
            boolean connected = repository.isConnected();
            if (!connected) losses.incrementAndGet();
            // The SDK starts the reader of a new connection before it announces it.
            eventThreads.retire(repository.getName(), connected);
        }
    }

    /** The session to record for an open that starts now: taken before the open, so a change during it counts. */
    long current() {
        return epoch.get();
    }

    void opened(Object program, long sessionBeforeOpen) {
        openedIn.put(program, sessionBeforeOpen);
    }

    /** True when the snapshot was opened in a session that has since been replaced. */
    boolean isStale(Object program) {
        Long session = openedIn.get(program);
        return session != null && session != epoch.get();
    }

    /** Event readers alive for the followed repository: exactly one while connected, none after a loss. */
    synchronized int eventReaders() {
        return watched == null ? 0 : eventThreads.count(watched.getName());
    }

    long sessionLosses() {
        return losses.get();
    }

    long staleRecoveries() {
        return recoveries.get();
    }

    void recovered() {
        recoveries.incrementAndGet();
    }
}
