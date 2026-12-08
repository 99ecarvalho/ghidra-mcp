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
 */
final class RepositorySessionTracker {
    private final AtomicLong epoch = new AtomicLong();
    private final AtomicLong losses = new AtomicLong();
    private final AtomicLong recoveries = new AtomicLong();
    private final Map<Object, Long> openedIn = Collections.synchronizedMap(new WeakHashMap<>());
    private final RemoteAdapterListener listener = this::stateChanged;
    private RepositoryAdapter watched;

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
        if (source instanceof RepositoryAdapter repository && !repository.isConnected()) {
            losses.incrementAndGet();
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
