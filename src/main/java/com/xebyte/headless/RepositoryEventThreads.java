package com.xebyte.headless;

import ghidra.util.Msg;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.function.Supplier;

/**
 * Ends the event readers of repository connections that were replaced.
 *
 * <p>The SDK reads a repository's change events on one thread per connection
 * ({@code RepChangeDispatcher-<repository>}), which sits in the server's {@code getEvents} long poll. Its
 * {@code stop()} only interrupts that thread, and a thread blocked in a socket read ignores an interrupt.
 * The thread's loop ends when the dispatcher's {@code thread} field is null, but a reconnect fills the field
 * with the next thread, so the old reader never sees the end: once its stale call returns (the route is back
 * and the event it was owed arrives) it asks the adapter for events again, and the adapter answers with the
 * handle of the <em>new</em> connection. Two threads then wait on the new handle's event queue, and the
 * server's {@code getEvents} waits only once: at its next 30 s check it wakes both with one batch of events,
 * and the thread that finds the queue empty fails with {@code IOException("Handle disposed by server")}. The
 * adapter takes that for a lost connection and, unless the thread was already interrupted, disconnects the
 * session it was reading and rebuilds it: a second reconnect, 30 to 60 s after the first, without any new
 * outage.
 *
 * <p>This class closes the sockets a replaced reader waits on, so it unwinds at once (its interrupt is set,
 * which the adapter takes as "this reader was stopped" and ends it without touching the session).
 */
final class RepositoryEventThreads {
    /** Name prefix the SDK gives its event reader threads ({@code RepositoryChangeDispatcher#start}). */
    static final String NAME_PREFIX = "RepChangeDispatcher-";

    private final Supplier<Collection<Thread>> liveThreads;
    private final RepositoryOperationGuard.SocketActivity sockets;

    RepositoryEventThreads(Supplier<Collection<Thread>> liveThreads, RepositoryOperationGuard.SocketActivity sockets) {
        this.liveThreads = liveThreads;
        this.sockets = sockets;
    }

    /** Every live thread of the process, sockets of the repository factory. */
    static RepositoryEventThreads ofProcess() {
        return new RepositoryEventThreads(RepositoryEventThreads::platformThreads,
            RepositoryOperationGuard.SocketActivity.TRACKED);
    }

    /** The platform threads of the process; unlike {@link Thread#getAllStackTraces} it stops no thread. */
    private static Collection<Thread> platformThreads() {
        ThreadGroup root = Thread.currentThread().getThreadGroup();
        while (root.getParent() != null) root = root.getParent();
        Thread[] buffer = new Thread[root.activeCount() + 16];
        int count;
        while ((count = root.enumerate(buffer, true)) == buffer.length) buffer = new Thread[buffer.length * 2];
        return Arrays.asList(buffer).subList(0, count);
    }

    /** Live event readers of {@code repository}: one per connection, none while it is disconnected. */
    int count(String repository) {
        return readers(repository).size();
    }

    private List<Thread> readers(String repository) {
        String name = NAME_PREFIX + repository;
        List<Thread> readers = new ArrayList<>();
        for (Thread thread : liveThreads.get()) {
            if (thread.isAlive() && name.equals(thread.getName())) readers.add(thread);
        }
        readers.sort(Comparator.comparingLong(Thread::threadId));
        return readers;
    }

    /**
     * End the event readers of {@code repository} that belong to a connection that no longer exists.
     *
     * @param keepNewest true when a connection was just made (its reader is the newest thread, started
     *     before the listeners ran); false when the repository is disconnected and every reader is stale
     * @return how many readers were retired
     */
    int retire(String repository, boolean keepNewest) {
        List<Thread> readers = readers(repository);
        if (keepNewest && !readers.isEmpty()) readers.remove(readers.size() - 1);
        for (Thread reader : readers) {
            // Interrupt first: the adapter ends a reader whose interrupt is set instead of reconnecting.
            reader.interrupt();
            int closed = sockets.abortBlocked(reader, 1);
            // The reader is going away; a later thread must not inherit a refusal meant for it.
            sockets.release(reader);
            Msg.info(this, "Retired the event reader '" + reader.getName() + "' of a replaced connection"
                + " (closed " + closed + " socket(s))");
        }
        return readers.size();
    }
}
