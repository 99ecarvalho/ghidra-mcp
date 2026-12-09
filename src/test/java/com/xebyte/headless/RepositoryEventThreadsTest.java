package com.xebyte.headless;

import junit.framework.TestCase;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;

/**
 * Which event readers of a repository are retired when its connection is replaced, and which are left
 * alone: the reader of the connection that was just made, other repositories' readers, and every other
 * thread.
 */
public class RepositoryEventThreadsTest extends TestCase {
    private final CountDownLatch release = new CountDownLatch(1);
    private final List<Thread> started = new ArrayList<>();
    private final Set<Thread> interrupted = ConcurrentHashMap.newKeySet();

    @Override
    protected void tearDown() {
        release.countDown();
    }

    private Thread thread(String name) {
        Thread thread = new Thread(() -> {
            while (release.getCount() > 0) {
                try {
                    release.await();
                } catch (InterruptedException ignored) {
                    // like a socket read: an interrupt alone does not end the wait
                    interrupted.add(Thread.currentThread());
                }
            }
        }, name);
        thread.setDaemon(true);
        thread.start();
        started.add(thread);
        return thread;
    }

    private void assertInterrupted(Thread thread) throws InterruptedException {
        for (int i = 0; i < 200 && !interrupted.contains(thread); i++) Thread.sleep(10);
        assertTrue(thread.getName() + " was not interrupted", interrupted.contains(thread));
    }

    private void assertNotInterrupted(Thread thread) throws InterruptedException {
        Thread.sleep(100);
        assertFalse(thread.getName() + " was interrupted", interrupted.contains(thread));
    }

    /** Records which threads had their sockets closed, and which were released again. */
    private static final class Sockets implements RepositoryOperationGuard.SocketActivity {
        final List<Thread> closed = new ArrayList<>();
        final List<Thread> released = new ArrayList<>();

        @Override public long blockedNanos(Thread thread) { return 0; }
        @Override public long lastProgressNanos(Thread thread) { return Long.MIN_VALUE; }

        @Override
        public int abortBlocked(Thread thread, long minBlockedNanos) {
            assertTrue("any socket call in progress counts", minBlockedNanos <= 1);
            closed.add(thread);
            return 1;
        }

        @Override public void release(Thread thread) { released.add(thread); }
    }

    private RepositoryEventThreads over(Sockets sockets) {
        return new RepositoryEventThreads(() -> started, sockets);
    }

    public void testDisconnectedRepositoryRetiresEveryReaderOfIt() throws Exception {
        Thread older = thread("RepChangeDispatcher-repo");
        Thread newer = thread("RepChangeDispatcher-repo");
        Thread other = thread("RepChangeDispatcher-other");
        Thread unrelated = thread("worker");
        Sockets sockets = new Sockets();
        assertEquals(2, over(sockets).retire("repo", false));
        assertEquals(List.of(older, newer), sockets.closed);
        assertInterrupted(older);
        assertInterrupted(newer);
        assertNotInterrupted(other);
        assertNotInterrupted(unrelated);
    }

    public void testNewConnectionKeepsItsOwnNewestReaderAndRetiresTheOlderOnes() throws Exception {
        Thread stale = thread("RepChangeDispatcher-repo");
        Thread staler = thread("RepChangeDispatcher-repo");
        Thread current = thread("RepChangeDispatcher-repo");
        Sockets sockets = new Sockets();
        assertEquals(2, over(sockets).retire("repo", true));
        assertEquals(List.of(stale, staler), sockets.closed);
        assertInterrupted(stale);
        assertInterrupted(staler);
        assertNotInterrupted(current);
    }

    public void testASoleReaderOfANewConnectionIsNeverRetired() throws Exception {
        Thread current = thread("RepChangeDispatcher-repo");
        Sockets sockets = new Sockets();
        assertEquals(0, over(sockets).retire("repo", true));
        assertTrue(sockets.closed.isEmpty());
        assertNotInterrupted(current);
    }

    public void testRetiredReaderIsReleasedSoThatNoRefusalOutlivesIt() {
        Thread stale = thread("RepChangeDispatcher-repo");
        Sockets sockets = new Sockets();
        over(sockets).retire("repo", false);
        assertEquals(List.of(stale), sockets.released);
    }

    public void testReadersThatAlreadyEndedAreIgnoredAndCounted() throws Exception {
        Thread gone = new Thread(() -> { }, "RepChangeDispatcher-repo");
        gone.start();
        gone.join();
        started.add(gone);
        Thread live = thread("RepChangeDispatcher-repo");
        Sockets sockets = new Sockets();
        RepositoryEventThreads threads = over(sockets);
        assertEquals("only live readers are counted", 1, threads.count("repo"));
        assertEquals(1, threads.retire("repo", false));
        assertEquals(List.of(live), sockets.closed);
        assertEquals(0, threads.count("none"));
    }
}
