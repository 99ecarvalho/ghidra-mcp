package com.xebyte.headless;

import junit.framework.TestCase;

/**
 * A published snapshot reads its pages through the repository handle it was opened with. Whenever that
 * handle is replaced (disposed by the server, server restart, dropped connection) the Program must be known
 * to be stale before any read reaches it, and one opened afterwards must not be.
 */
public class RepositorySessionTrackerTest extends TestCase {
    public void testASnapshotOpenedInTheCurrentSessionIsNotStale() {
        RepositorySessionTracker sessions = new RepositorySessionTracker();
        Object snapshot = new Object();
        sessions.opened(snapshot, sessions.current());
        assertFalse(sessions.isStale(snapshot));
    }

    public void testEveryReplacedSessionMakesEarlierSnapshotsStaleButNotLaterOnes() {
        RepositorySessionTracker sessions = new RepositorySessionTracker();
        Object early = new Object();
        sessions.opened(early, sessions.current());
        sessions.stateChanged(new Object());
        Object late = new Object();
        sessions.opened(late, sessions.current());
        assertTrue(sessions.isStale(early));
        assertFalse(sessions.isStale(late));
        sessions.stateChanged(new Object()); // disconnected, then connected again: two notifications
        assertTrue(sessions.isStale(late));
    }

    public void testASessionReplacedWhileTheSnapshotWasOpeningMarksItStale() {
        RepositorySessionTracker sessions = new RepositorySessionTracker();
        long before = sessions.current();
        sessions.stateChanged(new Object()); // during the open
        Object snapshot = new Object();
        sessions.opened(snapshot, before);
        assertTrue(sessions.isStale(snapshot));
    }

    public void testAProgramThatWasNeverRecordedIsNeverStale() {
        RepositorySessionTracker sessions = new RepositorySessionTracker();
        sessions.stateChanged(new Object());
        assertFalse(sessions.isStale(new Object()));
    }

    public void testASnapshotIsReopenedIntoTheCurrentSession() {
        RepositorySessionTracker sessions = new RepositorySessionTracker();
        Object stale = new Object();
        sessions.opened(stale, sessions.current());
        sessions.stateChanged(new Object());
        Object fresh = new Object();
        sessions.opened(fresh, sessions.current());
        assertTrue(sessions.isStale(stale));
        assertFalse(sessions.isStale(fresh));
    }
}
