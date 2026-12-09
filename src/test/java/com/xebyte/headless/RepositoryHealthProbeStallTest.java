package com.xebyte.headless;

import junit.framework.TestCase;

/**
 * The health probe must not close its socket, and with it cost the session, for a stall that the Ghidra
 * Server survives. The server disposes a client's handle after 30 to 60 s of silence (two checks of
 * {@code RepositoryHandle.CLIENT_CHECK_PERIOD} = 30 s), so the probe waits between one and two periods.
 */
public class RepositoryHealthProbeStallTest extends TestCase {
    private static final long SERVER_CHECK_PERIOD_MILLIS = 30_000;

    private static RepositoryOperationGuard guard(long readStallMillis, long transferStallMillis) {
        return new RepositoryOperationGuard(readStallMillis, transferStallMillis, 1_200_000, 2_000, () -> 0);
    }

    public void testDefaultProbeOutwaitsAShortStallButNotTheServer() {
        // TKE runs with GHIDRA_MCP_REPOSITORY_STALL_SECONDS=120, which leaves reads at 20 s.
        long stall = RepositoryHealthProbe.stallMillis(guard(20_000, 120_000));
        assertTrue("a stall the server survives must not close the probe's socket: " + stall,
            stall > SERVER_CHECK_PERIOD_MILLIS);
        assertTrue("a route the server has given up on must not be waited out for longer: " + stall,
            stall < 2 * SERVER_CHECK_PERIOD_MILLIS);
    }

    public void testConfiguredStallBoundStillShortensTheProbe() {
        assertEquals(3_000, RepositoryHealthProbe.stallMillis(guard(3_000, 3_000)));
    }
}
