package com.xebyte.headless;

import ghidra.framework.store.ItemCheckoutStatus;
import junit.framework.TestCase;

/**
 * Which server checkouts count as "this project's": only those recorded for this project location
 * (the SDK records "<host>::<project location>"). A checkout from another project, even of the same
 * user, must never be treated as ours.
 */
public class OrphanedCheckoutMatchTest extends TestCase {
    private static final String LOCATION = "/work/projects/kyl_beta3";

    public void testTheSdkRecordingOfThisProjectMatches() {
        assertTrue(HeadlessProgramProvider.isRecordedProject(
            LOCATION, ItemCheckoutStatus.getProjectPath(LOCATION, false)));
    }

    public void testTheStandaloneHostRecordedWhenTheMachineNameDidNotResolveMatches() {
        assertTrue(HeadlessProgramProvider.isRecordedProject(LOCATION, "<standalone>::" + LOCATION));
    }

    public void testAnotherHostIsNotThisProject() {
        assertFalse(HeadlessProgramProvider.isRecordedProject(LOCATION, "other-workstation::" + LOCATION));
    }

    public void testAnotherProjectLocationIsNotThisProject() {
        assertFalse(HeadlessProgramProvider.isRecordedProject(LOCATION,
            ItemCheckoutStatus.getProjectPath("/work/projects/other", false)));
        assertFalse(HeadlessProgramProvider.isRecordedProject(LOCATION,
            "<standalone>::" + LOCATION + "_copy"));
        assertFalse(HeadlessProgramProvider.isRecordedProject(LOCATION, "<standalone>::/x" + LOCATION));
    }

    public void testUnrecordedOrMalformedPathsNeverMatch() {
        assertFalse(HeadlessProgramProvider.isRecordedProject(LOCATION, null));
        assertFalse(HeadlessProgramProvider.isRecordedProject(LOCATION, LOCATION));
        assertFalse(HeadlessProgramProvider.isRecordedProject(LOCATION, ""));
        assertFalse(HeadlessProgramProvider.isRecordedProject(LOCATION, "<standalone>::<Transient>"));
    }
}
