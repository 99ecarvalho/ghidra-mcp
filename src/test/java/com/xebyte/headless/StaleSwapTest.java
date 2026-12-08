package com.xebyte.headless;

import ghidra.framework.model.DomainFile;
import ghidra.framework.model.ProjectLocator;
import ghidra.program.model.listing.Program;
import junit.framework.TestCase;
import org.mockito.Mockito;

import java.util.List;

/**
 * The swap of a stale Program for the snapshot prepared without the lock: everything the preparation relied
 * on is checked again under the exclusive lock, and the candidate is released unless it is installed.
 */
public class StaleSwapTest extends TestCase {
    private HeadlessProgramProvider provider;
    private DomainFile opened;
    private DomainFile onServer;
    private Program stale;
    private Program fresh;

    @Override
    protected void setUp() {
        provider = new HeadlessProgramProvider();
        opened = file(false, true, "id");
        onServer = file(true, false, "id");
        Mockito.when(onServer.isCheckedOut()).thenReturn(false);
        stale = program(opened);
        fresh = program(file(false, true, "id"));
        provider.setCurrentProgram(stale);
    }

    private HeadlessProgramProvider.StalePreparation prepared() {
        return new HeadlessProgramProvider.StalePreparation(null, stale, fresh, opened, 3, onServer, true, null);
    }

    public void testAnIdleUnchangedStaleProgramIsReplacedAndOnlyItIsReleased() {
        HeadlessProgramProvider.StaleRecovery result = provider.swapStaleProgram(prepared());
        assertTrue(result.reopened());
        assertNull(result.refusal());
        assertSame(fresh, provider.getProgram("Alpha"));
        assertSame(fresh, provider.getCurrentProgram());
        Mockito.verify(stale).release(provider);
        Mockito.verify(fresh, Mockito.never()).release(Mockito.any());
    }

    public void testAProgramThatWasClosedOrReplacedMeanwhileIsLeftAloneAndTheCandidateIsReleased() {
        Program other = program(file(false, true, "id"));
        provider.closeProgram(stale);
        provider.setCurrentProgram(other); // a different Program now answers to the name
        Mockito.clearInvocations(stale);

        HeadlessProgramProvider.StaleRecovery result = provider.swapStaleProgram(prepared());
        assertSame(HeadlessProgramProvider.StaleRecovery.NOTHING, result);
        assertSame(other, provider.getProgram("Alpha"));
        Mockito.verify(fresh).release(provider);
        Mockito.verify(other, Mockito.never()).release(Mockito.any());
        Mockito.verify(stale, Mockito.never()).release(Mockito.any());
    }

    public void testChangesMadeWhileTheServerWasAskedKeepTheProgramAndReleaseTheCandidate() {
        Mockito.when(stale.isChanged()).thenReturn(true);
        assertRefused("unsaved_changes");
    }

    public void testARunningOperationMeanwhileKeepsTheProgram() {
        Mockito.when(stale.isLocked()).thenReturn(true);
        assertRefused("program_busy");
    }

    public void testAnotherConsumerMeanwhileKeepsTheProgram() {
        Mockito.when(stale.getConsumerList()).thenReturn(List.of(provider, new Object()));
        assertRefused("program_busy");
    }

    public void testACheckoutTakenMeanwhileKeepsTheProgram() {
        Mockito.when(onServer.isCheckedOut()).thenReturn(true);
        assertRefused("owned_checkout");
    }

    public void testPendingLocalWorkMeanwhileKeepsTheProgram() {
        Mockito.when(onServer.canRecover()).thenReturn(true);
        assertRefused("pending_local_work");
    }

    public void testAReplacedFileKeepsTheProgram() {
        Mockito.when(onServer.getFileID()).thenReturn("another");
        assertRefused("file_replaced");
    }

    public void testANewerRevisionOfTheOpenFileKeepsTheProgram() {
        Mockito.when(opened.getVersion()).thenReturn(4);
        assertRefused("reopen_failed");
    }

    private void assertRefused(String reason) {
        HeadlessProgramProvider.StaleRecovery result = provider.swapStaleProgram(prepared());
        assertFalse(result.reopened());
        assertEquals(reason, result.detail().get("reason"));
        assertSame(stale, provider.getProgram("Alpha"));
        Mockito.verify(stale, Mockito.never()).release(Mockito.any());
        Mockito.verify(fresh).release(provider);
    }

    private Program program(DomainFile file) {
        Program program = Mockito.mock(Program.class);
        Mockito.when(program.getDomainFile()).thenReturn(file);
        Mockito.when(program.getName()).thenReturn("Alpha");
        Mockito.when(program.getConsumerList()).thenReturn(List.of(provider));
        Mockito.when(file.getPathname()).thenReturn("/Alpha");
        return program;
    }

    private static DomainFile file(boolean exists, boolean readOnly, String id) {
        DomainFile file = Mockito.mock(DomainFile.class);
        ProjectLocator locator = Mockito.mock(ProjectLocator.class);
        Mockito.when(file.exists()).thenReturn(exists);
        Mockito.when(file.isReadOnly()).thenReturn(readOnly);
        Mockito.when(file.getVersion()).thenReturn(3);
        Mockito.when(file.getFileID()).thenReturn(id);
        Mockito.when(file.getProjectLocator()).thenReturn(locator);
        return file;
    }
}
