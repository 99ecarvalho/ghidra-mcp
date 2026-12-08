package com.xebyte.headless;

import com.xebyte.core.Response;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.ProjectLocator;
import ghidra.program.model.listing.Program;
import junit.framework.TestCase;
import org.mockito.Mockito;

import java.util.Map;

/** Which failures count as a dead repository handle, and which open Programs hold nothing but a published revision. */
public class StaleHandleRecognitionTest extends TestCase {
    public void testTypedAndWrappedFailuresOfADeadRemoteObjectAreRecognised() {
        assertTrue(GhidraMCPHeadlessServer.isStaleSignal(new Response.ReadFailure("x", true)));
        // Most services turn the exception into a message; that message is all that is left of it.
        assertTrue(GhidraMCPHeadlessServer.isStaleSignal(
            Response.err("Error decompiling function: java.rmi.NoSuchObjectException: no such object in table")));
        assertTrue(GhidraMCPHeadlessServer.isStaleSignal(
            Response.text("Error disassembling function: no such object in table")));
    }

    public void testOtherFailuresAndResultsAreNotStaleHandles() {
        assertFalse(GhidraMCPHeadlessServer.isStaleSignal(new Response.ReadFailure("disk", false)));
        assertFalse(GhidraMCPHeadlessServer.isStaleSignal(Response.err("No function found at 1000")));
        assertFalse(GhidraMCPHeadlessServer.isStaleSignal(Response.ok(Map.of("name", "f"))));
        assertFalse(GhidraMCPHeadlessServer.isStaleSignal(Response.text("main @ 00001000")));
        // A long text is a result (a listing or decompilation), not an error message.
        assertFalse(GhidraMCPHeadlessServer.isStaleSignal(
            Response.text("no such object in table".repeat(400))));
    }

    public void testARefusalCarriesItsReasonAndTheRecoveryStepInTheSameBody() {
        Response.ReadFailure refusal = new Response.ReadFailure("not reopened", true, Map.of(
            "recoverable", false, "reason", "unsaved_changes", "recovery", "close_program first"));
        String json = refusal.toJson();
        assertTrue(json, json.contains("\"code\": \"stale_program_handle\"") || json.contains("\"code\":\"stale_program_handle\""));
        assertTrue(json, json.contains("unsaved_changes"));
        assertTrue(json, json.contains("close_program first"));
        assertFalse(new Response.ReadFailure("m", false).toJson().contains("reason"));
    }

    public void testOnlyAReadOnlyPublishedRevisionOfTheProjectIsASnapshot() {
        assertTrue(HeadlessProgramProvider.isPublishedSnapshot(file(false, true, 3, "id", false)));
        // A project file (it exists), a latest-version reader, an anonymous or transient object are not.
        assertFalse(HeadlessProgramProvider.isPublishedSnapshot(file(true, true, 3, "id", false)));
        assertFalse(HeadlessProgramProvider.isPublishedSnapshot(file(false, false, 3, "id", false)));
        assertFalse(HeadlessProgramProvider.isPublishedSnapshot(file(false, true, -1, "id", false)));
        assertFalse(HeadlessProgramProvider.isPublishedSnapshot(file(false, true, 3, null, false)));
        assertFalse(HeadlessProgramProvider.isPublishedSnapshot(file(false, true, 3, "id", true)));
        assertFalse(HeadlessProgramProvider.isPublishedSnapshot(null));
    }

    public void testUnsavedChangesAreNeverReopenedOverAndNameTheStepThatKeepsThem() {
        DomainFile opened = file(false, true, 3, "id", false);
        HeadlessProgramProvider.StaleRecovery clean = HeadlessProgramProvider.unsavedRefusal(program(opened, false), opened);
        assertNull(clean);
        HeadlessProgramProvider.StaleRecovery refused = HeadlessProgramProvider.unsavedRefusal(program(opened, true), opened);
        assertFalse(refused.reopened());
        assertEquals("unsaved_changes", refused.detail().get("reason"));
        assertEquals(false, refused.detail().get("recoverable"));
        assertTrue((String) refused.detail().get("recovery"), ((String) refused.detail().get("recovery")).contains("/checkpoint_write_batch"));
        Mockito.when(opened.isChanged()).thenReturn(true);
        assertNotNull(HeadlessProgramProvider.unsavedRefusal(program(opened, false), opened));
    }

    public void testAnOwnedCheckoutPendingWorkOrAReplacedFileIsNeverReopenedSilently() {
        DomainFile opened = file(false, true, 3, "id", false);
        Program stale = program(opened, false);
        DomainFile same = Mockito.mock(DomainFile.class);
        Mockito.when(same.getFileID()).thenReturn("id");
        assertNull(HeadlessProgramProvider.serverFileRefusal(stale, opened, same));

        DomainFile checkedOut = Mockito.mock(DomainFile.class);
        Mockito.when(checkedOut.getFileID()).thenReturn("id");
        Mockito.when(checkedOut.isCheckedOut()).thenReturn(true);
        HeadlessProgramProvider.StaleRecovery owned = HeadlessProgramProvider.serverFileRefusal(stale, opened, checkedOut);
        assertEquals("owned_checkout", owned.detail().get("reason"));
        assertTrue((String) owned.detail().get("recovery"), ((String) owned.detail().get("recovery")).contains("undo_checkout"));
        assertFalse(owned.reopened());

        for (String pending : new String[] {"changed", "busy", "recover"}) {
            DomainFile work = Mockito.mock(DomainFile.class);
            Mockito.when(work.getFileID()).thenReturn("id");
            Mockito.when(work.isChanged()).thenReturn(pending.equals("changed"));
            Mockito.when(work.isBusy()).thenReturn(pending.equals("busy"));
            Mockito.when(work.canRecover()).thenReturn(pending.equals("recover"));
            assertEquals(pending, "pending_local_work",
                HeadlessProgramProvider.serverFileRefusal(stale, opened, work).detail().get("reason"));
        }

        DomainFile other = Mockito.mock(DomainFile.class);
        Mockito.when(other.getFileID()).thenReturn("another");
        assertEquals("file_replaced",
            HeadlessProgramProvider.serverFileRefusal(stale, opened, other).detail().get("reason"));
    }

    private static Program program(DomainFile file, boolean changed) {
        Program program = Mockito.mock(Program.class);
        Mockito.when(program.getDomainFile()).thenReturn(file);
        Mockito.when(program.getName()).thenReturn("Alpha");
        Mockito.when(program.isChanged()).thenReturn(changed);
        Mockito.when(file.getPathname()).thenReturn("/Alpha");
        return program;
    }

    private static DomainFile file(boolean exists, boolean readOnly, int version, String id, boolean transientProject) {
        DomainFile file = Mockito.mock(DomainFile.class);
        ProjectLocator locator = Mockito.mock(ProjectLocator.class);
        Mockito.when(locator.isTransient()).thenReturn(transientProject);
        Mockito.when(file.exists()).thenReturn(exists);
        Mockito.when(file.isReadOnly()).thenReturn(readOnly);
        Mockito.when(file.getVersion()).thenReturn(version);
        Mockito.when(file.getFileID()).thenReturn(id);
        Mockito.when(file.getProjectLocator()).thenReturn(locator);
        return file;
    }
}
