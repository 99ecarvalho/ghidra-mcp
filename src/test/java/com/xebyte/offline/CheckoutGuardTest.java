package com.xebyte.offline;

import com.xebyte.core.AnnotationScanner;
import com.xebyte.core.McpTool;
import com.xebyte.core.Param;
import com.xebyte.core.ParamSource;
import com.xebyte.core.Response;
import com.xebyte.headless.CheckoutGuard;
import com.xebyte.headless.DirectThreadingStrategy;
import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.framework.client.RepositoryAdapter;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectData;
import ghidra.framework.model.ProjectLocator;
import ghidra.framework.remote.User;
import ghidra.framework.store.ItemCheckoutStatus;
import ghidra.program.model.listing.Program;
import junit.framework.TestCase;

import java.util.Map;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * An edit to a versioned Program of a server-bound project needs this project's exclusive
 * checkout, decided before any transaction; everything else keeps working (#1003).
 */
public class CheckoutGuardTest extends TestCase {
    private HeadlessProgramProvider provider;
    private Project project;
    private ProjectData data;
    private RepositoryAdapter repository;
    private ProjectLocator locator;
    private CheckoutGuard guard;

    @Override
    protected void setUp() throws Exception {
        provider = mock(HeadlessProgramProvider.class);
        project = mock(Project.class);
        data = mock(ProjectData.class);
        repository = mock(RepositoryAdapter.class);
        locator = mock(ProjectLocator.class);
        when(provider.getProject()).thenReturn(project);
        when(project.getProjectData()).thenReturn(data);
        when(data.getRepository()).thenReturn(repository);
        when(data.getProjectLocator()).thenReturn(locator);
        when(repository.getUser()).thenReturn(new User("fixture_a", User.WRITE));
        guard = new CheckoutGuard(provider);
    }

    /** State of one versioned project file and the Program opened from it. */
    private static final class Opened {
        Program program;
        DomainFile file;
        DomainFile view;
    }

    private Opened open(String name, boolean checkedOut, boolean exclusive, String owner) throws Exception {
        Opened o = new Opened();
        o.program = mock(Program.class);
        o.file = mock(DomainFile.class);
        o.view = checkedOut ? o.file : mock(DomainFile.class);  // a read-only revision is a proxy
        when(o.program.getName()).thenReturn(name);
        when(o.program.getDomainFile()).thenReturn(o.view);
        for (DomainFile f : new DomainFile[] {o.file, o.view}) {
            when(f.getFileID()).thenReturn("id-" + name);
            when(f.getPathname()).thenReturn("/" + name);
            when(f.getProjectLocator()).thenReturn(locator);
        }
        when(data.getFile("/" + name)).thenReturn(o.file);
        when(o.file.isVersioned()).thenReturn(true);
        when(o.file.isCheckedOut()).thenReturn(checkedOut);
        when(o.file.isCheckedOutExclusive()).thenReturn(exclusive);
        if (checkedOut) {
            ItemCheckoutStatus status = mock(ItemCheckoutStatus.class);
            when(status.getUser()).thenReturn(owner);
            when(o.file.getCheckoutStatus()).thenReturn(status);
        } else {
            when(o.view.isReadOnly()).thenReturn(true);
        }
        when(provider.getProgram(name)).thenReturn(o.program);
        return o;
    }

    private Opened owned(String name) throws Exception {
        return open(name, true, true, "fixture_a");
    }

    private Opened readOnlyRevision(String name) throws Exception {
        return open(name, false, false, null);
    }

    private void current(Opened o) {
        when(provider.getCurrentProgram()).thenReturn(o.program);
    }

    public void testRefusesVersionedProgramWithoutCheckoutBeforeAnyTransaction() throws Exception {
        Opened main = readOnlyRevision("Main");
        CheckoutGuard.Violation v = guard.inspectRequest("/set_plate_comment", "Main", null);
        assertNotNull(v);
        Map<String, Object> result = v.toResult();
        assertEquals(false, result.get("success"));
        assertEquals("checkout_required", result.get("code"));
        assertEquals("not_checked_out", result.get("reason"));
        assertEquals(false, result.get("mutation_applied"));
        assertEquals("/Main", result.get("path"));
        assertTrue(String.valueOf(result.get("error")).contains("/server/version_control/checkout"));
        verify(main.program, never()).startTransaction(anyString());
    }

    public void testExistingDirtyWorkIsReportedAndNeverTouched() throws Exception {
        Opened main = readOnlyRevision("Main");
        when(main.program.isChanged()).thenReturn(true);
        CheckoutGuard.Violation v = guard.inspectRequest("/rename_function", "Main", null);
        assertNotNull(v);
        assertEquals(true, v.toResult().get("has_unsaved_changes"));
        assertTrue(v.message().contains("/checkpoint_write_batch"));
        assertTrue(v.message().contains("Do not discard"));
        verify(main.program, never()).startTransaction(anyString());
        verify(main.program, never()).save(anyString(), org.mockito.ArgumentMatchers.any());
        verify(main.file, never()).undoCheckout(org.mockito.ArgumentMatchers.anyBoolean());
    }

    public void testOwnedExclusiveCheckoutIsAllowed() throws Exception {
        owned("Main");
        assertNull(guard.inspectRequest("/set_plate_comment", "Main", null));
    }

    public void testNonExclusiveOtherUserAndHijackedCheckoutsAreRefused() throws Exception {
        open("Shared", true, false, "fixture_a");
        assertEquals("not_exclusive", guard.inspectRequest("/rename_function", "Shared", null).toResult().get("reason"));
        open("Theirs", true, true, "fixture_b");
        assertEquals("other_user", guard.inspectRequest("/rename_function", "Theirs", null).toResult().get("reason"));
        Opened hijacked = owned("Hijack");
        when(hijacked.file.isHijacked()).thenReturn(true);
        assertEquals("hijacked", guard.inspectRequest("/rename_function", "Hijack", null).toResult().get("reason"));
    }

    public void testCheckoutWithStaleReadOnlyInstanceMustBeReloaded() throws Exception {
        Opened main = owned("Main");
        when(main.view.isReadOnly()).thenReturn(true);
        CheckoutGuard.Violation v = guard.inspectRequest("/rename_function", "Main", null);
        assertEquals("read_only_revision", v.toResult().get("reason"));
        assertTrue(v.message().contains("/load_program_from_project"));
    }

    public void testUnverifiableCheckoutFailsClosed() throws Exception {
        Opened main = owned("Main");
        when(main.file.getCheckoutStatus()).thenThrow(new java.io.IOException("server unreachable"));
        assertEquals("unverifiable", guard.inspectRequest("/rename_function", "Main", null).toResult().get("reason"));
    }

    public void testPrivateAndTransientProgramsStayEditable() throws Exception {
        // A local import in the shared project: not versioned.
        Opened scratch = owned("Scratch");
        when(scratch.file.isVersioned()).thenReturn(false);
        when(scratch.file.isCheckedOut()).thenReturn(false);
        assertNull(guard.inspectRequest("/run_analysis", "Scratch", null));
        // A freshly imported object that is not stored in the project yet.
        Program fresh = mock(Program.class);
        DomainFile proxy = mock(DomainFile.class);
        when(fresh.getDomainFile()).thenReturn(proxy);
        when(proxy.getProjectLocator()).thenReturn(mock(ProjectLocator.class));
        when(provider.getProgram("Fresh")).thenReturn(fresh);
        assertNull(guard.inspectRequest("/run_analysis", "Fresh", null));
        // A name collision must not make an unsaved (transient) import look like the versioned file.
        Opened versioned = readOnlyRevision("Dup");
        Program imported = mock(Program.class);
        DomainFile importedFile = mock(DomainFile.class);
        ProjectLocator transientLocator = mock(ProjectLocator.class);
        when(transientLocator.isTransient()).thenReturn(true);
        when(imported.getDomainFile()).thenReturn(importedFile);
        when(importedFile.getFileID()).thenReturn("different-id");
        when(importedFile.getPathname()).thenReturn("/Dup");
        when(importedFile.getProjectLocator()).thenReturn(transientLocator);
        when(provider.getProgram("Dup")).thenReturn(imported);
        assertNull(guard.inspectRequest("/run_analysis", "Dup", null));
        assertNotNull(versioned);
    }

    public void testVersionedProgramWhoseProjectFileWasReplacedOrRemovedFailsClosed() throws Exception {
        Opened replaced = readOnlyRevision("Replaced");
        when(replaced.file.getFileID()).thenReturn("another-id");
        assertEquals("identity_changed", guard.inspectRequest("/rename_function", "Replaced", null)
            .toResult().get("reason"));
        Opened removed = owned("Removed");
        when(data.getFile("/Removed")).thenReturn(null);
        when(removed.view.isVersioned()).thenReturn(true);
        assertEquals("identity_changed", guard.inspectRequest("/rename_function", "Removed", null)
            .toResult().get("reason"));
    }

    public void testLocalOnlyProjectIsNeverGuarded() throws Exception {
        readOnlyRevision("Main");
        when(data.getRepository()).thenReturn(null);
        assertNull(guard.inspectRequest("/rename_function", "Main", null));
        when(provider.getProject()).thenReturn(null);
        assertNull(guard.inspectRequest("/rename_function", "Main", null));
    }

    public void testLeaseCheckoutCheckinCheckpointAndLifecycleAreNotEdits() throws Exception {
        current(readOnlyRevision("Main"));
        for (String route : new String[] {
                "/server/version_control/checkout", "/server/version_control/checkin",
                "/server/version_control/undo_checkout",
                "/server/version_control/release_orphaned_checkout", "/checkin_program", "/update_program",
                "/checkpoint_write_batch", "/save_program", "/save_all_programs", "/close_program",
                "/load_program_from_project", "/open_program", "/import_file", "/import_program",
                "/export_program", "/begin_write_batch", "/get_plate_comment", "/list_functions" }) {
            assertNull(route, guard.inspectRequest(route, "Main", null));
            assertNull(route + " (current fallback)", guard.inspectRequest(route, null, null));
        }
    }

    public void testNegativeCurrentCheckedOutProgramDoesNotLicenseAnotherTarget() throws Exception {
        Opened current = owned("Mine");
        Opened other = readOnlyRevision("Other");
        current(current);
        assertNull(guard.inspectRequest("/rename_function", "Mine", null));
        assertNotNull("named target must be judged on its own", guard.inspectRequest("/rename_function", "Other", null));
        verify(other.program, never()).startTransaction(anyString());
    }

    public void testNegativeAbsentSelectorFallsBackToCurrentAndIsChecked() throws Exception {
        Opened current = readOnlyRevision("Main");
        current(current);
        owned("Other");
        for (String blank : new String[] {null, "", "   "}) {
            assertNotNull("blank selector '" + blank + "'", guard.inspectRequest("/set_comment", blank, null));
        }
    }

    public void testNegativeUnknownSelectorNameCannotFallThroughToCurrent() throws Exception {
        Opened main = readOnlyRevision("Main");
        current(main);
        CheckoutGuard.Violation v = guard.inspectRequest("/set_comment", "does-not-exist", null);
        assertNotNull(v);
        assertEquals("program_not_found", v.code());
    }

    public void testUnresolvedSelectorIsRefusedByNameAndNeverInspectsTheCurrentProgram() throws Exception {
        Opened startup = readOnlyRevision("Startup");
        current(startup);
        for (String route : new String[] {"/rename_or_label", "/create_label", "/delete_label"}) {
            CheckoutGuard.Violation v = guard.inspectRequest(route, "libtkelib.so", null);
            assertNotNull(route, v);
            assertEquals(400, v.status());
            assertEquals("program_not_found", v.code());
            assertEquals("unresolved_selector", v.reason());
            Map<String, Object> result = v.toResult();
            assertEquals(false, result.get("success"));
            assertEquals(false, result.get("mutation_applied"));
            assertEquals("libtkelib.so", result.get("program"));
            assertEquals("libtkelib.so", result.get("requested_program"));
            assertTrue(v.message().contains("libtkelib.so"));
            assertFalse("must not name the current Program as the culprit", v.message().contains("/Startup"));
        }
        verify(provider, never()).getCurrentProgram();
        verify(startup.program, never()).startTransaction(anyString());
    }

    public void testUnresolvedSelectorListsTheOpenPrograms() throws Exception {
        Opened startup = owned("Startup");
        when(provider.getAllOpenPrograms()).thenReturn(new Program[] {startup.program});
        CheckoutGuard.Violation v = guard.inspectRequest("/create_label", "/libtkelib.so", null);
        assertTrue(v.message().contains("Open Programs: Startup"));
        assertTrue(v.message().contains("/libtkelib.so"));
    }

    public void testUnresolvedSelectorIsRefusedInALocalProjectToo() throws Exception {
        Opened startup = owned("Startup");
        current(startup);
        when(data.getRepository()).thenReturn(null);
        assertEquals("program_not_found", guard.inspectRequest("/create_label", "libtkelib.so", null).code());
        assertNull("an open Program in a local project stays unchecked", guard.inspectRequest("/create_label", "Startup", null));
        assertNull("empty selector unchanged", guard.inspectRequest("/create_label", "", null));
    }

    public void testUnresolvedExplicitTargetAndDryRunTargetAreRefusedByName() throws Exception {
        owned("Target");
        current(owned("Mine"));
        CheckoutGuard.Violation merge = guard.inspectRequest("/merge_program_documentation", "gone", null);
        assertEquals("program_not_found", merge.code());
        assertEquals("gone", merge.toResult().get("requested_program"));
        CheckoutGuard.Violation dry = guard.inspectRequest("/rename_function", "Target", "gone-dry");
        assertEquals("program_not_found", dry.code());
        assertEquals("gone-dry", dry.toResult().get("requested_program"));
    }

    public void testCheckoutRefusalStaysAConflict() throws Exception {
        readOnlyRevision("Main");
        assertEquals(409, guard.inspectRequest("/create_label", "Main", null).status());
    }

    public void testResolvedSelectorStillReachesTheNamedProgramNotTheCurrentOne() throws Exception {
        owned("libtkelib.so");
        current(readOnlyRevision("Startup"));
        assertNull(guard.inspectRequest("/create_label", "libtkelib.so", null));
    }

    public void testNoProgramLoadedLeavesTheHandlerToReportIt() {
        assertNull(guard.inspectRequest("/set_comment", null, null));
    }

    public void testMergeJudgesOnlyItsTargetNotItsReadOnlySource() throws Exception {
        owned("Target");
        Opened source = readOnlyRevision("Source");
        current(source);
        assertNull("source is only read; the unrelated current Program must not be consulted",
            guard.inspectRequest("/merge_program_documentation", "Target", null));
        readOnlyRevision("Frozen");
        assertNotNull(guard.inspectRequest("/merge_program_documentation", "Frozen", null));
        assertNull("explicit-target routes have no current-Program fallback",
            guard.inspectRequest("/merge_program_documentation", null, null));
    }

    public void testDryRunTransactionTargetIsCheckedToo() throws Exception {
        owned("Main");
        current(readOnlyRevision("Frozen"));
        assertNull(guard.inspectRequest("/rename_function", "Main", null));
        assertNotNull("the scanner would open its rolled-back transaction on the current Program",
            guard.inspectRequest("/rename_function", "Main", ""));
        assertNotNull(guard.inspectRequest("/rename_function", "Main", "Frozen"));
    }

    public void testGenericScriptsAreRefusedInSharedProjectsOnly() throws Exception {
        owned("Main");
        for (String route : new String[] {"/run_ghidra_script", "/run_script_inline"}) {
            CheckoutGuard.Violation v = guard.inspectRequest(route, "Main", null);
            assertNotNull(route, v);
            assertEquals("script_target_not_isolated", v.code());
            assertEquals(false, v.toResult().get("mutation_applied"));
        }
        when(data.getRepository()).thenReturn(null);
        assertNull(guard.inspectRequest("/run_script_inline", "Main", null));
    }

    public void testTransactionBoundaryBackstopRefusesWhateverSelectedTheProgram() throws Exception {
        Opened frozen = readOnlyRevision("Frozen");
        try {
            guard.require(frozen.program);
            fail("a Program without a checkout must be refused");
        } catch (CheckoutGuard.Refused refused) {
            assertEquals("checkout_required", refused.violation().code());
        }
        DirectThreadingStrategy strategy = new DirectThreadingStrategy();
        strategy.setWriteAdmission(guard::require);
        try {
            strategy.executeWrite(frozen.program, "Rename", () -> "edited");
            fail("executeWrite must not run the edit");
        } catch (CheckoutGuard.Refused expected) {
            // refused before startTransaction
        }
        verify(frozen.program, never()).startTransaction(anyString());
        Opened mine = owned("Mine");
        assertEquals("edited", strategy.executeWrite(mine.program, "Rename", () -> "edited"));
    }

    // ---- the route table and the annotation scanner's own parameter reading ----

    /** Tool with the parameter shapes the guard must read exactly like the scanner does. */
    public static class Tools {
        @McpTool(path = "/query_tool", method = "POST")
        public Response queryTool(@Param(value = "program", aliases = {"program_name"}) String program) {
            return Response.ok(Map.of());
        }

        @McpTool(path = "/body_tool", method = "POST")
        public Response bodyTool(@Param(value = "target", source = ParamSource.BODY) String target) {
            return Response.ok(Map.of());
        }
    }

    public void testSelectorIsReadFromTheSourceAndAliasesTheToolBindingUses() {
        AnnotationScanner scanner = new AnnotationScanner(new Tools());
        AnnotationScanner.ParamLookup program = scanner.findParam("/query_tool", "program");
        assertEquals("canonical name first", "A", program.valueFrom(
            Map.of("program", "A", "program_name", "B"), Map.of()));
        assertEquals("alias", "B", program.valueFrom(Map.of("program_name", "B"), Map.of()));
        assertNull("a QUERY parameter is not read from the body",
            program.valueFrom(Map.of(), Map.of("program", "C")));
        AnnotationScanner.ParamLookup target = scanner.findParam("/body_tool", "target");
        assertEquals("T", target.valueFrom(Map.of("target", "Q"), Map.of("target", "T")));
        assertNull("a BODY parameter is not read from the query",
            target.valueFrom(Map.of("target", "Q"), Map.of()));
        assertNull(scanner.findParam("/query_tool", "target"));
        assertNull(scanner.findParam("/missing", "program"));
    }
}
