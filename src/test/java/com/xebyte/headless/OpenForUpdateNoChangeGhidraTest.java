package com.xebyte.headless;

import com.xebyte.core.JsonHelper;
import com.xebyte.core.ProgramScriptService;
import ghidra.GhidraApplicationLayout;
import ghidra.base.project.GhidraProject;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
import ghidra.framework.model.DomainFile;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.task.TaskMonitor;
import org.junit.After;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * Real-SDK regression for the empty check-in versions of task #1087.
 *
 * <p>{@code ProgramContentHandler} calls {@code program.setChanged(true)} whenever a file is
 * opened with {@code okToRecover=true}, even if there is no recovery data. The provider opened
 * every project file that way, so {@code DomainFile.save()} (the {@code save_program} tool)
 * wrote a new local version of an unchanged database. On a checked-out file that version
 * makes {@code canCheckin()} true, and a check-in published a version identical to its
 * predecessor. The shared-server end-to-end check is
 * {@code tests/integration/test_shared_project_version_control.py}.
 */
public class OpenForUpdateNoChangeGhidraTest {

    private Path directory;
    private GhidraProject project;
    private HeadlessProgramProvider provider;
    private DomainFile file;

    @BeforeClass
    public static void initializeGhidra() throws Exception {
        String installDir = System.getenv("GHIDRA_INSTALL_DIR");
        assumeTrue("GHIDRA_INSTALL_DIR is required for real Ghidra tests",
            installDir != null && !installDir.isBlank());
        if (!Application.isInitialized()) {
            ApplicationConfiguration configuration = new ApplicationConfiguration();
            configuration.setInitializeLogging(false);
            Application.initializeApplication(new GhidraApplicationLayout(new File(installDir)),
                configuration);
        }
        // GhidraProject.createProject builds a ghidra: URL; the plain ApplicationConfiguration
        // used by the other real-SDK tests neither registers the protocol handler nor searches classes.
        ghidra.framework.protocol.ghidra.Handler.registerHandler();
        // ProjectData finds the Program content handler through the class searcher, which only
        // scans module jars unless told otherwise (the SDK jars here come from the Maven cache).
        System.setProperty(ghidra.util.classfinder.ClassSearcher.SEARCH_ALL_JARS_PROPERTY, "true");
        ghidra.util.classfinder.ClassSearcher.search(TaskMonitor.DUMMY);
        assumeTrue("Program content handler was not discovered by an earlier class search",
            ghidra.util.classfinder.ClassSearcher.getClasses(ghidra.framework.data.ContentHandler.class)
                .stream().anyMatch(c -> c.getName().equals("ghidra.program.database.ProgramContentHandler")));
    }

    @Before
    public void setUp() throws Exception {
        String scratch = System.getenv().getOrDefault("TKE_SCRATCH", System.getProperty("java.io.tmpdir"));
        directory = Files.createTempDirectory(Path.of(scratch), "ghidra-mcp-open-update-");
        project = GhidraProject.createProject(directory.toString(), "p", false);
        // Not ProgramBuilder: it puts the Program in a test mode whose isChanged() stays false
        // after edits, which would hide exactly the state under test.
        Language language = DefaultLanguageService.getLanguageService()
            .getLanguage(new LanguageID("x86:LE:64:default"));
        Object creator = new Object();
        ProgramDB created = new ProgramDB("Synthetic", language, language.getDefaultCompilerSpec(), creator);
        try {
            int tx = created.startTransaction("memory");
            try {
                created.getMemory().createInitializedBlock("text",
                    created.getAddressFactory().getDefaultAddressSpace().getAddress(0x1000), 0x100,
                    (byte) 0, TaskMonitor.DUMMY, false);
            } finally {
                created.endTransaction(tx, true);
            }
            file = project.getRootFolder().createFile("Synthetic", created, TaskMonitor.DUMMY);
        } finally {
            created.release(creator);
        }
        provider = new HeadlessProgramProvider(project.getProject());
    }

    @After
    public void tearDown() throws Exception {
        provider.closeAllPrograms();
        project.close();
        try (var walk = Files.walk(directory)) {
            walk.sorted(java.util.Comparator.reverseOrder()).forEach(path -> path.toFile().delete());
        }
    }

    /**
     * DomainObjectAdapter.fireEvent bumps the modification number synchronously, whereas
     * listeners are called later from a timer; a save is the only event raised in these tests.
     */
    private static long events(Program program) {
        return program.getModificationNumber();
    }

    @Test
    public void recoverOpenOfAFileWithoutRecoveryDataMakesSaveWriteAVersion() throws Exception {
        // Behaviour of 61ad8618: open with okToRecover=true, then save without any edit.
        Object consumer = new Object();
        assertFalse(file.canRecover());
        Program program = (Program) file.getDomainObject(consumer, true, true, TaskMonitor.DUMMY);
        try {
            assertFalse("the database itself is unchanged", program.isChanged());
            long before = events(program);
            file.save(TaskMonitor.DUMMY);
            assertEquals("DomainFile.save() writes although nothing changed", before + 1, events(program));
        } finally {
            program.release(consumer);
        }
    }

    @Test
    public void providerOpenLeavesTheProgramUnchangedSoSaveWritesNothing() throws Exception {
        Program program = provider.loadProgramFromProjectDetailed("/Synthetic").program;
        assertNotNull(program);
        long before = events(program);
        file.save(TaskMonitor.DUMMY);
        assertEquals("a plain open must not leave a save to write", before, events(program));
    }

    @Test
    public void saveProgramSkipsAnUnchangedProgramAndStillSavesRealEdits() throws Exception {
        Program program = provider.loadProgramFromProjectDetailed("/Synthetic").program;
        ProgramScriptService service = new ProgramScriptService(provider, new DirectThreadingStrategy());

        long before = events(program);
        Map<String, Object> noop = JsonHelper.parseJson(service.saveCurrentProgram("Synthetic").toJson());
        assertEquals(Boolean.TRUE, noop.get("success"));
        assertEquals(Boolean.FALSE, noop.get("saved"));
        assertEquals(before, events(program));

        int tx = program.startTransaction("label");
        try {
            program.getSymbolTable().createLabel(program.getAddressFactory().getDefaultAddressSpace()
                .getAddress(0x1004), "Edited", SourceType.USER_DEFINED);
        } finally {
            program.endTransaction(tx, true);
        }
        assertTrue(program.isChanged());
        Map<String, Object> real = JsonHelper.parseJson(service.saveCurrentProgram("Synthetic").toJson());
        assertEquals(real.toString(), Boolean.TRUE, real.get("saved"));
        assertFalse(program.isChanged());
    }

    @Test
    public void saveAllProgramsDoesNotListUnchangedPrograms() throws Exception {
        Program program = provider.loadProgramFromProjectDetailed("/Synthetic").program;
        ProgramScriptService service = new ProgramScriptService(provider, new DirectThreadingStrategy());
        long before = events(program);
        Map<String, Object> result = JsonHelper.parseJson(service.saveAllOpenPrograms().toJson());
        assertEquals(Boolean.TRUE, result.get("success"));
        assertEquals(0, ((Number) result.get("saved_count")).intValue());
        assertEquals(before, events(program));
    }
}
