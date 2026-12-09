/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.xebyte.headless;

import com.xebyte.core.NamingPolicy;
import com.xebyte.core.ProgramProvider;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.plugin.core.archive.HeadlessArchiveBridge;
import ghidra.app.util.importer.AutoImporter;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.Loaded;
import ghidra.app.util.opinion.LoadResults;
import ghidra.base.project.GhidraProject;
import ghidra.framework.client.RepositoryAdapter;
import ghidra.framework.data.CheckinHandler;
import ghidra.framework.data.DefaultProjectData;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectData;
import ghidra.framework.model.ProjectLocator;
import ghidra.framework.model.ProjectManager;
import ghidra.framework.remote.RepositoryItem;
import ghidra.framework.store.ItemCheckoutStatus;
import ghidra.framework.store.FileSystem;
import ghidra.framework.store.FolderItem;
import ghidra.framework.project.DefaultProjectManager;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.lang.LanguageService;
import ghidra.program.model.listing.Program;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.Msg;
import ghidra.util.exception.VersionException;
import ghidra.util.task.ConsoleTaskMonitor;
import ghidra.util.task.TaskMonitor;

import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.util.Collection;
import java.util.IdentityHashMap;
import java.util.UUID;
import java.util.WeakHashMap;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Headless mode implementation of ProgramProvider.
 *
 * Manages programs directly without relying on GUI services like ProgramManager.
 * Programs can be loaded from files or Ghidra project folders.
 */
public class HeadlessProgramProvider implements ProgramProvider {

    private final Map<String, Program> openPrograms = new ConcurrentHashMap<>();
    private volatile Program currentProgram;
    private final TaskMonitor monitor;
    private volatile Project project;
    private final RepositoryOperationGuard repositoryGuard = RepositoryOperationGuard.fromEnvironment(
        TrackingSSLSocketFactory::abortAll, RepositoryOperationGuard.SocketActivity.TRACKED);
    private final RepositoryHealthProbe repositoryProbe = new RepositoryHealthProbe(repositoryGuard);
    private final RepositorySessionTracker sessions = new RepositorySessionTracker();
    private GhidraProject ghidraProject;  // For headless project management
    // Modification numbers are meaningful only for the same live DomainObject instance.
    private final Map<Program, WriteCheckpointStore.Entry> checkpointedPrograms = new WeakHashMap<>();
    private final Map<Program, WriteCheckpointStore.Entry> unrecordedCheckpoints = new WeakHashMap<>();
    private final Map<Program, DeferredCheckpoint> deferredCheckpoints = new IdentityHashMap<>();
    private Thread checkpointWorker;
    private Map<String, Object> backgroundCheckpointResult;
    private volatile java.util.function.Supplier<Runnable> nativeWorkCompletionSupplier = () -> null;
    private final List<DeferredCheckpoint> completedCheckpointScopes = new ArrayList<>();

    /**
     * Create a new HeadlessProgramProvider.
     */
    public HeadlessProgramProvider() {
        this.monitor = new ConsoleTaskMonitor();
    }

    /**
     * Create a HeadlessProgramProvider with an existing Ghidra project.
     *
     * @param project The Ghidra project to use
     */
    public HeadlessProgramProvider(Project project) {
        this();
        setProject(project);
    }

    @Override
    public Program getCurrentProgram() {
        return currentProgram;
    }

    @Override
    public Program getProgram(String name) {
        if (name == null || name.trim().isEmpty()) {
            return getCurrentProgram();
        }

        String searchName = name.trim();

        // Try exact name match first
        Program exact = openPrograms.get(searchName);
        if (exact != null) {
            return exact;
        }

        // Try case-insensitive match
        for (Map.Entry<String, Program> entry : openPrograms.entrySet()) {
            if (entry.getKey().equalsIgnoreCase(searchName)) {
                return entry.getValue();
            }
        }

        // Try partial match
        for (Map.Entry<String, Program> entry : openPrograms.entrySet()) {
            if (entry.getKey().toLowerCase().contains(searchName.toLowerCase())) {
                return entry.getValue();
            }
        }

        return null;
    }

    /**
     * Whether a program with exactly this name is currently loaded in memory.
     *
     * <p>Unlike {@link #getProgram(String)} this does <em>not</em> fall back to
     * partial matching — overwrite protection must key off the precise
     * destination name, not a fuzzy substring hit. Exact and case-insensitive
     * matches both count as "open".
     */
    private boolean isProgramOpen(String name) {
        return exactOpenProgram(name) != null;
    }

    /**
     * Exact (then case-insensitive) lookup of a loaded program by name.
     *
     * <p>Unlike {@link #getProgram(String)} this never falls back to fuzzy
     * substring matching — callers that resolve a precise destination
     * (overwrite protection, GZF export) must not silently act on a similarly
     * named program.
     *
     * @return the matching open Program, or {@code null} when none matches
     */
    private Program exactOpenProgram(String name) {
        if (name == null || name.isEmpty()) {
            return null;
        }
        Program exact = openPrograms.get(name);
        if (exact != null) {
            return exact;
        }
        for (Map.Entry<String, Program> entry : openPrograms.entrySet()) {
            if (entry.getKey().equalsIgnoreCase(name)) {
                return entry.getValue();
            }
        }
        return null;
    }

    @Override
    public Program[] getAllOpenPrograms() {
        return openPrograms.values().toArray(new Program[0]);
    }

    @Override
    public void setCurrentProgram(Program program) {
        if (program != null) {
            this.currentProgram = program;
            // Ensure it's in our map
            registerProgram(program);
        }
    }

    /**
     * Track a newly-opened Program in {@link #openPrograms}, releasing any
     * prior different instance held under the same name.
     * <p>
     * {@code Program.getName()} is just the leaf filename (e.g.
     * {@code D2Client.dll}), so importing two versions of the same binary —
     * or the same filename from two folders — would otherwise overwrite the
     * earlier map entry without {@code release()}ing it. The orphaned
     * Program's DomainObject consumer reference and DB buffers then stay
     * live for the JVM's lifetime, invisibly accumulating toward the
     * ~5-open-program crash ceiling.
     */
    private void registerProgram(Program program) {
        String name = program.getName();
        Program prior = openPrograms.put(name, program);
        if (prior != null && prior != program) {
            Msg.warn(this, "Program name collision on '" + name
                + "' — releasing previously-tracked instance to avoid a leak. "
                + "Consider closing the earlier program explicitly before "
                + "loading another with the same filename.");
            try {
                prior.release(this);
            } catch (Exception e) {
                Msg.warn(this, "Error releasing displaced program '" + name
                    + "': " + e.getMessage());
            }
            if (currentProgram == prior) {
                currentProgram = program;
            }
        }
    }

    /**
     * Load a program from a binary file.
     *
     * @param file The binary file to import
     * @return The loaded Program, or null on failure
     */
    public Program loadProgramFromFile(File file) {
        if (!file.exists()) {
            Msg.error(this, "File not found: " + file.getAbsolutePath());
            return null;
        }

        try {
            // When a project is open, prefer opening an existing DomainFile with
            // the same name (idempotent re-load) over re-importing — AutoImporter
            // would otherwise throw DuplicateNameException on subsequent calls.
            if (project != null) {
                Program existing = openExistingByName(file.getName());
                if (existing != null) {
                    Msg.info(this, "Reopened existing program from project: "
                        + existing.getName() + " (" + file.getAbsolutePath() + ")");
                    return existing;
                }
            }

            MessageLog log = new MessageLog();
            LoadResults<Program> loadResults = AutoImporter.importByUsingBestGuess(
                file,
                project,  // pass active project so the DomainFile has a real location
                          // (was null → DomainFileProxy → df.save() throws
                          // "Location does not exist for a save operation!")
                "/",   // folder path (ignored when project is null → in-memory)
                this,  // consumer
                log,
                monitor
            );

            // AutoImporter returns Loaded<T> wrappers whose DomainFile is still a
            // transient proxy until save() materialises them into the project tree.
            // Without this step, /save_all_programs later throws ReadOnlyException:
            // "Location does not exist for a save operation!".
            if (loadResults != null && project != null) {
                loadResults.save(monitor);
            }

            Program program = null;
            if (loadResults != null) {
                program = loadResults.getPrimaryDomainObject();
            }

            if (program != null) {
                registerProgram(program);
                if (currentProgram == null) {
                    currentProgram = program;
                }
                Msg.info(this, "Loaded program: " + program.getName() +
                    " (" + file.getAbsolutePath() + ")");
            } else {
                Msg.error(this, "Failed to load program from: " + file.getAbsolutePath());
                if (!log.toString().isEmpty()) {
                    Msg.error(this, "Import log: " + log.toString());
                }
            }

            return program;
        } catch (Exception e) {
            Msg.error(this, "Error loading program from file: " + file.getAbsolutePath(), e);
            return null;
        }
    }

    /**
     * Load a raw binary with an explicit language / compiler spec.
     *
     * Used for firmware blobs and other raw images where AutoImporter's best-guess
     * format detection has no header to latch onto (e.g. ARM Cortex-M .mem dumps).
     * Mirrors {@link #loadProgramFromFile(File)} for openPrograms / currentProgram
     * bookkeeping so subsequent /list_functions, /decompile_function, etc. resolve
     * the result transparently.
     *
     * @param file         The raw binary file
     * @param languageId   Ghidra language ID, e.g. "ARM:LE:32:Cortex"
     * @param compilerSpecId Optional compiler-spec ID; empty/null falls back to the language default
     * @return The loaded Program, or null on failure
     */
    public Program loadProgramFromFileWithLanguage(File file, String languageId, String compilerSpecId) {
        if (!file.exists()) {
            Msg.error(this, "File not found: " + file.getAbsolutePath());
            return null;
        }
        if (languageId == null || languageId.trim().isEmpty()) {
            Msg.error(this, "loadProgramFromFileWithLanguage requires a non-empty languageId");
            return null;
        }
        // Normalize before constructing IDs: a doc-copied " ARM:LE:32:Cortex "
        // passes the non-empty check above but fails the LanguageID lookup.
        languageId = languageId.trim();
        String normalizedCompilerSpecId =
            (compilerSpecId == null) ? "" : compilerSpecId.trim();

        try {
            // Same idempotency guard as loadProgramFromFile: if a project is
            // open and a same-named DomainFile already exists, reopen it
            // rather than re-importing (which would throw DuplicateNameException).
            if (project != null) {
                Program existing = openExistingByName(file.getName());
                if (existing != null) {
                    Msg.info(this, "Reopened existing raw binary from project: "
                        + existing.getName() + " (" + file.getAbsolutePath() + ")");
                    return existing;
                }
            }

            LanguageService langService = DefaultLanguageService.getLanguageService();
            Language language = langService.getLanguage(new LanguageID(languageId));

            CompilerSpec compilerSpec;
            if (!normalizedCompilerSpecId.isEmpty()) {
                compilerSpec = language.getCompilerSpecByID(new CompilerSpecID(normalizedCompilerSpecId));
            } else {
                compilerSpec = language.getDefaultCompilerSpec();
            }

            MessageLog log = new MessageLog();
            Loaded<Program> loaded = AutoImporter.importAsBinary(
                file,
                project, // pass active project so the DomainFile has a real location
                         // (was null → DomainFileProxy → df.save() throws
                         // "Location does not exist for a save operation!")
                "/",    // folder path (ignored when project is null → in-memory)
                language,
                compilerSpec,
                this,   // consumer
                log,
                monitor
            );

            // Materialise the Loaded into the project tree — see twin block in
            // loadProgramFromFile for the full rationale.
            if (loaded != null && project != null) {
                loaded.save(monitor);
            }

            Program program = null;
            if (loaded != null) {
                program = loaded.getDomainObject(this);
            }

            if (program != null) {
                registerProgram(program);
                if (currentProgram == null) {
                    currentProgram = program;
                }
                Msg.info(this, "Loaded raw binary: " + program.getName()
                    + " (" + file.getAbsolutePath() + ") as " + languageId);
            } else {
                Msg.error(this, "Failed to load raw binary from: " + file.getAbsolutePath());
                if (!log.toString().isEmpty()) {
                    Msg.error(this, "Import log: " + log.toString());
                }
            }

            return program;
        } catch (Exception e) {
            Msg.error(this, "Error loading raw binary from file: " + file.getAbsolutePath()
                + " (language=" + languageId + ")", e);
            return null;
        }
    }

    /**
     * Look up a program already imported into the open project by file name and
     * return an opened {@link Program} backed by its {@link DomainFile}.
     *
     * <p>Used by {@link #loadProgramFromFile(File)} and
     * {@link #loadProgramFromFileWithLanguage(File, String, String)} to make
     * repeated load calls idempotent — re-importing under the same name would
     * otherwise throw {@code DuplicateNameException}.
     *
     * @param name DomainFile name (typically {@code file.getName()})
     * @return the opened Program if an entry exists in the project tree, or
     *         {@code null} when no project is open or no match is found
     */
    private Program openExistingByName(String name) {
        if (project == null || name == null || name.isEmpty()) return null;
        try {
            // Hot path: already opened in this session.
            Program cached = openPrograms.get(name);
            if (cached != null) return cached;

            // Idempotency is scoped to the import location (root): the loaders
            // always import under folder "/", so a recursive search could reopen
            // a same-named program from a different folder and break the
            // intended "reload the file I just imported" contract.
            ProjectData pd = project.getProjectData();
            DomainFile df = pd.getFile("/" + name);
            if (df == null) return null;

            Program program = openProjectProgram(df, false);
            if (program != null) {
                openPrograms.put(program.getName(), program);
                if (currentProgram == null) {
                    currentProgram = program;
                }
            }
            return program;
        } catch (Exception e) {
            Msg.warn(this, "openExistingByName failed for '" + name + "': " + e.getMessage());
            return null;
        }
    }

    /**
     * Load a program from a Ghidra project.
     *
     * Back-compat wrapper: returns just the Program (null on failure).
     * Callers that want diagnostics on failure should use
     * {@link #loadProgramFromProjectDetailed(String)} which returns a
     * {@link ProgramLoadResult} with structured failure information.
     *
     * @param projectPath Path to the program within the project (e.g., "/D2Client.dll")
     * @return The loaded Program, or null on failure
     */
    public Program loadProgramFromProject(String projectPath) {
        return loadProgramFromProjectDetailed(projectPath).program;
    }

    /**
     * Load a program from a Ghidra project with structured diagnostics.
     *
     * Opening can fail when the active project is local-only, the exact path
     * does not match the project's hierarchy, or a shared repository cannot
     * supply the file. Version-control operations use the active shared
     * project rather than a separate server connection.
     *
     * This method returns a structured result so the endpoint handler can
     * surface what actually went wrong rather than the legacy bare null.
     */
    public ProgramLoadResult loadProgramFromProjectDetailed(String projectPath) {
        return repositoryGuard.run("Load program", RepositoryOperationGuard.Kind.TRANSFER,
            () -> loadProgramFromProjectLocked(projectPath), failure -> ProgramLoadResult.failure(
                failure.get("error") + " " + failure.get("hint")));
    }

    private synchronized ProgramLoadResult loadProgramFromProjectLocked(String projectPath) {
        if (project == null) {
            return ProgramLoadResult.failure(
                "No project open. Call /open_project first, pointing at the .gpr "
                + "or project directory you want to work against.");
        }

        ProjectData projectData;
        try {
            projectData = project.getProjectData();
        } catch (Exception e) {
            return ProgramLoadResult.failure(
                "Could not access project data: " + e.getMessage());
        }

        DomainFile domainFile;
        try {
            domainFile = projectData.getFile(projectPath);
        } catch (Exception e) {
            return ProgramLoadResult.failure(
                "Path lookup failed: " + e.getMessage());
        }

        if (domainFile == null) {
            // Build a diagnostic with the project's actual file layout so the
            // user can see what's available instead of guessing.
            List<String> available = new ArrayList<>();
            try {
                collectProgramPaths(projectData.getRootFolder(), "", available, 50);
            } catch (Exception e) {
                // Best-effort — diagnostic shouldn't itself fail.
            }

            String serverHint = describeServerBinding(projectData);
            return ProgramLoadResult.notFound(projectPath, available, serverHint);
        }

        try {
            // In particular, a reader reloaded after checkout is already owned
            // by this provider. Calling getDomainObject again would add another
            // identical consumer and prevent the later checkin from closing it.
            Program cached = versionControlProgram(domainFile);
            if (cached != null) {
                return ProgramLoadResult.success(cached);
            }
            if (openPrograms.containsKey(domainFile.getName())) {
                return ProgramLoadResult.failure(
                    "A different project file with this name is already open; close it first.");
            }
            Class<?> objectClass = domainFile.getDomainObjectClass();
            if (objectClass == null || !Program.class.isAssignableFrom(objectClass)) {
                return ProgramLoadResult.failure("Project path is not a Program: " + projectPath);
            }
            Program program = openProjectProgram(domainFile, true);
            if (program == null) {
                String serverHint = describeServerBinding(projectData);
                return ProgramLoadResult.failure(
                    "domainFile.getDomainObject returned null for: " + projectPath
                    + (serverHint.isEmpty() ? "" : " (" + serverHint + ")"));
            }
            Program prior = openPrograms.putIfAbsent(program.getName(), program);
            if (prior != null) {
                // Balance only the consumer acquired above, never the existing
                // tracked program's consumer or an unrelated same-name reader.
                program.release(this);
                return prior == program ? ProgramLoadResult.success(prior)
                    : ProgramLoadResult.failure(
                        "Another project file with this name was opened concurrently.");
            }
            if (currentProgram == null) {
                currentProgram = program;
            }
            Msg.info(this, "Loaded program from project: " + program.getName());
            return ProgramLoadResult.success(program);
        } catch (Exception e) {
            String serverHint = describeServerBinding(projectData);
            Msg.error(this, "Error loading program from project: " + projectPath, e);
            return ProgramLoadResult.failure(
                "Open failed (" + e.getClass().getSimpleName() + "): " + e.getMessage()
                + (serverHint.isEmpty() ? "" : ". " + serverHint));
        }
    }

    private Program openProjectProgram(DomainFile file, boolean recover) throws Exception {
        if (project.getProjectData().getRepository() != null && file.isVersioned()
                && !file.isCheckedOut() && !file.isHijacked() && !file.isLink()) {
            // DEFAULT_VERSION does not remember which published version its
            // remote buffer opened. Pin it so a read retry cannot change revisions.
            int version = file.getVersion();
            if (version <= 0) throw new IOException("Cannot determine the published Program revision.");
            return openPublishedSnapshot(file, version);
        }
        // Both okToUpgrade=true (OpenMode.UPGRADE, which also re-runs the property fixes) and
        // okToRecover=true mark the Program as changed on open, even though the database is
        // untouched. DomainFile.save() then writes a local version of that unchanged database,
        // and on a checked-out file a check-in publishes it as a new version. So open for
        // update first, upgrade only when Ghidra reports the file needs it, and ask for
        // recovery only when there is recovery data (okToRecover=false would delete it).
        boolean recoverData = recover && file.canRecover();
        try {
            return (Program) file.getDomainObject(this, false, recoverData, repositoryGuard.monitor());
        } catch (VersionException e) {
            if (!e.isUpgradable()) {
                throw e;
            }
            return (Program) file.getDomainObject(this, true, recoverData, repositoryGuard.monitor());
        }
    }

    private Program openPublishedSnapshot(DomainFile file, int version) throws Exception {
        // The session is read before the open: a handle replaced meanwhile marks the snapshot stale.
        long session = sessions.current();
        Program snapshot = (Program) file.getReadOnlyDomainObject(this, version, repositoryGuard.monitor());
        if (snapshot != null) sessions.opened(snapshot, session);
        return snapshot;
    }

    /**
     * An open Program that is nothing but a published revision read page by page from the server: it
     * holds no local copy, no checkout and no change, so it can be dropped and read again at any time.
     */
    static boolean isPublishedSnapshot(DomainFile file) {
        return file != null && !file.exists() && file.isReadOnly() && file.getVersion() > 0
            && file.getFileID() != null && file.getProjectLocator() != null
            && !file.getProjectLocator().isTransient();
    }

    /** What an attempt to reopen a Program with a dead repository handle did. */
    record StaleRecovery(boolean reopened, String refusal, Map<String, Object> detail) {
        static final StaleRecovery NOTHING = new StaleRecovery(false, null, Map.of());
    }

    /** Whether a read of this Program is known to hit a dead repository handle. */
    boolean hasStaleSnapshot(Program program) {
        return program != null && sessions.isStale(program);
    }

    /**
     * What the repository part of a reopening left behind. A {@code fresh} Program is only a candidate:
     * it replaces {@code stale} when {@link #swapStaleProgram} accepts it, and {@link #abandonStalePreparation}
     * releases it otherwise. Without one, {@code outcome} is the final answer.
     */
    record StalePreparation(StaleRecovery outcome, Program stale, Program fresh, DomainFile opened, int version,
            DomainFile file, boolean confirmedStale, Project project) {
        static StalePreparation done(StaleRecovery outcome) {
            return new StalePreparation(outcome, null, null, null, 0, null, false, null);
        }
    }

    /**
     * First half of reopening a published snapshot whose repository handle is dead: every call to the
     * Ghidra Server (connect, refresh, file lookup, open of the fresh snapshot at the same revision). It
     * takes no lock and does not hold the provider monitor, so a silent route delays only this request;
     * nothing is installed. A Program with unsaved changes, an owned checkout or pending local work is
     * refused here already, and again by {@link #swapStaleProgram} once the state may have moved.
     *
     * @param stale the Program the read used
     * @param confirmedStale a read of this Program already failed with a dead remote object
     */
    StalePreparation prepareStaleRecovery(Program stale, boolean confirmedStale) {
        Project active = project;
        if (stale == null || active == null || !isOpenInstance(stale)
                || !(confirmedStale || sessions.isStale(stale))) {
            return StalePreparation.done(StaleRecovery.NOTHING);
        }
        DomainFile opened = stale.getDomainFile();
        // Only a published snapshot has remote buffers; a failure elsewhere is not a stale handle.
        if (!isPublishedSnapshot(opened)) return StalePreparation.done(StaleRecovery.NOTHING);
        ProjectData data = active.getProjectData();
        RepositoryAdapter repository = data.getRepository();
        if (repository == null || !data.getProjectLocator().equals(opened.getProjectLocator())) {
            return StalePreparation.done(staleRefusal(stale, "not_in_shared_project",
                "The Program does not belong to the active shared project.",
                "Close it with /close_program and open it again from the active project."));
        }
        StaleRecovery early = unsavedRefusal(stale, opened);
        if (early == null) early = busyRefusal(stale);
        if (early != null) return StalePreparation.done(early);
        int version = opened.getVersion();
        Program fresh;
        DomainFile file;
        try {
            // The repository can recover independently of already-open DB buffers.
            repository.connect();
            // The project's folder view is rebuilt from the server after a new session: do not read it halfway.
            data.refresh(true);
            file = resolveVersionControlFile(opened.getPathname(), false, new LinkedHashMap<>());
            StaleRecovery blocked = serverFileRefusal(stale, opened, file);
            if (blocked != null) return StalePreparation.done(blocked);
            // Reopen only the exact file ID and original published revision.
            fresh = openPublishedSnapshot(file, version);
        } catch (Exception failure) {
            Msg.warn(this, "Could not reopen stale read-only Program " + opened.getPathname(), failure);
            String what = failure.getClass().getSimpleName() + ": " + failure.getMessage();
            if (isConnectivityFailure(failure)) {
                return StalePreparation.done(staleRefusal(stale, "repository_unreachable",
                    "The repository did not answer (" + what + ").",
                    "Restore the connection to the Ghidra Server, then repeat the read; the Program and any "
                        + "local work are untouched."));
            }
            return StalePreparation.done(staleRefusal(stale, "reopen_failed",
                "The published revision did not reopen (" + what + ").",
                "Check the file with /get_program_version_control_status; if it is gone or replaced, "
                    + "close the Program with /close_program."));
        }
        if (fresh == null || fresh == stale) {
            return StalePreparation.done(staleRefusal(stale, "reopen_failed",
                "The original published revision did not reopen.",
                "Close it with /close_program and open it again with /load_program_from_project."));
        }
        return new StalePreparation(null, stale, fresh, opened, version, file, confirmedStale, active);
    }

    /** Releases the candidate of a preparation that is not going to be installed. */
    void abandonStalePreparation(StalePreparation preparation) {
        if (preparation.fresh() == null) return;
        try {
            preparation.fresh().release(this);
        } catch (RuntimeException closeError) {
            Msg.warn(this, "Could not release an unused reopened snapshot", closeError);
        }
    }

    /**
     * Second half: installs the prepared snapshot in place of the stale Program. Only called with exclusive
     * HTTP request admission, so no request is using the Program that is replaced. Everything the
     * preparation relied on is checked again, because the lock was not held while the server answered:
     * the stale Program must still be the open instance, unchanged, idle and eligible. The candidate is
     * released when it is not installed.
     *
     * @return {@link StaleRecovery#NOTHING} when the stale Program is no longer the open one (closed or
     *     already replaced): nothing is left to reopen
     */
    synchronized StaleRecovery swapStaleProgram(StalePreparation prepared) {
        Program stale = prepared.stale();
        Program fresh = prepared.fresh();
        DomainFile opened = prepared.opened();
        boolean installed = false;
        try {
            if (project != prepared.project() || !isOpenInstance(stale)
                    || !(prepared.confirmedStale() || sessions.isStale(stale))) {
                return StaleRecovery.NOTHING;
            }
            if (stale.getDomainFile() != opened || !isPublishedSnapshot(opened)
                    || opened.getVersion() != prepared.version()) {
                return staleRefusal(stale, "reopen_failed",
                    "The Program was replaced while it was being reopened.",
                    "Close it with /close_program and open it again with /load_program_from_project.");
            }
            if (stale.isChanged() || opened.isChanged()) {
                return staleRefusal(stale, "unsaved_changes",
                    "The Program changed while it was being reopened; local work was preserved.",
                    "Keep it with /checkpoint_write_batch, then /close_program and /load_program_from_project.");
            }
            StaleRecovery busy = busyRefusal(stale);
            if (busy != null) return busy;
            StaleRecovery blocked = serverFileRefusal(stale, opened, prepared.file());
            if (blocked != null) return blocked;
            String programName = stale.getName();
            try {
                stale.release(this);
            } catch (RuntimeException closeError) {
                if (!stale.isClosed()) throw closeError;
                Msg.warn(this, "Discarded an already closed stale Program", closeError);
            }
            openPrograms.put(programName, fresh);
            if (currentProgram == stale) currentProgram = fresh;
            installed = true;
            sessions.recovered();
            Msg.info(this, "Reopened " + opened.getPathname() + " at published revision " + prepared.version()
                + " after its remote buffer became invalid.");
            return new StaleRecovery(true, null, Map.of());
        } finally {
            if (!installed) abandonStalePreparation(prepared);
        }
    }

    /** The Program is still tracked under its name, not closed and not replaced by another snapshot. */
    private boolean isOpenInstance(Program program) {
        return !program.isClosed() && openPrograms.get(program.getName()) == program;
    }

    private static final String BUSY_STEP = "Wait for the running operation to finish, then repeat the read.";

    /** A running operation on the Program: it is not replaced under it. */
    private StaleRecovery busyRefusal(Program stale) {
        try {
            requireIdleVersionControlProgram(stale);
            return null;
        } catch (IOException busy) {
            return staleRefusal(stale, "program_busy", busy.getMessage(), BUSY_STEP);
        }
    }

    /** Unsaved changes are the Program's only copy of that work: it is never reopened over them. */
    static StaleRecovery unsavedRefusal(Program stale, DomainFile opened) {
        if (!stale.isChanged() && !opened.isChanged()) return null;
        return staleRefusal(stale, "unsaved_changes", "The Program has unsaved changes.",
            "Keep them with /checkpoint_write_batch, then /close_program and /load_program_from_project; "
                + "nothing was discarded.");
    }

    /** An owned checkout, pending local work or another file under the path: reopening is not the same read. */
    static StaleRecovery serverFileRefusal(Program stale, DomainFile opened, DomainFile current) {
        if (current.isCheckedOut()) {
            return staleRefusal(stale, "owned_checkout", "This project owns a checkout of the file.",
                "Publish it with /server/version_control/checkin or drop it with /server/version_control/"
                    + "undo_checkout, then /close_program and /load_program_from_project.");
        }
        if (current.isChanged() || current.isBusy() || current.canRecover()) {
            return staleRefusal(stale, "pending_local_work", "The file has pending local work.",
                "Inspect it with /get_write_batch_status and /get_program_version_control_status; "
                    + "nothing was discarded.");
        }
        if (!opened.getFileID().equals(current.getFileID())) {
            return staleRefusal(stale, "file_replaced", "The project path now names a different file.",
                "Close it with /close_program and open it again with /load_program_from_project.");
        }
        return null;
    }

    private static boolean isConnectivityFailure(Throwable failure) {
        for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
            if (cause instanceof java.rmi.RemoteException || cause instanceof java.net.SocketException
                    || cause instanceof java.net.SocketTimeoutException
                    || cause instanceof java.net.UnknownHostException || cause instanceof java.io.EOFException
                    || cause instanceof ghidra.framework.client.NotConnectedException) {
                return true;
            }
        }
        return failure.getMessage() != null && failure.getMessage().contains("repository is not connected");
    }

    static StaleRecovery staleRefusal(Program stale, String reason, String error, String step) {
        DomainFile file = stale.getDomainFile();
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("recoverable", false);
        detail.put("reason", reason);
        detail.put("program", stale.getName());
        detail.put("path", file == null ? stale.getName() : file.getPathname());
        detail.put("recovery", step);
        return new StaleRecovery(false, "The repository handle of this Program is stale and it was not "
            + "reopened: " + error, detail);
    }

    /** Session counters and the published snapshots whose repository handle was replaced, for /health. */
    Map<String, Object> repositorySessionReport() {
        Map<String, Object> out = new LinkedHashMap<>();
        RepositoryHealth health = repositoryHealth();
        out.put("repository_session", sessionLabel(health));
        out.put("repository_session_losses", sessions.sessionLosses());
        out.put("repository_event_readers", sessions.eventReaders());
        List<Map<String, Object>> stale = new ArrayList<>();
        for (Program program : openPrograms.values()) {
            if (!sessions.isStale(program)) continue;
            DomainFile file = program.getDomainFile();
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("program", program.getName());
            item.put("path", file == null ? program.getName() : file.getPathname());
            item.put("version", file == null ? null : file.getVersion());
            item.put("reason", "repository_session_replaced");
            stale.add(item);
        }
        out.put("stale_program_handles", stale.size());
        out.put("stale_programs", stale);
        out.put("stale_program_recoveries", sessions.staleRecoveries());
        return out;
    }

    /** Walk the project tree collecting *Program* paths, capped at maxResults. */
    private void collectProgramPaths(DomainFolder folder, String pathPrefix, List<String> out, int maxResults) {
        if (out.size() >= maxResults) return;
        try {
            for (DomainFile file : folder.getFiles()) {
                if (out.size() >= maxResults) return;
                if ("Program".equals(file.getContentType())) {
                    out.add(pathPrefix + "/" + file.getName());
                }
            }
            for (DomainFolder subfolder : folder.getFolders()) {
                if (out.size() >= maxResults) return;
                collectProgramPaths(subfolder, pathPrefix + "/" + subfolder.getName(), out, maxResults);
            }
        } catch (Exception ignore) {
            // best-effort
        }
    }

    /**
     * Describe whether the open project is server-bound, for inclusion in
     * error diagnostics. Empty string when not server-bound (the standalone
     * case). Used by both {@link #loadProgramFromProjectDetailed} and
     * {@link #getProjectServerInfo} so the description is consistent.
     */
    private String describeServerBinding(ProjectData projectData) {
        try {
            ghidra.framework.client.RepositoryAdapter repo = projectData.getRepository();
            if (repo == null) {
                return "Project is local-only (not bound to a Ghidra Server). "
                    + "If you intended a server-checked-out file, the local project "
                    + "must be a shared project — create one via Ghidra GUI or "
                    + "`analyzeHeadless -connect ghidra://host:port/repo` and "
                    + "mount it into this container, then reopen it via "
                    + "/open_project.";
            }
            // Only RepositoryAdapter.getName() is touched here — the
            // server host:port lives behind getServer().getServerInfo(),
            // whose return type differs across Ghidra 12.0.x point builds
            // (String on some, ServerInfo on others) and broke the CI
            // build. The repo name + "bound to a server" is the
            // diagnostic the operator actually needs; they configured the
            // host:port themselves.
            return "Project is bound to a Ghidra Server (repo '" + repo.getName() + "')";
        } catch (Exception e) {
            return "Server binding probe failed: " + e.getClass().getSimpleName();
        }
    }

    /**
     * Server-binding info for the open project, or {@code null} when no
     * project is open. Exposed to the management service so /get_project_info
     * can surface "is this project shared?" without re-implementing the
     * probe.
     */
    public ServerBindingInfo getProjectServerInfo() {
        if (project == null) return null;
        try {
            ghidra.framework.client.RepositoryAdapter repo = project.getProjectData().getRepository();
            if (repo == null) {
                return new ServerBindingInfo(false, null, null);
            }
            // serverInfo (host:port) is intentionally left null — see
            // describeServerBinding: getServer().getServerInfo()'s return
            // type isn't stable across Ghidra 12.0.x point builds. The
            // serverBound flag + repo name are the load-bearing fields.
            return new ServerBindingInfo(true, null, repo.getName());
        } catch (Exception e) {
            return new ServerBindingInfo(false, null, null);
        }
    }

    enum RepositoryHealth { NOT_APPLICABLE, CONNECTED, UNAVAILABLE }

    /** The `repository_session` value of /health and /server/status. */
    static String sessionLabel(RepositoryHealth health) {
        return health == RepositoryHealth.NOT_APPLICABLE ? "not_applicable"
            : health == RepositoryHealth.CONNECTED ? "connected" : "lost";
    }

    RepositoryHealth repositoryHealth() {
        Project current = project;
        if (current == null) return RepositoryHealth.NOT_APPLICABLE;
        try {
            RepositoryAdapter repository = current.getProjectData().getRepository();
            // A sample is fresh for a few seconds; a session the SDK already dropped is lost right away.
            RepositoryHealth health = repository == null
                ? RepositoryHealth.NOT_APPLICABLE
                : repository.isConnected() && repositoryProbe.reachable(current) ? RepositoryHealth.CONNECTED
                : RepositoryHealth.UNAVAILABLE;
            return current == project ? health : RepositoryHealth.UNAVAILABLE;
        } catch (IllegalStateException unavailable) {
            return RepositoryHealth.UNAVAILABLE;
        }
    }

    void startRepositoryProbe() {
        repositoryProbe.start(this::getProject);
    }

    void stopRepositoryProbe() {
        repositoryProbe.close();
    }

    /** Structured result from {@link #loadProgramFromProjectDetailed}. */
    public static class ProgramLoadResult {
        public final boolean success;
        public final Program program;          // null on failure
        public final String error;             // null on success
        public final List<String> availablePaths; // null unless notFound
        public final String serverHint;        // null unless server-relevant

        private ProgramLoadResult(boolean success, Program program, String error,
                                  List<String> availablePaths, String serverHint) {
            this.success = success;
            this.program = program;
            this.error = error;
            this.availablePaths = availablePaths;
            this.serverHint = serverHint;
        }

        public static ProgramLoadResult success(Program program) {
            return new ProgramLoadResult(true, program, null, null, null);
        }

        public static ProgramLoadResult failure(String error) {
            return new ProgramLoadResult(false, null, error, null, null);
        }

        public static ProgramLoadResult notFound(String requestedPath, List<String> available, String serverHint) {
            String msg = "Program not found in project: " + requestedPath;
            if (available != null && !available.isEmpty()) {
                msg += " (project contains " + available.size() + " program file(s); first few: "
                    + String.join(", ", available.subList(0, Math.min(5, available.size()))) + ")";
            } else if (available != null) {
                msg += " (project has no program files)";
            }
            return new ProgramLoadResult(false, null, msg, available, serverHint);
        }
    }

    /** Shared-project / server binding state for {@link #getProjectServerInfo}. */
    public static class ServerBindingInfo {
        public final boolean serverBound;
        public final String serverInfo;  // host:port string, or null when not bound
        public final String repoName;    // repo name on the server, or null

        public ServerBindingInfo(boolean serverBound, String serverInfo, String repoName) {
            this.serverBound = serverBound;
            this.serverInfo = serverInfo;
            this.repoName = repoName;
        }
    }

    /**
     * Close a specific program.
     *
     * @param program The program to close
     */
    @Override
    public boolean closeProgram(Program program) {
        if (program == null) {
            return false;
        }

        openPrograms.remove(program.getName());

        if (currentProgram == program) {
            // Switch to another open program, or null if none
            currentProgram = openPrograms.isEmpty() ? null :
                openPrograms.values().iterator().next();
        }

        try {
            program.release(this);
        } catch (Exception e) {
            Msg.warn(this, "Error releasing program: " + e.getMessage());
        }
        return true;
    }

    /**
     * Close all open programs.
     */
    public void closeAllPrograms() {
        for (Program program : openPrograms.values()) {
            try {
                program.release(this);
            } catch (Exception e) {
                Msg.warn(this, "Error releasing program " + program.getName() + ": " + e.getMessage());
            }
        }
        openPrograms.clear();
        currentProgram = null;
    }

    /**
     * Get the task monitor for this provider.
     *
     * @return The TaskMonitor
     */
    public TaskMonitor getMonitor() {
        return monitor;
    }

    /**
     * Publish a new private Program in the active shared project, without retaining a
     * checkout. Close the saved object first: the SDK forces a checkout for open Programs.
     */
    public Map<String, Object> addProgramToVersionControl(String path, String repoName,
            String comment, boolean keepCheckedOut) {
        return repositoryGuard.run("Publish", RepositoryOperationGuard.Kind.MUTATION,
            () -> addProgramToVersionControlLocked(path, repoName, comment, keepCheckedOut), failure -> {
                if (!RepositoryOperationGuard.UNREACHABLE.equals(failure.get("code"))) return failure;
                // The upload was cut mid-transfer: the SDK could not delete the new item either.
                Map<String, Object> out = new LinkedHashMap<>(failure);
                out.put("partial_server_item_possible", true);
                out.put("hint", failure.get("hint") + " A cut upload leaves a truncated item on the server, listed "
                    + "as version 1 with an open creation checkout (version 0); publishing the same path is refused "
                    + "with incomplete_server_item until the server is restarted.");
                return out;
            });
    }

    private synchronized Map<String, Object> addProgramToVersionControlLocked(String path,
            String repoName, String comment, boolean keepCheckedOut) {
        Map<String, Object> out = versionControlResult();
        VersionControlProgram opened = null;
        DomainFile file = null;
        try {
            RepositoryAdapter repository = requireConnectedProjectRepository();
            if (repoName != null && !repoName.isEmpty() && !repoName.equals(repository.getName())) {
                throw new IOException("repo must match the current project's repository.");
            }
            if (keepCheckedOut) {
                throw new IOException("Publish first, then request an exclusive checkout separately.");
            }
            if (!repository.getUser().hasWritePermission()) {
                throw new IOException("Publishing requires write permission on the active repository.");
            }
            file = resolveProjectProgram(path, false, out);
            requireWritableVersionControlFile(file);
            RepositoryItem existing = file.isVersioned() ? null
                : repository.getItem(file.getParent().getPathname(), file.getName());
            // The project may already have adopted the truncated server item as the file's version 1.
            if (file.isVersioned() && hasIncompleteUpload(file.getCheckouts())
                    || existing != null && isInterruptedPublication(repository, file, existing)) {
                out.put("partial_server_item", true);
                throw refusal(out, "incomplete_server_item", "The server still holds the unfinished upload of this "
                    + "file from an earlier publication that was cut off, and nothing was replaced. The server "
                    + "drops the unfinished item when it restarts; ask the repository administrator, then publish "
                    + "again.");
            }
            if (file.isVersioned() || file.isHijacked() || existing != null) {
                throw new IOException("A repository item already exists at this path; it was not replaced.");
            }
            if (!file.canAddToRepository()) {
                throw new IOException("Program cannot be added to the active repository.");
            }
            String initialComment = comment == null ? "" : comment;
            opened = lockVersionControlProgram(file, true);
            saveVersionControlProgram(opened, initialComment);
            releaseVersionControlProgram(opened, out);
            requireClosedVersionControlFile(file);

            // An exception after dispatch can mean an upload whose response was lost.
            // Report uncertainty, and never retry, overwrite, or delete the local copy here.
            out.put("status", "publication_unknown");
            file.addToVersionControl(initialComment, false, repositoryGuard.monitor());
            addVersionControlStatus(file, out);
            out.put("status", "published");
            if (!file.isVersioned() || file.isCheckedOut()) {
                throw new IOException("Publication did not leave a versioned Program without a checkout.");
            }
            reopenVersionControlProgram(file, opened, out);
            out.put("open", file.isOpen() || versionControlProgram(file) != null);
            out.put("success", true);
        } catch (Exception e) {
            versionControlFailure("Publish", e, file, opened, out);
        } finally {
            unlockVersionControlProgram(opened);
        }
        return out;
    }

    /**
     * Acquire an exclusive checkout in the active project's local store.
     * A server checkout belonging to another project is never treated as ours.
     */
    public Map<String, Object> checkoutProgram(String path) {
        return guardedRepositoryOperation("Checkout", RepositoryOperationGuard.Kind.MUTATION,
            () -> checkoutProgramLocked(path));
    }

    private synchronized Map<String, Object> checkoutProgramLocked(String path) {
        Map<String, Object> out = versionControlResult();
        VersionControlProgram opened = null;
        DomainFile file = null;
        try {
            file = resolveVersionControlFile(path, false, out);
            requireWritableVersionControlFile(file);
            if (file.isCheckedOut()) {
                throw new IOException("File is already checked out to this project.");
            }
            requireNoOrphanedCheckout(file, out);
            if (!file.canCheckout()) {
                throw new IOException("File cannot be checked out to this project.");
            }
            opened = lockVersionControlProgram(file, false);
            releaseVersionControlProgram(opened, out);
            requireClosedVersionControlFile(file);
            if (!file.checkout(true, repositoryGuard.monitor())) {
                throw new IOException("Exclusive checkout denied by the repository.");
            }
            out.put("status", "checked_out");
            if (!file.isCheckedOut() || !file.isCheckedOutExclusive()
                    || file.getCheckoutStatus() == null) {
                throw new IOException("Repository checkout did not attach an exclusive local checkout.");
            }
            reopenVersionControlProgram(file, opened, out);
            addVersionControlStatus(file, out);
            out.put("success", true);
        } catch (Exception e) {
            versionControlFailure("Checkout", e, file, opened, out);
        } finally {
            unlockVersionControlProgram(opened);
        }
        return out;
    }

    /**
     * Undo only this project's checkout. Unsaved edits require a keep copy;
     * they are saved safely before DomainFile creates that private copy.
     */
    public Map<String, Object> undoCheckoutProgram(String path, boolean keepCopy) {
        return guardedRepositoryOperation("Undo checkout", RepositoryOperationGuard.Kind.MUTATION,
            () -> undoCheckoutProgramLocked(path, keepCopy));
    }

    private synchronized Map<String, Object> undoCheckoutProgramLocked(String path, boolean keepCopy) {
        Map<String, Object> out = versionControlResult();
        VersionControlProgram opened = null;
        DomainFile file = null;
        try {
            file = resolveVersionControlFile(path, false, out);
            requireWritableVersionControlFile(file);
            requireOwnedCheckout(file);
            opened = lockVersionControlProgram(file, false);
            releaseVersionControlProgram(opened, out);
            requireClosedVersionControlFile(file);
            String keepName = null;
            if (keepCopy) {
                String base = file.getName() + ".keep";
                keepName = base;
                int suffix = 0;
                RepositoryAdapter repository = project.getProjectData().getRepository();
                while (file.getParent().getFile(keepName) != null
                        || repository.getItem(file.getParent().getPathname(), keepName) != null) {
                    keepName = base + "." + (++suffix);
                }
            }
            file.undoCheckout(keepCopy);
            out.put("status", "checkout_undone");
            out.put("keep_copy", keepCopy);
            if (keepCopy) {
                DomainFile kept = file.getParent().getFile(keepName);
                if (kept == null || kept.isVersioned()) {
                    throw new IOException("Checkout was undone but the keep copy could not be verified.");
                }
                out.put("keep_path", kept.getPathname());
            }
            if (file.isCheckedOut()) {
                throw new IOException("File remains checked out after undo checkout.");
            }
            reopenVersionControlProgram(file, opened, out);
            addVersionControlStatus(file, out);
            out.put("success", true);
        } catch (Exception e) {
            versionControlFailure("Undo checkout", e, file, opened, out);
        } finally {
            unlockVersionControlProgram(opened);
        }
        return out;
    }

    /**
     * Refresh a clean reader, never merge or discard local work. Reopening is
     * required: refreshing project metadata alone leaves an old Program in memory.
     */
    public Map<String, Object> updateProgram(String path) {
        return guardedRepositoryOperation("Update", RepositoryOperationGuard.Kind.TRANSFER,
            () -> updateProgramLocked(path));
    }

    private synchronized Map<String, Object> updateProgramLocked(String path) {
        Map<String, Object> out = versionControlResult();
        VersionControlProgram opened = null;
        DomainFile file = null;
        try {
            file = resolveVersionControlFile(path, false, out);
            if (file.isCheckedOut()) {
                throw new IOException("Update refuses a local checkout; check in or undo it first.");
            }
            out.put("version_before", file.getVersion());
            opened = lockVersionControlProgram(file, false);
            releaseVersionControlProgram(opened, out);
            requireClosedVersionControlFile(file);
            project.getProjectData().refresh(true);
            file = resolveVersionControlFile(file.getPathname(), false, out);
            if (file.isCheckedOut()) {
                throw new IOException("File became checked out during update.");
            }
            requireClosedVersionControlFile(file);
            int serverVersion = serverItem(file).getVersion();
            if (file.getVersion() != serverVersion) {
                throw new IOException("Project refresh did not reach the latest repository version.");
            }
            reopenVersionControlProgram(file, opened, out);
            addVersionControlStatus(file, out);
            out.put("status", "updated");
            out.put("success", true);
        } catch (Exception e) {
            versionControlFailure("Update", e, file, opened, out);
        } finally {
            unlockVersionControlProgram(opened);
        }
        return out;
    }

    /** Observe local checkout identity separately from all server checkout owners. */
    public Map<String, Object> getProgramVersionControlStatus(String path) {
        return guardedRepositoryOperation("Version control status", RepositoryOperationGuard.Kind.READ,
            () -> getProgramVersionControlStatusLocked(path));
    }

    private synchronized Map<String, Object> getProgramVersionControlStatusLocked(String path) {
        Map<String, Object> out = versionControlResult();
        try {
            DomainFile file = resolveVersionControlFile(path, false, out);
            addVersionControlStatus(file, out);
            out.put("status", "observed");
            out.put("success", true);
        } catch (Exception e) {
            out.put("error", "Version control status failed: " + e.getMessage());
        }
        return out;
    }

    /**
     * Save and release a safely-owned program before checking in. Failed
     * publication retains the saved local checkout; failures after publication
     * report the actual server version and remaining local recovery state.
     */
    public Map<String, Object> checkinProgram(String path, String comment, boolean keepCheckedOut) {
        return guardedRepositoryOperation("Checkin", RepositoryOperationGuard.Kind.MUTATION,
            () -> checkinProgramLocked(path, comment, keepCheckedOut));
    }

    private synchronized Map<String, Object> checkinProgramLocked(String path, String comment,
            boolean keepCheckedOut) {
        Map<String, Object> out = versionControlResult();
        VersionControlProgram opened = null;
        DomainFile file = null;
        try {
            file = resolveVersionControlFile(path, true, out);
            requireWritableVersionControlFile(file);
            requireOwnedCheckout(file);
            int versionBefore = serverItem(file).getVersion();
            out.put("version_before", versionBefore);
            if (file.getVersion() != versionBefore) {
                throw new IOException("Checkout is behind the repository; headless checkin cannot merge.");
            }
            opened = lockVersionControlProgram(file, true);
            final String checkinComment = comment == null ? "" : comment;
            saveVersionControlProgram(opened, checkinComment);
            if (!file.canCheckin()) {
                if (file.isCheckedOut() && !file.modifiedSinceCheckout()) {
                    // Nothing was saved since checkout: a check-in would have nothing to
                    // publish. Refuse instead of creating or claiming a version.
                    out.put("code", "no_changes_since_checkout");
                    out.put("mutation_applied", false);
                    out.put("hint", "The checkout has no saved change. Use undo_checkout "
                        + "(/server/version_control/undo_checkout, keep=false) to release it.");
                    throw new IOException("Checkout has no saved change to check in.");
                }
                throw new IOException("File has no saved changes to check in or repository is read-only.");
            }
            releaseVersionControlProgram(opened, out);
            requireClosedVersionControlFile(file);
            file.checkin(new CheckinHandler() {
                public boolean keepCheckedOut() { return keepCheckedOut; }
                public String getComment() { return checkinComment; }
                public boolean createKeepFile() { return false; }
            }, repositoryGuard.monitor());
            int versionAfter = serverItem(file).getVersion();
            out.put("version", versionAfter);
            out.put("version_bumped", versionAfter > versionBefore);
            if (versionAfter <= versionBefore) {
                throw new IOException("Checkin returned without creating a repository version.");
            }
            out.put("status", "checked_in");
            addVersionControlStatus(file, out);
            if (file.isCheckedOut() != keepCheckedOut) {
                throw new IOException("Version was committed, but the requested checkout state was not achieved.");
            }
            out.put("comment", checkinComment);
            out.put("keep_checked_out", keepCheckedOut);
            out.put("success", true);
        } catch (Exception e) {
            versionControlFailure("Checkin", e, file, opened, out);
        } finally {
            unlockVersionControlProgram(opened);
        }
        return out;
    }

    /**
     * Run one repository-bound operation under the stall watchdog: it gives up with a structured
     * {@code repository_unreachable} result instead of waiting for ever on a silent server.
     */
    public Map<String, Object> guardedRepositoryOperation(String operation,
            RepositoryOperationGuard.Kind kind, java.util.function.Supplier<Map<String, Object>> body) {
        return repositoryGuard.run(operation, kind, body, failure -> failure);
    }

    RepositoryOperationGuard repositoryGuard() {
        return repositoryGuard;
    }

    /**
     * Terminate a server checkout that belongs to this user and this project but that the local project
     * does not record (an interrupted checkout whose response never arrived, or a lost local record).
     * Refuses every other checkout and every file that has a local checkout, so no local edit can be
     * discarded. Uses the project's own repository adapter and verifies that the checkout is gone.
     */
    public Map<String, Object> releaseOrphanedCheckout(String path, long checkoutId) {
        return guardedRepositoryOperation("Release orphaned checkout",
            RepositoryOperationGuard.Kind.MUTATION, () -> releaseOrphanedCheckoutLocked(path, checkoutId));
    }

    private synchronized Map<String, Object> releaseOrphanedCheckoutLocked(String path, long checkoutId) {
        Map<String, Object> out = versionControlResult();
        DomainFile file = null;
        try {
            file = resolveVersionControlFile(path, false, out);
            requireWritableVersionControlFile(file);
            out.put("requested_checkout_id", checkoutId);
            if (file.isCheckedOut()) {
                throw refusal(out, "local_checkout_present", "This project has a local checkout of the file; "
                    + "use undo_checkout (it keeps or discards the local work explicitly).");
            }
            ItemCheckoutStatus target = null;
            ItemCheckoutStatus[] checkouts = file.getCheckouts();
            if (checkouts != null) {
                for (ItemCheckoutStatus checkout : checkouts) {
                    if (checkout.getCheckoutId() == checkoutId) target = checkout;
                }
            }
            if (target == null) {
                throw refusal(out, "checkout_not_found", "The repository lists no checkout with this id on the file.");
            }
            RepositoryAdapter repository = project.getProjectData().getRepository();
            if (!repository.getUser().getName().equals(target.getUser())) {
                throw refusal(out, "checkout_owner_mismatch", "The checkout belongs to another repository user.");
            }
            if (!isThisProject(file, target.getProjectPath())) {
                throw refusal(out, "checkout_project_mismatch", "The checkout was made from another project.");
            }
            repository.terminateCheckout(file.getParent().getPathname(), file.getName(), checkoutId, false);
            ItemCheckoutStatus[] remaining = file.getCheckouts();
            if (remaining != null) {
                for (ItemCheckoutStatus checkout : remaining) {
                    if (checkout.getCheckoutId() == checkoutId) {
                        throw new IOException("The checkout is still listed after it was terminated.");
                    }
                }
            }
            out.put("status", "orphaned_checkout_released");
            out.put("released_checkout_id", checkoutId);
            out.put("mutation_applied", true);
            addVersionControlStatus(file, out);
            out.put("success", true);
        } catch (Exception e) {
            versionControlFailure("Release orphaned checkout", e, file, null, out);
        }
        return out;
    }

    /**
     * Whether the server item at the path is the unfinished upload of this very local file: same file id and
     * only the creation checkout (version 0) of this user. A publication that is cut mid-transfer leaves it
     * behind, because the SDK's compensation (delete of the new item) needs the connection that was lost.
     */
    private static boolean isInterruptedPublication(RepositoryAdapter repository, DomainFile file,
            RepositoryItem item) throws IOException {
        String id = file.getFileID();
        if (id == null || !id.equals(item.getFileID())) return false;
        ItemCheckoutStatus[] checkouts = repository.getCheckouts(file.getParent().getPathname(), file.getName());
        if (checkouts == null || checkouts.length == 0) return false;
        String user = repository.getUser().getName();
        for (ItemCheckoutStatus checkout : checkouts) {
            if (checkout.getCheckoutVersion() != 0 || !user.equals(checkout.getUser())) return false;
        }
        return true;
    }

    private static IOException refusal(Map<String, Object> out, String code, String message) {
        out.put("code", code);
        out.put("mutation_applied", false);
        out.put("hint", message);
        return new IOException(message);
    }

    /**
     * Whether a server checkout's recorded project path is this project: the recorded value is
     * "<host>::<project location>", and the host is "<standalone>" when the machine's name could not
     * be resolved at checkout time.
     */
    private static boolean isThisProject(DomainFile file, String recorded) {
        return isRecordedProject(file.getProjectLocator().toString(), recorded);
    }

    static boolean isRecordedProject(String locator, String recorded) {
        if (recorded == null) return false;
        String local = ItemCheckoutStatus.getProjectPath(locator, false);
        int split = recorded.indexOf("::");
        if (split < 0 || !recorded.substring(split + 2).equals(locator)) return false;
        String host = recorded.substring(0, split);
        return host.equals("<standalone>")
            || host.equals(local.substring(0, local.length() - locator.length() - 2));
    }

    /** Server checkouts of this user and project while the local project records none. */
    private List<ItemCheckoutStatus> orphanedCheckouts(DomainFile file, ItemCheckoutStatus[] checkouts)
            throws IOException {
        List<ItemCheckoutStatus> orphans = new ArrayList<>();
        if (file.isCheckedOut() || checkouts == null) return orphans;
        String user = project.getProjectData().getRepository().getUser().getName();
        for (ItemCheckoutStatus checkout : checkouts) {
            if (user.equals(checkout.getUser()) && isThisProject(file, checkout.getProjectPath())) {
                orphans.add(checkout);
            }
        }
        return orphans;
    }

    private void describeOrphanedCheckouts(List<ItemCheckoutStatus> orphans, Map<String, Object> out) {
        List<Map<String, Object>> entries = new ArrayList<>();
        for (ItemCheckoutStatus checkout : orphans) {
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("checkout_id", checkout.getCheckoutId());
            entry.put("version", checkout.getCheckoutVersion());
            entry.put("project", checkout.getProjectPath());
            entry.put("owner", checkout.getUser());
            entry.put("checkout_type", checkout.getCheckoutType().toString());
            entries.add(entry);
        }
        out.put("orphaned_checkouts", entries);
        if (!entries.isEmpty()) {
            out.put("orphaned_checkout", entries.get(0));
            out.putIfAbsent("code", "orphaned_server_checkout");
            out.putIfAbsent("hint", "The repository holds a checkout of this file by this user and project "
                + "that the local project does not record (an interrupted checkout or a lost local record). "
                + "No local edit exists for it: release it with release_orphaned_checkout(path, checkout_id, "
                + "write_token) before checking out again.");
        }
    }

    private void requireNoOrphanedCheckout(DomainFile file, Map<String, Object> out) throws IOException {
        if (hasIncompleteUpload(file.getCheckouts())) {
            throw refusal(out, "incomplete_server_item", INCOMPLETE_UPLOAD_HINT);
        }
        List<ItemCheckoutStatus> orphans = orphanedCheckouts(file, file.getCheckouts());
        if (orphans.isEmpty()) return;
        describeOrphanedCheckouts(orphans, out);
        out.put("mutation_applied", false);
        throw new IOException("The repository already holds a checkout of this file for this user and "
            + "project that the local project does not record; no second checkout was created.");
    }

    private Map<String, Object> versionControlResult() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("success", false);
        out.put("program_released", false);
        return out;
    }

    private RepositoryAdapter requireConnectedProjectRepository() throws IOException {
        if (project == null) {
            throw new IOException("No project open. Call /open_project first.");
        }
        RepositoryAdapter repository = project.getProjectData().getRepository();
        if (repository == null) {
            throw new IOException("Active project is not bound to a Ghidra Server repository.");
        }
        if (!repository.isConnected()) {
            throw new IOException("Active project's repository is not connected.");
        }
        return repository;
    }

    private DomainFile resolveVersionControlFile(String path, boolean useCurrent,
            Map<String, Object> out) throws IOException {
        requireConnectedProjectRepository();
        DomainFile file = resolveProjectProgram(path, useCurrent, out);
        if (!file.isVersioned() || file.isHijacked()) {
            throw new IOException("File is not a versioned Program or has a private hijacking copy.");
        }
        serverItem(file); // A live lookup fails explicitly on missing files or connectivity errors.
        return file;
    }

    private DomainFile resolveProjectProgram(String path, boolean useCurrent,
            Map<String, Object> out) throws IOException {
        ProjectData data = project.getProjectData();
        Program selected = null;
        if (useCurrent && (path == null || path.isEmpty())) {
            selected = currentProgram;
            if (selected == null || selected.getDomainFile() == null) {
                throw new IOException("No current project program; supply an absolute path.");
            }
            if (!data.getProjectLocator().equals(selected.getDomainFile().getProjectLocator())) {
                throw new IOException("Current program does not belong to the active project.");
            }
            path = selected.getDomainFile().getPathname();
        }
        if (path == null || !path.startsWith("/") || path.endsWith("/")) {
            throw new IOException("An exact absolute project file path is required.");
        }
        String[] parts = path.substring(1).split("/", -1);
        DomainFolder folder = data.getRootFolder();
        for (int i = 0; i < parts.length; i++) {
            if (parts[i].isEmpty() || parts[i].equals(".") || parts[i].equals("..")) {
                throw new IOException("Path must not contain empty, '.' or '..' components.");
            }
            if (i < parts.length - 1) {
                // getFolder ignores folder-links, unlike ProjectData.getFile.
                folder = folder.getFolder(parts[i]);
                if (folder == null || folder.isLinked()) {
                    throw new IOException("Project folder not found or is a link: " + path);
                }
            }
        }
        DomainFile file = folder.getFile(parts[parts.length - 1]);
        if (file == null || !path.equals(file.getPathname())
                || !data.getProjectLocator().equals(file.getProjectLocator())) {
            throw new IOException("File not found in the active project: " + path);
        }
        out.put("path", file.getPathname());
        Class<?> objectClass = file.getDomainObjectClass();
        if (file.isLink() || objectClass == null || !Program.class.isAssignableFrom(objectClass)) {
            throw new IOException("Path must identify a Program, not a link or another content type.");
        }
        if (selected != null && !sameVersionControlFile(file, selected.getDomainFile())) {
            throw new IOException("Current program is not the resolved project file.");
        }
        return file;
    }

    private RepositoryItem serverItem(DomainFile file) throws IOException {
        RepositoryItem item = project.getProjectData().getRepository()
            .getItem(file.getParent().getPathname(), file.getName());
        if (item == null || !"Program".equals(item.getContentType())) {
            throw new IOException("Versioned Program not found in the active repository.");
        }
        String id = file.getFileID();
        if (id != null && item.getFileID() != null && !id.equals(item.getFileID())) {
            throw new IOException("Local and repository file identities differ.");
        }
        return item;
    }

    private void requireWritableVersionControlFile(DomainFile file) throws IOException {
        if (!file.isInWritableProject() || file.isReadOnly()) {
            throw new IOException("Version control operation requires a writable local project file.");
        }
    }

    private void requireOwnedCheckout(DomainFile file) throws IOException {
        ItemCheckoutStatus checkout = file.getCheckoutStatus();
        if (!file.isCheckedOut() || checkout == null) {
            throw new IOException("File has no server checkout attached to this local project.");
        }
        String user = project.getProjectData().getRepository().getUser().getName();
        if (!user.equals(checkout.getUser())) {
            throw new IOException("Local checkout belongs to another repository user.");
        }
    }

    private boolean sameVersionControlFile(DomainFile file, DomainFile other) {
        if (other == null || !file.getPathname().equals(other.getPathname())
                || !file.getProjectLocator().equals(other.getProjectLocator())) {
            return false;
        }
        String id = file.getFileID();
        String otherId = other.getFileID();
        return id == null || otherId == null || id.equals(otherId);
    }

    private Program versionControlProgram(DomainFile file) throws IOException {
        Program found = null;
        for (Program program : openPrograms.values()) {
            if (sameVersionControlFile(file, program.getDomainFile())) {
                if (found != null && found != program) {
                    throw new IOException("Multiple open instances refer to this project file.");
                }
                found = program;
            }
        }
        return found;
    }

    private static class VersionControlProgram {
        final Program program;
        final boolean wasCurrent;
        boolean locked;
        boolean released;
        boolean reopenAttempted;

        VersionControlProgram(Program program, boolean wasCurrent) {
            this.program = program;
            this.wasCurrent = wasCurrent;
        }
    }

    private void requireIdleVersionControlProgram(Program program) throws IOException {
        List<Object> consumers = program.getConsumerList();
        if (consumers.size() != 1 || consumers.get(0) != this) {
            throw new IOException("Program is in use by another consumer.");
        }
        if (program.isClosed() || program.isLocked()
                || program.getCurrentTransactionInfo() != null || program.hasTerminatedTransaction()) {
            throw new IOException("Program is busy, locked, or has an active transaction.");
        }
        if (program.getSynchronizedDomainObjects() != null) {
            throw new IOException("Program shares a transaction manager with another domain object.");
        }
        if (AutoAnalysisManager.hasAutoAnalysisManager(program)
                && AutoAnalysisManager.getAnalysisManager(program).isAnalyzing()) {
            throw new IOException("Program analysis is still running.");
        }
    }

    private VersionControlProgram lockVersionControlProgram(DomainFile file, boolean allowDirty)
            throws IOException {
        if (file.isBusy() || file.canRecover()) {
            throw new IOException("File is busy or has recovery data; recover it before version control.");
        }
        Program program = versionControlProgram(file);
        for (Object consumer : file.getConsumers()) {
            if (consumer != this) {
                throw new IOException("Project file is in use by another consumer.");
            }
        }
        if (file.isOpen() && program == null) {
            throw new IOException("Project file is open outside this provider.");
        }
        if (program == null) {
            if (file.isChanged()) {
                throw new IOException("File has unsaved changes outside this provider.");
            }
            return null;
        }
        requireIdleVersionControlProgram(program);
        VersionControlProgram opened = new VersionControlProgram(program, currentProgram == program);
        if (!program.lock("Shared project version control")) {
            throw new IOException("Program has an active transaction.");
        }
        opened.locked = true;
        if (!allowDirty && (program.isChanged() || file.isChanged())) {
            unlockVersionControlProgram(opened);
            throw new IOException("Operation refuses unsaved program changes.");
        }
        return opened;
    }

    private void saveVersionControlProgram(VersionControlProgram opened, String comment)
            throws Exception {
        if (opened != null && opened.program.isChanged()) {
            if (!opened.program.canSave()) {
                throw new IOException("Unsaved edits cannot be saved to this project file.");
            }
            opened.program.save(comment, monitor);
            if (opened.program.isChanged()) {
                throw new IOException("Program still has unsaved changes after save.");
            }
        }
    }

    private void unlockVersionControlProgram(VersionControlProgram opened) {
        if (opened != null && opened.locked) {
            opened.program.unlock();
            opened.locked = false;
        }
    }

    private void releaseVersionControlProgram(VersionControlProgram opened, Map<String, Object> out)
            throws IOException {
        out.put("program_released", false);
        if (opened == null) {
            return;
        }
        // Ghidra forbids closing a locked domain object. Recheck after unlocking;
        // never force an outstanding transaction or release another consumer.
        unlockVersionControlProgram(opened);
        requireIdleVersionControlProgram(opened.program);
        if (opened.program.isChanged()) {
            throw new IOException("Program changed before release; local edits were preserved.");
        }
        opened.program.release(this);
        opened.released = true;
        out.put("program_released", true);
        for (Map.Entry<String, Program> entry : openPrograms.entrySet()) {
            openPrograms.remove(entry.getKey(), opened.program);
        }
        if (currentProgram == opened.program) {
            currentProgram = openPrograms.isEmpty() ? null : openPrograms.values().iterator().next();
        }
        if (!opened.program.isClosed()) {
            throw new IOException("Program acquired another consumer before release; operation stopped.");
        }
    }

    private void requireClosedVersionControlFile(DomainFile file) throws IOException {
        if (file.isOpen() || file.isBusy() || file.isChanged() || !file.getConsumers().isEmpty()
                || file.canRecover()) {
            throw new IOException("File is still in use, dirty, busy, or has recovery data.");
        }
    }

    private void reopenVersionControlProgram(DomainFile file, VersionControlProgram opened,
            Map<String, Object> out) throws Exception {
        if (opened == null || !opened.released || opened.reopenAttempted) {
            return;
        }
        opened.reopenAttempted = true;
        out.put("program_reopened", false);
        Program collision = openPrograms.get(file.getName());
        if (collision != null) {
            throw new IOException("Cannot reopen without displacing another open program.");
        }
        // Never delete crash-recovery data as a side effect of recovery/reload.
        Program program = openProjectProgram(file, true);
        if (program == null) {
            throw new IOException("Project file did not reopen.");
        }
        openPrograms.put(program.getName(), program);
        if (opened.wasCurrent || currentProgram == null) {
            currentProgram = program;
        }
        out.put("program_reopened", true);
    }

    private void versionControlFailure(String operation, Exception error, DomainFile file,
            VersionControlProgram opened, Map<String, Object> out) {
        out.put("success", false);
        out.put("error", operation + " failed (" + error.getClass().getSimpleName() + "): "
            + error.getMessage());
        unlockVersionControlProgram(opened);
        if (file != null && opened != null && opened.released && !opened.reopenAttempted) {
            try {
                reopenVersionControlProgram(file, opened, out);
            } catch (Exception reopenError) {
                out.put("program_reopened", false);
                out.put("reopen_error", reopenError.getMessage());
            }
        }
        if (file != null) {
            try {
                addVersionControlStatus(file, out);
                if (operation.equals("Checkin") && out.get("version_before") instanceof Integer) {
                    int version = (Integer) out.get("server_version");
                    out.put("version", version);
                    out.put("version_bumped", version > (Integer) out.get("version_before"));
                }
            } catch (Exception observationError) {
                out.put("state_error", observationError.getMessage());
            }
        }
    }

    private void addVersionControlStatus(DomainFile file, Map<String, Object> out)
            throws IOException {
        Program program = versionControlProgram(file);
        out.put("file_id", file.getFileID());
        int readerVersion = program == null ? DomainFile.DEFAULT_VERSION : program.getDomainFile().getVersion();
        out.put("local_version", !file.isCheckedOut() && readerVersion > 0 ? readerVersion : file.getVersion());
        out.put("checked_out", file.isCheckedOut());
        out.put("checked_out_exclusive", file.isCheckedOutExclusive());
        out.put("modified_since_checkout", file.modifiedSinceCheckout());
        out.put("open", file.isOpen() || program != null);
        out.put("dirty", file.isChanged() || (program != null && program.isChanged()));
        out.put("busy", file.isBusy() || (program != null && (program.isLocked()
            || program.getCurrentTransactionInfo() != null
            || (AutoAnalysisManager.hasAutoAnalysisManager(program)
                && AutoAnalysisManager.getAnalysisManager(program).isAnalyzing()))));
        out.put("recovery_available", file.canRecover());
        int serverVersion = serverItem(file).getVersion();
        ItemCheckoutStatus local = file.getCheckoutStatus();
        ItemCheckoutStatus[] checkouts = file.getCheckouts();
        List<Map<String, Object>> owners = new ArrayList<>();
        if (checkouts != null) {
            for (ItemCheckoutStatus checkout : checkouts) {
                Map<String, Object> owner = new LinkedHashMap<>();
                owner.put("checkout_id", checkout.getCheckoutId());
                owner.put("owner", checkout.getUser());
                owner.put("project", checkout.getProjectPath());
                owner.put("checkout_type", checkout.getCheckoutType().toString());
                owner.put("version", checkout.getCheckoutVersion());
                owner.put("local", local != null
                    && local.getCheckoutId() == checkout.getCheckoutId());
                owners.add(owner);
            }
        }
        out.put("server_version", serverVersion);
        out.put("checkout_id", local == null ? null : local.getCheckoutId());
        out.put("checkout_owner", local == null ? null : local.getUser());
        out.put("checkouts", owners);
        describeOrphanedCheckouts(orphanedCheckouts(file, checkouts), out);
        describeIncompleteUpload(checkouts, out);
    }

    /**
     * A checkout at version 0 is the creation of the item: it ends when the uploading client finishes.
     * One that never ends means the upload was cut, and the server lists the truncated item as version 1.
     */
    private static boolean hasIncompleteUpload(ItemCheckoutStatus[] checkouts) {
        if (checkouts == null) return false;
        for (ItemCheckoutStatus checkout : checkouts) {
            if (checkout.getCheckoutVersion() == 0) return true;
        }
        return false;
    }

    private static void describeIncompleteUpload(ItemCheckoutStatus[] checkouts, Map<String, Object> out) {
        boolean incomplete = hasIncompleteUpload(checkouts);
        out.put("incomplete_upload", incomplete);
        if (incomplete) {
            out.putIfAbsent("code", "incomplete_server_item");
            out.putIfAbsent("hint", INCOMPLETE_UPLOAD_HINT);
        }
    }

    private static final String INCOMPLETE_UPLOAD_HINT = "The server lists this file, but its creation checkout "
        + "(version 0) was never ended: the upload that created it was cut off, so its content is truncated. Do "
        + "not check it out or read it. The server drops the unfinished item when it restarts; ask the "
        + "repository administrator, then publish the file again.";

    /**
     * Set the Ghidra project for loading programs.
     *
     * @param project The project to use
     */
    public void setProject(Project project) {
        ProjectLocator locator = project == null ? null : project.getProjectLocator();
        File directory = locator == null ? null : locator.getProjectDir();
        var policy = NamingPolicy.getInstance().refreshFromProjectRoot(
            directory == null ? null : directory.toPath());
        if (policy.loaded()) {
            Msg.info(this, "Loaded convention config from " + policy.resolvedFrom());
        } else if (policy.error() != null) {
            Msg.warn(this, "Convention config not loaded: " + policy.error()
                + " — using built-in defaults");
        }
        for (String warning : policy.warnings()) {
            Msg.warn(this, "Convention config: " + warning);
        }
        this.project = project;
        RepositoryAdapter repository = null;
        try {
            repository = project == null ? null : project.getProjectData().getRepository();
        } catch (IllegalStateException unavailable) {
            // A project being closed has no repository to follow.
        }
        sessions.attach(repository);
    }

    /**
     * Get the current project.
     *
     * @return The current project, or null if none set
     */
    public Project getProject() {
        return project;
    }

    /**
     * List all available programs in the current project.
     *
     * @return Array of program paths in the project
     */
    public String[] listProjectPrograms() {
        if (project == null) {
            return new String[0];
        }

        try {
            ProjectData projectData = project.getProjectData();
            DomainFolder rootFolder = projectData.getRootFolder();
            return listFolderContents(rootFolder, "").toArray(new String[0]);
        } catch (Exception e) {
            Msg.error(this, "Error listing project programs", e);
            return new String[0];
        }
    }

    private List<String> listFolderContents(DomainFolder folder, String path) {
        List<String> results = new ArrayList<>();

        try {
            // Add files in this folder
            for (DomainFile file : folder.getFiles()) {
                results.add(path + "/" + file.getName());
            }

            // Recurse into subfolders
            for (DomainFolder subfolder : folder.getFolders()) {
                results.addAll(listFolderContents(subfolder, path + "/" + subfolder.getName()));
            }
        } catch (Exception e) {
            Msg.warn(this, "Error reading folder: " + path);
        }

        return results;
    }

    /**
     * Open a Ghidra project from a .gpr file path.
     *
     * @param projectPath Path to the .gpr file (e.g., "/projects/MyProject.gpr")
     * @return true if project was opened successfully
     */
    public boolean openProject(String projectPath) {
        try {
            File projectFile = new File(projectPath);

            // Handle both .gpr file path and directory path
            File projectDir;
            String projectName;

            if (projectPath.endsWith(".gpr")) {
                projectDir = projectFile.getParentFile();
                projectName = projectFile.getName().replace(".gpr", "");
            } else {
                // Assume it's a directory containing the project
                projectDir = projectFile;
                // Look for .gpr file in the directory
                File[] gprFiles = projectDir.listFiles((dir, name) -> name.endsWith(".gpr"));
                if (gprFiles == null || gprFiles.length == 0) {
                    Msg.error(this, "No .gpr file found in: " + projectPath);
                    return false;
                }
                projectName = gprFiles[0].getName().replace(".gpr", "");
            }

            if (!projectDir.exists()) {
                Msg.error(this, "Project directory not found: " + projectDir.getAbsolutePath());
                return false;
            }

            // Close existing project if any
            if (project != null) {
                closeProject();
            }

            // Go through the low-level ProjectManager so we can pass
            // resetOwner=true. GhidraProject.openProject(..., restore=true) only
            // toggles restoreDefault and hard-codes resetOwner=false, leaving
            // project.prp pinned to whichever username originally created the
            // project. That breaks .tar.gz round-trips between hosts (or between
            // a container running as root and a standalone Ghidra GUI). With
            // resetOwner=true, project.prp is rewritten to the current user on
            // every open.
            ProjectLocator locator = new ProjectLocator(projectDir.getAbsolutePath(), projectName);
            ProjectManager pm = new HeadlessProjectManager();
            ghidraProject = null;
            setProject(pm.openProject(locator, /*restoreDefault*/ true, /*resetOwner*/ true));

            if (project != null) {
                Msg.info(this, "Opened project: " + projectName + " from " + projectDir.getAbsolutePath());
                return true;
            } else {
                Msg.error(this, "Failed to open project: " + projectPath);
                return false;
            }
        } catch (Exception e) {
            Msg.error(this, "Error opening project: " + projectPath, e);
            return false;
        }
    }

    /**
     * Close the current project.
     */
    public void closeProject() {
        if (ghidraProject != null) {
            try {
                // Close all programs from this project first
                closeAllPrograms();
                ghidraProject.close();
                Msg.info(this, "Closed project");
            } catch (Exception e) {
                Msg.warn(this, "Error closing project: " + e.getMessage());
            }
            ghidraProject = null;
        } else if (project != null) {
            try {
                closeAllPrograms();
                project.close();
                Msg.info(this, "Closed project");
            } catch (Exception e) {
                Msg.warn(this, "Error closing project: " + e.getMessage());
            }
        }
        setProject(null);
    }

    /**
     * List all programs available in the current project.
     *
     * @return List of ProjectFileInfo objects with program details
     */
    public List<ProjectFileInfo> listProjectFiles() {
        List<ProjectFileInfo> files = new ArrayList<>();

        if (project == null) {
            return files;
        }

        try {
            ProjectData projectData = project.getProjectData();
            DomainFolder rootFolder = projectData.getRootFolder();
            collectProjectFiles(rootFolder, "", files);
        } catch (Exception e) {
            Msg.error(this, "Error listing project files", e);
        }

        return files;
    }

    private void collectProjectFiles(DomainFolder folder, String path, List<ProjectFileInfo> results) {
        try {
            for (DomainFile file : folder.getFiles()) {
                String filePath = path.isEmpty() ? "/" + file.getName() : path + "/" + file.getName();
                results.add(new ProjectFileInfo(
                    file.getName(),
                    filePath,
                    file.getContentType(),
                    file.isReadOnly()
                ));
            }

            for (DomainFolder subfolder : folder.getFolders()) {
                String subPath = path.isEmpty() ? "/" + subfolder.getName() : path + "/" + subfolder.getName();
                collectProjectFiles(subfolder, subPath, results);
            }
        } catch (Exception e) {
            Msg.warn(this, "Error reading folder: " + path);
        }
    }

    /**
     * Information about a file in a Ghidra project.
     */
    public static class ProjectFileInfo {
        public final String name;
        public final String path;
        public final String contentType;
        public final boolean readOnly;

        public ProjectFileInfo(String name, String path, String contentType, boolean readOnly) {
            this.name = name;
            this.path = path;
            this.contentType = contentType;
            this.readOnly = readOnly;
        }
    }

    // ========================================================================
    // GZF export / import (Ghidra packed-database format)
    // ========================================================================

    /**
     * Resolve a DomainFile in the open project by exact path or by leading-slash
     * path. When neither matches, fall back to a bare program-name search across
     * all folders. Returns null when no project is open or when no match is
     * found.
     *
     * @throws AmbiguousProgramException when a bare name matches files in more
     *     than one folder \u2014 the caller must supply a full project path to
     *     disambiguate rather than have us guess the wrong program.
     */
    private DomainFile findDomainFile(String programIdent) throws AmbiguousProgramException {
        if (project == null || programIdent == null || programIdent.isEmpty()) return null;
        List<DomainFile> matches = new ArrayList<>();
        try {
            ProjectData pd = project.getProjectData();
            DomainFile f = pd.getFile(programIdent);
            if (f != null) return f;
            if (!programIdent.startsWith("/")) {
                f = pd.getFile("/" + programIdent);
                if (f != null) return f;
            }
            collectByName(pd.getRootFolder(), programIdent, matches);
        } catch (Exception e) {
            Msg.warn(this, "findDomainFile failed for '" + programIdent + "': " + e.getMessage());
            return null;
        }
        if (matches.isEmpty()) return null;
        if (matches.size() > 1) {
            throw new AmbiguousProgramException(programIdent, matches.size());
        }
        return matches.get(0);
    }

    private void collectByName(DomainFolder folder, String name, List<DomainFile> out) {
        try {
            for (DomainFile f : folder.getFiles()) {
                if (name.equals(f.getName())) out.add(f);
            }
            for (DomainFolder sub : folder.getFolders()) {
                collectByName(sub, name, out);
            }
        } catch (Exception ignore) {
            // best-effort
        }
    }

    /**
     * Raised when a bare program name matches files in multiple project folders,
     * so resolving it would have to guess which one the caller meant.
     */
    private static final class AmbiguousProgramException extends Exception {
        AmbiguousProgramException(String ident, int matchCount) {
            super("'" + ident + "' is ambiguous: " + matchCount
                + " programs share this filename in different project folders. "
                + "Pass a full project path (e.g. /folder/" + ident + ") to disambiguate.");
        }
    }

    /**
     * Resolve a DomainFolder by path, optionally creating missing intermediate folders.
     * Returns null when no project is open or when {@code createMissing} is false and the
     * folder doesn't exist.
     */
    private DomainFolder resolveFolder(String folderPath, boolean createMissing) {
        if (project == null) return null;
        String p = (folderPath == null || folderPath.isEmpty()) ? "/" : folderPath;
        if (!p.startsWith("/")) p = "/" + p;
        try {
            ProjectData pd = project.getProjectData();
            DomainFolder existing = pd.getFolder(p);
            if (existing != null) return existing;
            if (!createMissing) return null;
            DomainFolder cur = pd.getRootFolder();
            for (String part : p.split("/")) {
                if (part.isEmpty()) continue;
                if (part.equals(".") || part.equals("..")) {
                    Msg.warn(this, "resolveFolder rejecting traversal segment '"
                        + part + "' in '" + folderPath + "'");
                    return null;
                }
                DomainFolder next = cur.getFolder(part);
                if (next == null) next = cur.createFolder(part);
                cur = next;
            }
            return cur;
        } catch (Exception e) {
            Msg.warn(this, "resolveFolder failed for '" + folderPath + "': " + e.getMessage());
            return null;
        }
    }

    /**
     * Export a program to a GZF (packed-database) file on disk.
     *
     * <p>Lookup order:
     * <ol>
     *   <li>An in-memory program (loaded via {@code /load_program} or
     *       {@code /load_program_from_project}) — packed via
     *       {@link ghidra.framework.data.DomainObjectAdapterDB#saveToPackedFile}.
     *       This captures the live RAM state including any analyst edits.</li>
     *   <li>A project DomainFile (not currently loaded) — packed via
     *       {@link DomainFile#packFile}. This is the on-disk state.</li>
     * </ol>
     */
    public ExportResult exportProgramToGzf(String programIdent, File output) {
        if (programIdent == null || programIdent.isEmpty()) {
            return ExportResult.failure("program identifier required");
        }
        if (output == null) {
            return ExportResult.failure("output path required");
        }
        File parent = output.getParentFile();
        if (parent == null || !parent.isDirectory()) {
            return ExportResult.failure("output parent directory does not exist: "
                + (parent == null ? "<none>" : parent.getAbsolutePath()));
        }
        if (output.exists()) {
            return ExportResult.failure("output file already exists: " + output.getAbsolutePath());
        }

        // Prefer the live in-memory program — it includes unsaved analyst edits.
        // Exact match only: getProgram()'s fuzzy substring fallback could pack
        // the wrong program when several open names overlap.
        Program live = exactOpenProgram(programIdent);
        if (live != null) {
            try {
                live.saveToPackedFile(output, monitor);
                return ExportResult.success(live.getName(), output.getAbsolutePath(), output.length());
            } catch (Exception e) {
                Msg.error(this, "saveToPackedFile failed for '" + programIdent + "'", e);
                return ExportResult.failure("saveToPackedFile failed ("
                    + e.getClass().getSimpleName() + "): " + e.getMessage());
            }
        }

        // Fallback: the program isn't loaded but lives in the open project.
        if (project == null) {
            return ExportResult.failure("Program not loaded and no project open. "
                + "Call /load_program (file) or /open_project + /load_program_from_project first.");
        }
        DomainFile df;
        try {
            df = findDomainFile(programIdent);
        } catch (AmbiguousProgramException e) {
            return ExportResult.failure(e.getMessage());
        }
        if (df == null) {
            return ExportResult.failure("Program not found in open programs or project: " + programIdent);
        }
        try {
            df.packFile(output, monitor);
            return ExportResult.success(df.getName(), output.getAbsolutePath(), output.length());
        } catch (Exception e) {
            Msg.error(this, "packFile failed for '" + programIdent + "'", e);
            return ExportResult.failure("packFile failed (" + e.getClass().getSimpleName()
                + "): " + e.getMessage());
        }
    }

    /**
     * Import a GZF (packed-database) file into the open project under {@code targetFolder/targetName}.
     *
     * <p>Missing intermediate folders are created. When {@code targetName} is null or empty the
     * GZF file's basename (sans {@code .gzf}) is used. When the destination already contains a
     * file with the chosen name, the operation either deletes-and-replaces (when {@code overwrite}
     * is true) or fails with a structured error.
     */
    public ImportResult importProgramFromGzf(File gzf, String targetFolder, String targetName, boolean overwrite) {
        // Validate the caller-controlled destination name up front, before any
        // project/file work, so it's reachable in offline tests and a separator
        // or traversal segment never reaches resolveFolder/createFile.
        if (targetName != null && !targetName.isEmpty()) {
            String invalid = HeadlessPaths.validateFilename(targetName);
            if (invalid != null) {
                return ImportResult.failure("invalid target_name: " + invalid);
            }
        }
        if (project == null) {
            return ImportResult.failure("No project open. Call /open_project first.");
        }
        if (gzf == null || !gzf.isFile()) {
            return ImportResult.failure("gzf file not found: "
                + (gzf == null ? "<null>" : gzf.getAbsolutePath()));
        }
        if (!gzf.getName().toLowerCase().endsWith(".gzf")) {
            return ImportResult.failure("not a .gzf file: " + gzf.getName());
        }
        DomainFolder folder = resolveFolder(targetFolder, true);
        if (folder == null) {
            return ImportResult.failure("could not resolve target_folder: " + targetFolder);
        }
        String chosenName = (targetName == null || targetName.isEmpty())
            ? gzf.getName().replaceFirst("(?i)\\.gzf$", "")
            : targetName;
        try {
            DomainFile existing = folder.getFile(chosenName);
            if (existing != null && overwrite && (existing.isVersioned() || existing.isHijacked())) {
                return ImportResult.failure("cannot replace a versioned or hijacked Program; import to a new private path.");
            }
            if (existing != null && !overwrite) {
                return ImportResult.failure("program already exists at "
                    + folder.getPathname() + "/" + chosenName
                    + " (pass overwrite=true to replace).");
            }
            // Enforce the "won't overwrite a loaded program" contract up front,
            // before touching the project tree. Relying on FileInUseException
            // from setName/delete would leave the file half-renamed depending
            // on Ghidra's locking, so check the open-program bookkeeping first
            // and fail with a clear structured error that mutates nothing.
            if (existing != null && isProgramOpen(chosenName)) {
                return ImportResult.failure("cannot overwrite '"
                    + folder.getPathname() + "/" + chosenName
                    + "': program is currently loaded in memory. "
                    + "Close or switch away from it before re-importing.");
            }
            // Recoverable overwrite: move the original aside first and only
            // delete it once the new file is created. If createFile fails
            // (corrupt .gzf, I/O error) the original is renamed back, so the
            // overwrite is never destructive on a failed import.
            DomainFile backup = null;
            if (existing != null) {
                String backupName = chosenName + ".bak-" + System.currentTimeMillis();
                existing.setName(backupName);
                backup = existing;
            }
            try {
                DomainFile created = folder.createFile(chosenName, gzf, monitor);
                if (backup != null) {
                    backup.delete();
                }
                return ImportResult.success(folder.getPathname(), created.getName(), created.getContentType());
            } catch (Exception e) {
                if (backup != null) {
                    try {
                        backup.setName(chosenName);
                    } catch (Exception restoreEx) {
                        Msg.error(this, "failed to restore '" + chosenName
                            + "' after import failure (backup left at " + backup.getName() + ")", restoreEx);
                    }
                }
                throw e;
            }
        } catch (Exception e) {
            Msg.error(this, "GZF import failed for '" + gzf.getAbsolutePath() + "'", e);
            return ImportResult.failure("import failed (" + e.getClass().getSimpleName()
                + "): " + e.getMessage());
        }
    }

    /**
     * Archive the currently open project to a Ghidra-native {@code .gar} file.
     *
     * <p>Unlike {@link #exportProgramToGzf}, this captures the entire project
     * (all programs, folders, tool settings, version-control metadata) in a
     * format that Ghidra's GUI can re-import via <em>File &rarr; Restore Project</em>.
     */
    public ArchiveResult archiveCurrentProject(File garFile) {
        if (project == null) {
            return ArchiveResult.failure("No project open. Call /open_project first.");
        }
        if (garFile == null) {
            return ArchiveResult.failure("output path required");
        }
        File parent = garFile.getParentFile();
        if (parent == null || !parent.isDirectory()) {
            return ArchiveResult.failure("output parent directory does not exist: "
                + (parent == null ? "<none>" : parent.getAbsolutePath()));
        }
        if (garFile.exists()) {
            return ArchiveResult.failure("output file already exists: " + garFile.getAbsolutePath());
        }
        if (!garFile.getName().toLowerCase().endsWith(HeadlessArchiveBridge.ARCHIVE_EXTENSION)) {
            return ArchiveResult.failure("output must end in " + HeadlessArchiveBridge.ARCHIVE_EXTENSION
                + ": " + garFile.getName());
        }
        try {
            HeadlessArchiveBridge.archive(project, garFile, monitor);
            return ArchiveResult.success(project.getName(), garFile.getAbsolutePath(), garFile.length());
        } catch (Exception e) {
            Msg.error(this, "archive failed for project '" + project.getName() + "'", e);
            return ArchiveResult.failure("archive failed (" + e.getClass().getSimpleName()
                + "): " + e.getMessage());
        }
    }

    /**
     * Restore a Ghidra {@code .gar} archive into a fresh on-disk project.
     *
     * <p>Any currently-open project is closed first. The new project is created
     * at {@code parentDir/projectName.rep} + {@code projectName.gpr}; the
     * restored project is <em>not</em> re-opened automatically \u2014 callers
     * should follow up with {@link #openProject} so that owner reset and the
     * usual project-open bookkeeping run via the same code path as a
     * user-driven open.
     */
    public RestoreResult restoreProject(File garFile, String parentDir, String projectName) {
        if (garFile == null || !garFile.isFile()) {
            return RestoreResult.failure("gar file not found: "
                + (garFile == null ? "<null>" : garFile.getAbsolutePath()));
        }
        if (!garFile.getName().toLowerCase().endsWith(HeadlessArchiveBridge.ARCHIVE_EXTENSION)) {
            return RestoreResult.failure("not a " + HeadlessArchiveBridge.ARCHIVE_EXTENSION
                + " file: " + garFile.getName());
        }
        if (parentDir == null || parentDir.isEmpty()) {
            return RestoreResult.failure("parent_dir required");
        }
        if (projectName == null || projectName.isEmpty()) {
            return RestoreResult.failure("project_name required");
        }
        String invalidName = HeadlessPaths.validateFilename(projectName);
        if (invalidName != null) {
            return RestoreResult.failure("invalid project_name: " + invalidName);
        }
        File parent = new File(parentDir);
        if (!parent.isDirectory()) {
            return RestoreResult.failure("parent_dir is not a directory: " + parent.getAbsolutePath());
        }
        ProjectLocator locator = new ProjectLocator(parent.getAbsolutePath(), projectName);
        if (!HeadlessPaths.isWithin(parent, locator.getProjectDir())) {
            return RestoreResult.failure("project_name escapes parent_dir: " + projectName);
        }
        if (locator.getProjectDir().exists() || locator.getMarkerFile().exists()) {
            return RestoreResult.failure("destination project already exists: "
                + locator.toString());
        }
        if (project != null) {
            closeProject();
        }
        try {
            HeadlessArchiveBridge.restore(garFile, locator, monitor);
            return RestoreResult.success(projectName, locator.getProjectDir().getAbsolutePath());
        } catch (Exception e) {
            Msg.error(this, "restore failed for '" + garFile.getAbsolutePath() + "'", e);
            return RestoreResult.failure("restore failed (" + e.getClass().getSimpleName()
                + "): " + e.getMessage());
        }
    }

    /** Structured result for {@link #archiveCurrentProject}. */
    public static class ArchiveResult {
        public final boolean success;
        public final String error;          // null on success
        public final String projectName;    // null on failure
        public final String outputPath;     // null on failure
        public final long sizeBytes;        // 0 on failure

        private ArchiveResult(boolean success, String error, String projectName, String outputPath, long sizeBytes) {
            this.success = success;
            this.error = error;
            this.projectName = projectName;
            this.outputPath = outputPath;
            this.sizeBytes = sizeBytes;
        }

        public static ArchiveResult success(String projectName, String outputPath, long sizeBytes) {
            return new ArchiveResult(true, null, projectName, outputPath, sizeBytes);
        }

        public static ArchiveResult failure(String error) {
            return new ArchiveResult(false, error, null, null, 0L);
        }
    }

    /** Structured result for {@link #restoreProject}. */
    public static class RestoreResult {
        public final boolean success;
        public final String error;          // null on success
        public final String projectName;    // null on failure
        public final String projectDir;     // null on failure

        private RestoreResult(boolean success, String error, String projectName, String projectDir) {
            this.success = success;
            this.error = error;
            this.projectName = projectName;
            this.projectDir = projectDir;
        }

        public static RestoreResult success(String projectName, String projectDir) {
            return new RestoreResult(true, null, projectName, projectDir);
        }

        public static RestoreResult failure(String error) {
            return new RestoreResult(false, error, null, null);
        }
    }

    /** Structured result for {@link #exportProgramToGzf}. */
    public static class ExportResult {
        public final boolean success;
        public final String error;          // null on success
        public final String programName;    // null on failure
        public final String outputPath;     // null on failure
        public final long sizeBytes;        // 0 on failure

        private ExportResult(boolean success, String error, String programName, String outputPath, long sizeBytes) {
            this.success = success;
            this.error = error;
            this.programName = programName;
            this.outputPath = outputPath;
            this.sizeBytes = sizeBytes;
        }

        public static ExportResult success(String programName, String outputPath, long sizeBytes) {
            return new ExportResult(true, null, programName, outputPath, sizeBytes);
        }

        public static ExportResult failure(String error) {
            return new ExportResult(false, error, null, null, 0L);
        }
    }

    /** Structured result for {@link #importProgramFromGzf}. */
    public static class ImportResult {
        public final boolean success;
        public final String error;          // null on success
        public final String folderPath;     // null on failure
        public final String programName;    // null on failure
        public final String contentType;    // null on failure

        private ImportResult(boolean success, String error, String folderPath, String programName, String contentType) {
            this.success = success;
            this.error = error;
            this.folderPath = folderPath;
            this.programName = programName;
            this.contentType = contentType;
        }

        public static ImportResult success(String folderPath, String programName, String contentType) {
            return new ImportResult(true, null, folderPath, programName, contentType);
        }

        public static ImportResult failure(String error) {
            return new ImportResult(false, error, null, null, null);
        }
    }

    /**
     * Check if a project is currently open.
     *
     * @return true if a project is open
     */
    public boolean hasProject() {
        return project != null;
    }

    /** Cheap provider barrier for native work that can outlive an HTTP handler. */
    public List<Map<String, Object>> inspectBusyWriteWork() {
        List<Map<String, Object>> busy = null;
        for (Program program : openPrograms.values()) {
            boolean closed = program.isClosed();
            boolean locked = program.isLocked();
            boolean transaction = program.getCurrentTransactionInfo() != null;
            boolean terminated = program.hasTerminatedTransaction();
            boolean analyzing = AutoAnalysisManager.hasAutoAnalysisManager(program)
                && AutoAnalysisManager.getAnalysisManager(program).isAnalyzing();
            DomainFile file = program.getDomainFile();
            boolean fileBusy = file != null && file.isBusy();
            if (closed || locked || transaction || terminated || analyzing || fileBusy) {
                if (busy == null) busy = new ArrayList<>();
                List<String> reasons = new ArrayList<>();
                if (closed) reasons.add("closed_program");
                if (locked) reasons.add("program_locked");
                if (transaction) reasons.add("active_transaction");
                if (terminated) reasons.add("terminated_transaction");
                if (analyzing) reasons.add("auto_analysis");
                if (fileBusy) reasons.add("domain_file_busy");
                ProjectLocator locator = file == null ? null : file.getProjectLocator();
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("project", locator == null ? "" : locator.toString());
                item.put("path", file == null ? program.getName() : file.getPathname());
                item.put("program", program.getName());
                item.put("reasons", reasons);
                busy.add(item);
            }
        }
        return busy == null ? List.of() : busy;
    }

    /**
     * Persist only changed, safely-owned objects. This never publishes a repository version,
     * ends a transaction, or releases a native checkout. Busy objects remain live and are
     * retried by a worker scoped strictly to those objects, not by an idle lease heartbeat.
     */
    public Map<String, Object> checkpointWriteWork(Path directory, String operation) {
        Map<String, Object> result;
        synchronized (this) {
            result = checkpointWriteWork(directory, operation, new ArrayList<>(openPrograms.values()));
        }
        drainCheckpointCallbacks();
        return result;
    }

    /**
     * The request-local supplier must be lock-free: it is captured under this provider's
     * monitor. Its returned callback (or null) is invoked only outside that monitor.
     */
    public void setNativeWorkCompletionSupplier(java.util.function.Supplier<Runnable> supplier) {
        nativeWorkCompletionSupplier = java.util.Objects.requireNonNull(supplier);
    }

    private Map<String, Object> checkpointWriteWork(Path directory, String operation,
            Collection<Program> programs) {
        Map<String, Object> out = new LinkedHashMap<>();
        List<Map<String, Object>> saved = new ArrayList<>();
        List<Map<String, Object>> pending = new ArrayList<>();
        List<Map<String, Object>> failures = new ArrayList<>();
        out.put("success", false);
        out.put("deferred", false);
        out.put("checkpoint_id", null);
        out.put("programs", saved);
        out.put("latest_by_program", Map.of());
        String logicalOperation = operation != null && operation.matches("[A-Za-z0-9_./-]{1,100}")
            ? operation : "write";
        ProjectLocator locator = project == null ? null : project.getProjectData().getProjectLocator();
        String projectIdentity = locator == null ? "" : locator.toString();
        try (WriteCheckpointStore store = new WriteCheckpointStore(directory, locator)) {
            out.put("checkpoint_id", store.lastId());
            out.put("latest_by_program", store.latestByProgram(projectIdentity));
            for (Program program : programs) {
                WriteCheckpointStore.Entry entry = null;
                try {
                    DomainFile file = program.getDomainFile();
                    boolean transientProgram = isTransientWork(file);
                    boolean dirty = program.isChanged() || (file != null && file.isChanged());
                    WriteCheckpointStore.Entry unrecorded = unrecordedCheckpoints.get(program);
                    // Analysis may be admitted before its first change. A clean-but-active
                    // object still needs a scoped durability boundary when native work ends.
                    boolean nativeBusy = !program.isClosed() && (program.isLocked()
                        || program.getCurrentTransactionInfo() != null || program.hasTerminatedTransaction()
                        || program.getSynchronizedDomainObjects() != null || (file != null && file.isBusy())
                        || (AutoAnalysisManager.hasAutoAnalysisManager(program)
                            && AutoAnalysisManager.getAnalysisManager(program).isAnalyzing()));
                    if (!dirty && !transientProgram && unrecorded == null && !nativeBusy) {
                        finishDeferredCheckpoint(program);
                        continue;
                    }
                    String busy = checkpointBusyReason(program);
                    if (busy != null) {
                        Map<String, Object> item = checkpointProgramIdentity(program);
                        item.put("reason", busy);
                        if (program.isClosed()) {
                            item.put("error", "Program closed before pending work became durable.");
                            failures.add(item);
                            finishDeferredCheckpoint(program);
                        } else {
                            pending.add(item);
                            deferredCheckpoints.computeIfAbsent(program, ignored ->
                                new DeferredCheckpoint(directory, logicalOperation, nativeWorkCompletionSupplier.get()));
                        }
                        continue;
                    }
                    if (!program.lock("Durable MCP write checkpoint")) {
                        Map<String, Object> item = checkpointProgramIdentity(program);
                        item.put("reason", "active_transaction");
                        pending.add(item);
                        deferredCheckpoints.computeIfAbsent(program, ignored ->
                            new DeferredCheckpoint(directory, logicalOperation, nativeWorkCompletionSupplier.get()));
                        continue;
                    }
                    try {
                        // Native modification locks nest. Validate ownership again after acquiring ours.
                        requireCheckpointOwnership(program);
                        long modification = program.getModificationNumber();
                        WriteCheckpointStore.Entry previous = checkpointedPrograms.get(program);
                        if (previous != null && previous.modification == modification
                                && checkpointIdentityMatches(previous, program) && store.contains(previous)
                                && (previous.snapshot_path == null
                                    || java.nio.file.Files.isRegularFile(Path.of(previous.snapshot_path),
                                        java.nio.file.LinkOption.NOFOLLOW_LINKS))) {
                            finishDeferredCheckpoint(program);
                            continue;
                        }
                        if (unrecorded != null && unrecorded.modification == modification
                                && checkpointIdentityMatches(unrecorded, program)) {
                            entry = unrecorded;
                            if (entry.snapshot_path != null) store.syncSnapshot(Path.of(entry.snapshot_path));
                        } else {
                            entry = new WriteCheckpointStore.Entry();
                            entry.project = file == null || file.getProjectLocator() == null
                                ? projectIdentity : file.getProjectLocator().toString();
                            entry.path = file == null ? program.getName() : file.getPathname();
                            entry.file_id = file == null ? null : file.getFileID();
                            entry.checkpoint_id = UUID.randomUUID().toString();
                            entry.operation = logicalOperation;
                            // Only the exact active project's writable backing file may receive a save.
                            DomainFile backing = file == null || project == null ? null
                                : project.getProjectData().getFile(file.getPathname());
                            boolean nativeSave = dirty && !transientProgram && program.canSave()
                                && file != null && file.isInWritableProject() && !file.isReadOnly()
                                && locator != null && locator.equals(file.getProjectLocator())
                                && backing != null && backing.getFileID() != null
                                && backing.getFileID().equals(file.getFileID())
                                && sameVersionControlFile(backing, file);
                            if (nativeSave) {
                                try {
                                    program.save("MCP write checkpoint", monitor);
                                    if (program.isChanged() || file.isChanged()) {
                                        throw new IOException("Program still has unsaved changes after native save.");
                                    }
                                    entry.kind = "native_save";
                                } catch (Exception saveError) {
                                    // A failed save is not proof of durability. Preserve the live state independently.
                                    entry.save_error = saveError.getClass().getSimpleName() + ": " + saveError.getMessage();
                                }
                            }
                            if (entry.kind == null) {
                                entry.kind = "snapshot";
                                Path snapshot = store.snapshotPath(entry.checkpoint_id);
                                entry.snapshot_path = snapshot.toString();
                                program.saveToPackedFile(snapshot.toFile(), monitor);
                                entry.modification = program.getModificationNumber();
                                unrecordedCheckpoints.put(program, entry);
                                store.syncSnapshot(snapshot);
                            }
                            entry.modification = program.getModificationNumber();
                            // A manifest failure must not turn a successful native save into an invisible no-op.
                            unrecordedCheckpoints.put(program, entry);
                        }
                        store.record(entry);
                        checkpointedPrograms.put(program, entry);
                        unrecordedCheckpoints.remove(program);
                        finishDeferredCheckpoint(program);
                        saved.add(entry.result());
                        out.put("checkpoint_id", store.lastId());
                        out.put("latest_by_program", store.latestByProgram(projectIdentity));
                    } finally {
                        program.unlock();
                    }
                } catch (Exception error) {
                    Map<String, Object> item = checkpointProgramIdentity(program);
                    item.put("error", error.getClass().getSimpleName() + ": " + error.getMessage());
                    if (entry != null && entry.snapshot_path != null) {
                        item.put("snapshot_path", entry.snapshot_path);
                    }
                    failures.add(item);
                    finishDeferredCheckpoint(program);
                }
            }
            out.put("success", failures.isEmpty() && pending.isEmpty());
        } catch (Exception error) {
            out.put("error", "Checkpoint storage failed (" + error.getClass().getSimpleName()
                + "): " + error.getMessage());
            out.put("code", "checkpoint_failed");
            out.put("success", false);
            // Stop scoped retries on storage failures; never replay uncertain native writes.
            for (Program program : programs) {
                if (checkpointBusyReason(program) == null || program.isClosed()) finishDeferredCheckpoint(program);
            }
        }
        out.put("deferred", !pending.isEmpty());
        if (!pending.isEmpty()) {
            out.put("pending", pending);
            if (!out.containsKey("error")) {
                out.put("code", "checkpoint_deferred");
                out.put("error", "Native work is not idle; checkpoint durability is pending.");
            }
        }
        if (!failures.isEmpty()) {
            out.put("failures", failures);
            out.put("code", "checkpoint_failed");
            out.put("error", "Checkpoint failed; live work and any snapshot output were retained.");
        }
        if (backgroundCheckpointResult != null) out.put("last_background_checkpoint", backgroundCheckpointResult);
        startCheckpointWorker();
        return out;
    }

    private boolean checkpointIdentityMatches(WriteCheckpointStore.Entry entry, Program program) {
        DomainFile file = program.getDomainFile();
        return java.util.Objects.equals(entry.path, file == null ? program.getName() : file.getPathname())
            && java.util.Objects.equals(entry.file_id, file == null ? null : file.getFileID())
            && java.util.Objects.equals(entry.project, file == null || file.getProjectLocator() == null
                ? (project == null ? "" : project.getProjectData().getProjectLocator().toString())
                : file.getProjectLocator().toString());
    }

    private Map<String, Object> checkpointProgramIdentity(Program program) {
        DomainFile file = program.getDomainFile();
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("path", file == null ? program.getName() : file.getPathname());
        item.put("file_id", file == null ? null : file.getFileID());
        return item;
    }

    private void requireCheckpointOwnership(Program program) throws IOException {
        List<Object> consumers = program.getConsumerList();
        if (consumers.size() != 1 || consumers.get(0) != this) {
            throw new IOException("Program has foreign consumers; no save or snapshot was attempted.");
        }
        DomainFile file = program.getDomainFile();
        if (file != null) {
            for (Object consumer : file.getConsumers()) {
                if (consumer != this) throw new IOException("Project file has foreign consumers.");
            }
        }
    }

    private String checkpointBusyReason(Program program) {
        if (program.isClosed()) return "closed_program";
        try {
            requireIdleVersionControlProgram(program);
            requireCheckpointOwnership(program);
            DomainFile file = program.getDomainFile();
            if (file != null && file.isBusy()) return "domain_file_busy";
            return null;
        } catch (IOException busy) {
            return busy.getMessage();
        }
    }

    private static final class DeferredCheckpoint {
        final Path directory;
        final String operation;
        final Runnable completion;

        DeferredCheckpoint(Path directory, String operation, Runnable completion) {
            this.directory = directory;
            this.operation = operation;
            this.completion = completion;
        }
    }

    private void finishDeferredCheckpoint(Program program) {
        DeferredCheckpoint scope = deferredCheckpoints.remove(program);
        if (scope != null) completedCheckpointScopes.add(scope);
    }

    /** Completion callbacks must never run under the provider monitor. */
    private void drainCheckpointCallbacks() {
        List<DeferredCheckpoint> completed;
        synchronized (this) {
            completed = new ArrayList<>(completedCheckpointScopes);
            completedCheckpointScopes.clear();
        }
        for (DeferredCheckpoint scope : completed) {
            if (scope.completion != null) scope.completion.run();
        }
    }

    private void startCheckpointWorker() {
        if (deferredCheckpoints.isEmpty() || checkpointWorker != null) return;
        checkpointWorker = new Thread(() -> {
            boolean restart = false;
            try {
                while (true) {
                    Map<Program, DeferredCheckpoint> ready = new IdentityHashMap<>();
                    synchronized (HeadlessProgramProvider.this) {
                        if (deferredCheckpoints.isEmpty()) {
                            restart = true; // Only a clean drain may hand newly queued work to another worker.
                            return;
                        }
                        for (Map.Entry<Program, DeferredCheckpoint> task : deferredCheckpoints.entrySet()) {
                            if (checkpointBusyReason(task.getKey()) == null || task.getKey().isClosed()) {
                                ready.put(task.getKey(), task.getValue());
                            }
                        }
                        for (Program program : ready.keySet()) finishDeferredCheckpoint(program);
                    }
                    for (Map.Entry<Program, DeferredCheckpoint> task : ready.entrySet()) {
                        synchronized (HeadlessProgramProvider.this) {
                            DeferredCheckpoint request = task.getValue();
                            backgroundCheckpointResult = null;
                            backgroundCheckpointResult = checkpointWriteWork(request.directory,
                                request.operation, List.of(task.getKey()));
                            if (!Boolean.TRUE.equals(backgroundCheckpointResult.get("success"))
                                    && !Boolean.TRUE.equals(backgroundCheckpointResult.get("deferred"))) {
                                Msg.error(this, "Deferred checkpoint failed: " + backgroundCheckpointResult);
                            }
                        }
                    }
                    drainCheckpointCallbacks();
                    Thread.sleep(250);
                }
            } catch (InterruptedException interrupted) {
                restart = false;
                Thread.currentThread().interrupt();
            } catch (RuntimeException | LinkageError error) {
                restart = false;
                synchronized (HeadlessProgramProvider.this) {
                    backgroundCheckpointResult = Map.of("success", false, "code", "checkpoint_failed",
                        "error", error.getClass().getSimpleName() + ": " + error.getMessage());
                }
                Msg.error(this, "Deferred checkpoint worker failed; live work was retained.", error);
            } finally {
                synchronized (HeadlessProgramProvider.this) {
                    checkpointWorker = null;
                    if (restart) startCheckpointWorker();
                }
            }
        }, "ghidra-mcp-pending-checkpoint");
        checkpointWorker.setDaemon(true);
        checkpointWorker.start();
    }

    /**
     * Inspect only local pending work, never other users' repository checkouts.
     * The private filesystem's throwing inventory methods avoid the cached,
     * failure-swallowing DomainFolder listing APIs. No files are opened or changed.
     */
    public synchronized List<Map<String, Object>> inspectPendingWriteWork() throws IOException {
        Map<String, Map<String, Object>> pending = new LinkedHashMap<>();
        if (project != null) {
            ProjectData data = project.getProjectData();
            if (!(data instanceof DefaultProjectData localData)) {
                throw new IOException("The current project's local storage cannot be inspected.");
            }
            FileSystem files = localData.getPrivateFileSystem();
            if (!files.isOnline()) {
                throw new IOException("The current project's local storage is offline.");
            }
            inspectPendingFolder(data, files, "/", pending);
        }
        // Include all open programs, including imported, not-yet-persisted objects.
        for (Program program : openPrograms.values()) {
            DomainFile file = program.getDomainFile();
            boolean transientProgram = isTransientWork(file);
            boolean dirty = program.isChanged() || (file != null && file.isChanged());
            boolean checkedOut = file != null && file.isCheckedOut();
            boolean recovery = file != null && file.canRecover();
            if (transientProgram || dirty || checkedOut || recovery) {
                addPendingWriteWork(pending, file, program.getName(), transientProgram,
                    checkedOut, dirty, recovery);
            }
        }
        return new ArrayList<>(pending.values());
    }

    /**
     * An open object that exists only in memory. A published snapshot is not: it is the server's copy,
     * identified without asking the repository, so it stays clean (no pending work, nothing to
     * checkpoint) while the repository is unreachable, unlike a program that failed the lookup below.
     */
    private boolean isTransientWork(DomainFile file) {
        return !isPersistedWriteBatchProgram(file) && !isPublishedSnapshot(file);
    }

    private boolean isPersistedWriteBatchProgram(DomainFile file) {
        if (file == null || file.getProjectLocator() == null
                || file.getProjectLocator().isTransient()) {
            return false;
        }
        if (file.exists()) {
            return true;
        }
        // Read-only versioned programs use DomainFileProxy, whose exists() is
        // always false. Match the backing project's file identity, not its name.
        if (project == null || file.getFileID() == null) {
            return false;
        }
        ProjectData data = project.getProjectData();
        if (!data.getProjectLocator().equals(file.getProjectLocator())) {
            return false;
        }
        DomainFile backing = data.getFile(file.getPathname());
        return backing != null && file.getFileID().equals(backing.getFileID());
    }

    private void inspectPendingFolder(ProjectData data, FileSystem files, String folder,
            Map<String, Map<String, Object>> pending) throws IOException {
        for (FolderItem item : files.getItems(folder)) {
            String path = item.getPathName();
            DomainFile file = data.getFile(path);
            if (file == null || !path.equals(file.getPathname())
                    || !data.getProjectLocator().equals(file.getProjectLocator())) {
                throw new IOException("Local project file could not be resolved: " + path);
            }
            boolean checkedOut = item.isCheckedOut() || file.isCheckedOut();
            boolean dirty = file.isChanged();
            boolean recovery = item.canRecover() || file.canRecover();
            if (checkedOut || dirty || recovery) {
                addPendingWriteWork(pending, file, file.getName(), false,
                    checkedOut, dirty, recovery);
            }
        }
        for (String child : files.getFolderNames(folder)) {
            inspectPendingFolder(data, files, folder.equals("/") ? "/" + child : folder + "/" + child,
                pending);
        }
    }

    private void addPendingWriteWork(Map<String, Map<String, Object>> pending, DomainFile file,
            String programName, boolean transientProgram, boolean checkedOut, boolean dirty,
            boolean recovery) {
        ProjectLocator locator = file == null ? null : file.getProjectLocator();
        String projectPath = locator == null ? "" : locator.toString();
        String path = file == null ? programName : file.getPathname();
        String key = projectPath + "\0" + path;
        Map<String, Object> existing = pending.get(key);
        Map<String, Object> item = existing == null ? new LinkedHashMap<>() : existing;
        item.put("project", projectPath);
        item.put("path", path);
        item.put("program", programName);
        item.put("transient", transientProgram);
        item.put("checked_out", checkedOut || (existing != null && Boolean.TRUE.equals(existing.get("checked_out"))));
        item.put("dirty", dirty || (existing != null && Boolean.TRUE.equals(existing.get("dirty"))));
        item.put("recovery_available", recovery || (existing != null && Boolean.TRUE.equals(existing.get("recovery_available"))));
        pending.put(key, item);
    }

    /**
     * Get the name of the current project.
     *
     * @return Project name or null if no project is open
     */
    public String getProjectName() {
        return project != null ? project.getName() : null;
    }

    /**
     * Run auto-analysis on a program.
     *
     * @param program The program to analyze
     * @return AnalysisResult with statistics about the analysis
     */
    public AnalysisResult runAnalysis(Program program) {
        if (program == null) {
            return new AnalysisResult(false, "No program specified", 0, 0, 0);
        }

        long startTime = System.currentTimeMillis();
        int functionsBefore = program.getFunctionManager().getFunctionCount();
        
        try {
            // Get the auto analysis manager for this program
            AutoAnalysisManager analysisManager = AutoAnalysisManager.getAnalysisManager(program);
            
            // Start a transaction for the analysis
            int transactionId = program.startTransaction("Auto Analysis");
            boolean success = false;
            
            try {
                // Analyze all addresses in the program
                AddressSetView addresses = program.getMemory().getLoadedAndInitializedAddressSet();
                
                // Initialize analysis options (use defaults)
                analysisManager.initializeOptions();
                
                // Schedule analysis for the entire program
                analysisManager.reAnalyzeAll(addresses);
                
                // Wait for analysis to complete
                analysisManager.startAnalysis(monitor);
                
                success = true;
            } finally {
                program.endTransaction(transactionId, success);
            }
            
            long duration = System.currentTimeMillis() - startTime;
            int functionsAfter = program.getFunctionManager().getFunctionCount();
            int newFunctions = functionsAfter - functionsBefore;
            
            Msg.info(this, "Analysis completed in " + duration + "ms. " +
                "Functions: " + functionsBefore + " -> " + functionsAfter + 
                " (+" + newFunctions + ")");
            
            return new AnalysisResult(true, "Analysis completed successfully", 
                duration, functionsAfter, newFunctions);
                
        } catch (Exception e) {
            long duration = System.currentTimeMillis() - startTime;
            Msg.error(this, "Analysis failed: " + e.getMessage(), e);
            return new AnalysisResult(false, "Analysis failed: " + e.getMessage(), 
                duration, program.getFunctionManager().getFunctionCount(), 0);
        }
    }

    /**
     * Result of running analysis on a program.
     */
    public static class AnalysisResult {
        public final boolean success;
        public final String message;
        public final long durationMs;
        public final int totalFunctions;
        public final int newFunctions;

        public AnalysisResult(boolean success, String message, long durationMs,
                              int totalFunctions, int newFunctions) {
            this.success = success;
            this.message = message;
            this.durationMs = durationMs;
            this.totalFunctions = totalFunctions;
            this.newFunctions = newFunctions;
        }
    }

    /**
     * Creates a new Ghidra project.
     *
     * @param parentDir The parent directory for the new project
     * @param name The name of the new project
     * @return true if the project was created successfully
     */
    public boolean createProject(String parentDir, String name) {
        try {
            File dir = new File(parentDir);
            if (!dir.exists()) {
                Msg.error(this, "Parent directory not found: " + parentDir);
                return false;
            }
            if (project != null) {
                closeProject();
            }
            ghidraProject = GhidraProject.createProject(parentDir, name, false);
            setProject(ghidraProject.getProject());
            Msg.info(this, "Created project: " + name + " in " + parentDir);
            return project != null;
        } catch (Exception e) {
            Msg.error(this, "Error creating project: " + e.getMessage(), e);
            return false;
        }
    }

    /**
     * Deletes a Ghidra project by path.
     *
     * @param projectPath Path to the .gpr file or project directory
     * @return true if the project was deleted successfully
     */
    public boolean deleteProject(String projectPath) {
        try {
            File projectFile = new File(projectPath);
            File projectDir;
            String projectName;
            if (projectPath.endsWith(".gpr")) {
                projectDir = projectFile.getParentFile();
                projectName = projectFile.getName().replace(".gpr", "");
            } else {
                projectDir = projectFile.getParentFile() != null ? projectFile.getParentFile() : projectFile;
                projectName = projectFile.getName();
            }
            // Close if this is the currently open project
            if (project != null && projectName.equals(project.getName())) {
                closeProject();
            }
            ghidra.framework.model.ProjectLocator locator =
                new ghidra.framework.model.ProjectLocator(projectDir.getAbsolutePath(), projectName);
            // Delete project files (marker file + project directory)
            java.io.File markerFile = locator.getMarkerFile();
            java.io.File projectDirFile = locator.getProjectDir();
            if (markerFile.exists()) markerFile.delete();
            deleteRecursive(projectDirFile);
            Msg.info(this, "Deleted project: " + projectName);
            return true;
        } catch (Exception e) {
            Msg.error(this, "Error deleting project: " + e.getMessage(), e);
            return false;
        }
    }

    /**
     * Scan a directory for .gpr files and return a list of ProjectInfo objects.
     *
     * @param searchDir The directory to search, or null/empty for the user home directory
     * @return List of ProjectInfo objects representing found projects
     */
    public List<ProjectInfo> listProjects(String searchDir) {
        List<ProjectInfo> result = new ArrayList<>();
        try {
            File dir = searchDir != null && !searchDir.isEmpty() ? new File(searchDir) : new File(System.getProperty("user.home"));
            if (!dir.exists() || !dir.isDirectory()) {
                return result;
            }
            scanForProjects(dir, result, 0, 3);
        } catch (Exception e) {
            Msg.error(this, "Error listing projects: " + e.getMessage(), e);
        }
        return result;
    }

    private void scanForProjects(File dir, List<ProjectInfo> result, int depth, int maxDepth) {
        if (depth > maxDepth) return;
        File[] files = dir.listFiles();
        if (files == null) return;
        for (File f : files) {
            if (f.isFile() && f.getName().endsWith(".gpr")) {
                String name = f.getName().replace(".gpr", "");
                boolean active = project != null && name.equals(project.getName());
                result.add(new ProjectInfo(name, f.getAbsolutePath(), active));
            } else if (f.isDirectory() && depth < maxDepth) {
                scanForProjects(f, result, depth + 1, maxDepth);
            }
        }
    }

    /**
     * Create a folder inside the current project.
     *
     * @param folderPath The path of the folder to create (e.g., "/subfolder/nested")
     * @return true if the folder was created successfully
     */
    public boolean createFolder(String folderPath) {
        if (project == null) {
            Msg.error(this, "No project open");
            return false;
        }
        try {
            ProjectData projectData = project.getProjectData();
            DomainFolder root = projectData.getRootFolder();
            // Split path and create each segment
            String[] parts = folderPath.replaceAll("^/+", "").split("/");
            DomainFolder current = root;
            for (String part : parts) {
                if (part.isEmpty()) continue;
                DomainFolder existing = current.getFolder(part);
                if (existing != null) {
                    current = existing;
                } else {
                    current = current.createFolder(part);
                }
            }
            Msg.info(this, "Created folder: " + folderPath);
            return true;
        } catch (Exception e) {
            Msg.error(this, "Error creating folder: " + e.getMessage(), e);
            return false;
        }
    }

    /**
     * Move a domain file to another folder within the current project.
     *
     * @param filePath The project-relative path of the file to move
     * @param destFolderPath The project-relative path of the destination folder
     * @return true if the file was moved successfully
     */
    public boolean moveFile(String filePath, String destFolderPath) {
        if (project == null) {
            Msg.error(this, "No project open");
            return false;
        }
        try {
            ProjectData projectData = project.getProjectData();
            DomainFile domainFile = projectData.getFile(filePath);
            if (domainFile == null) {
                Msg.error(this, "File not found: " + filePath);
                return false;
            }
            DomainFolder destFolder = projectData.getFolder(destFolderPath);
            if (destFolder == null) {
                Msg.error(this, "Destination folder not found: " + destFolderPath);
                return false;
            }
            domainFile.moveTo(destFolder);
            Msg.info(this, "Moved " + filePath + " to " + destFolderPath);
            return true;
        } catch (Exception e) {
            Msg.error(this, "Error moving file: " + e.getMessage(), e);
            return false;
        }
    }

    /**
     * Move a domain folder to another parent folder within the current project.
     *
     * @param sourcePath The project-relative path of the folder to move
     * @param destParentPath The project-relative path of the destination parent folder
     * @return true if the folder was moved successfully
     */
    public boolean moveFolder(String sourcePath, String destParentPath) {
        if (project == null) {
            Msg.error(this, "No project open");
            return false;
        }
        try {
            ProjectData projectData = project.getProjectData();
            DomainFolder sourceFolder = projectData.getFolder(sourcePath);
            if (sourceFolder == null) {
                Msg.error(this, "Source folder not found: " + sourcePath);
                return false;
            }
            DomainFolder destParent = projectData.getFolder(destParentPath);
            if (destParent == null) {
                Msg.error(this, "Destination parent not found: " + destParentPath);
                return false;
            }
            sourceFolder.moveTo(destParent);
            Msg.info(this, "Moved folder " + sourcePath + " to " + destParentPath);
            return true;
        } catch (Exception e) {
            Msg.error(this, "Error moving folder: " + e.getMessage(), e);
            return false;
        }
    }

    /**
     * Delete a domain file from the current project.
     *
     * @param filePath The project-relative path of the file to delete
     * @return true if the file was deleted successfully
     */
    public boolean deleteProjectFile(String filePath) {
        if (project == null) {
            Msg.error(this, "No project open");
            return false;
        }
        try {
            ProjectData projectData = project.getProjectData();
            DomainFile domainFile = projectData.getFile(filePath);
            if (domainFile == null) {
                Msg.error(this, "File not found: " + filePath);
                return false;
            }
            // Close it if currently open
            String fileName = domainFile.getName();
            Program openProg = openPrograms.get(fileName);
            if (openProg != null) {
                closeProgram(openProg);
            }
            domainFile.delete();
            Msg.info(this, "Deleted file: " + filePath);
            return true;
        } catch (Exception e) {
            Msg.error(this, "Error deleting file: " + e.getMessage(), e);
            return false;
        }
    }

    /**
     * List available analyzers for a program.
     *
     * @param program The program to list analyzers for
     * @return List of AnalyzerInfo objects describing each analyzer
     */
    public List<AnalyzerInfo> listAnalyzers(Program program) {
        List<AnalyzerInfo> result = new ArrayList<>();
        if (program == null) return result;
        try {
            ghidra.framework.options.Options opts = program.getOptions(Program.ANALYSIS_PROPERTIES);
            List<String> names = opts.getOptionNames();
            for (String name : names) {
                try {
                    boolean enabled = opts.getBoolean(name, false);
                    result.add(new AnalyzerInfo(name, "", enabled, ""));
                } catch (Exception ignored) {
                    // Option exists but is not a boolean (e.g. string option)
                }
            }
        } catch (Exception e) {
            Msg.error(this, "Error listing analyzers: " + e.getMessage(), e);
        }
        return result;
    }

    /**
     * Enable or disable an analyzer for a program.
     *
     * @param program The program to configure
     * @param analyzerName The name of the analyzer
     * @param enabled Whether to enable or disable the analyzer
     * @return true if the analyzer was configured successfully
     */
    public boolean configureAnalyzer(Program program, String analyzerName, Boolean enabled) {
        if (program == null || analyzerName == null) return false;
        try {
            ghidra.framework.options.Options opts = program.getOptions(Program.ANALYSIS_PROPERTIES);
            if (!opts.contains(analyzerName)) {
                Msg.error(this, "Analyzer not found: " + analyzerName);
                return false;
            }
            int tx = program.startTransaction("Configure Analyzer");
            boolean txSuccess = false;
            try {
                if (enabled != null) {
                    opts.setBoolean(analyzerName, enabled);
                }
                txSuccess = true;
                Msg.info(this, "Configured analyzer: " + analyzerName + " enabled=" + enabled);
                return true;
            } catch (Exception e) {
                throw e;
            } finally {
                program.endTransaction(tx, txSuccess);
            }
        } catch (Exception e) {
            Msg.error(this, "Error configuring analyzer: " + e.getMessage(), e);
            return false;
        }
    }

    /**
     * Information about a Ghidra project found on disk.
     */
    public static class ProjectInfo {
        public final String name;
        public final String path;
        public final boolean active;

        public ProjectInfo(String name, String path, boolean active) {
            this.name = name;
            this.path = path;
            this.active = active;
        }
    }

    private void deleteRecursive(java.io.File f) {
        if (f == null || !f.exists()) return;
        if (f.isDirectory()) {
            java.io.File[] children = f.listFiles();
            if (children != null) for (java.io.File child : children) deleteRecursive(child);
        }
        f.delete();
    }

    /**
     * Information about a Ghidra analyzer.
     */
    public static class AnalyzerInfo {
        public final String name;
        public final String description;
        public final boolean enabled;
        public final String priority;

        public AnalyzerInfo(String name, String description, boolean enabled, String priority) {
            this.name = name;
            this.description = description;
            this.enabled = enabled;
            this.priority = priority;
        }
    }

    /**
     * Concrete handle on {@link DefaultProjectManager} \u2014 its constructor is
     * protected so we cannot instantiate it directly. Mirrors the inner class
     * used by Ghidra's own headless analyzer.
     */
    private static final class HeadlessProjectManager extends DefaultProjectManager {
        HeadlessProjectManager() {
            super();
        }
    }
}
