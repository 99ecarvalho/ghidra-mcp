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

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.xebyte.core.AnnotationScanner;
import com.xebyte.core.EndpointDef;
import com.xebyte.core.JsonHelper;
import com.xebyte.core.NamingPolicy;
import com.xebyte.core.ProgramProvider;
import com.xebyte.core.Response;
import com.xebyte.core.SecurityConfig;
import com.xebyte.core.ThreadingStrategy;
import ghidra.GhidraApplicationLayout;
import ghidra.GhidraLaunchable;
import ghidra.app.script.GhidraScriptUtil;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;

import java.io.*;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.StampedLock;

/**
 * Headless Ghidra MCP Server.
 *
 * This server provides the same REST API as the GUI plugin but runs in
 * headless mode without requiring the Ghidra GUI. Ideal for:
 * - Docker deployments
 * - CI/CD pipelines
 * - Automated analysis workflows
 * - Server-side reverse engineering
 *
 * Usage:
 *   java -jar GhidraMCPHeadless.jar --port 8089 --project /path/to/project
 *   java -jar GhidraMCPHeadless.jar --port 8089 --file /path/to/binary.exe
 */
public class GhidraMCPHeadlessServer implements GhidraLaunchable {

    private static final String VERSION = "6.0.0-headless";
    private static final int DEFAULT_PORT = 8089;
    private static final String DEFAULT_BIND_ADDRESS = "127.0.0.1";

    private HttpServer server;
    private HeadlessProgramProvider programProvider;
    private DirectThreadingStrategy threadingStrategy;
    private int port = DEFAULT_PORT;
    private String bindAddress = DEFAULT_BIND_ADDRESS;
    private boolean running = false;
    private boolean preserveStructFieldNames;
    private boolean scriptingBundleHostAcquired = false;

    // Endpoint handler registry
    private HeadlessEndpointHandler endpointHandler;
    private HeadlessManagementService managementService;
    private int registeredEndpointCount;
    private WriteBatchManager writeBatchManager;
    private WriteBatchService writeBatchService;
    private WriteCheckpointService writeCheckpointService;
    private final ThreadLocal<WriteBatchManager.Ticket> admittedWrite = new ThreadLocal<>();
    private final ThreadLocal<String> admittedPath = new ThreadLocal<>();
    private CheckoutGuard checkoutGuard;
    /**
     * The query and body of the request a thread serves, parsed once before admission. They are NOT
     * {@link HttpExchange} attributes: the JDK keeps those in the attribute map of the route's
     * {@code HttpContext}, which every concurrent request to the route shares, so one request would
     * read, or write with, the parameters of another (a read of Gamma was answered for Alpha, and a
     * refused request replaced the body of the leased write in flight, TKE #1262). The request runs on
     * one thread from admission to its answer, so a thread-local is the per-request carrier.
     */
    record ParsedRequest(Map<String, String> query, Map<String, Object> body) {}
    private final ThreadLocal<ParsedRequest> parsedRequest = new ThreadLocal<>();
    // Set only while a leased request that edits Program contents is running.
    private final ThreadLocal<Boolean> checkoutScope = new ThreadLocal<>();
    private final StampedLock programLifetime = new StampedLock();
    private final ThreadLocal<Long> requestStamp = new ThreadLocal<>();
    // How long a read that found a dead repository handle waits for the requests in flight, so that the
    // Program can be reopened without any other request using it, and how long a request waits for a
    // Program that is being reopened.
    private static final long STALE_RECOVERY_WAIT_SECONDS = 10;
    // The reopening in progress per stale Program (by identity), so that concurrent reads share one.
    private final Map<Program, CompletableFuture<Response>> staleRecoveries = new java.util.IdentityHashMap<>();

    // Ghidra server connection manager
    private GhidraServerManager serverManager;

    public static void main(String[] args) {
        GhidraMCPHeadlessServer server = new GhidraMCPHeadlessServer();
        try {
            server.launch(new GhidraApplicationLayout(), args);
        } catch (Exception e) {
            System.err.println("Failed to launch headless server: " + e.getMessage());
            e.printStackTrace();
            System.exit(1);
        }
    }

    @Override
    public void launch(GhidraApplicationLayout layout, String[] args) throws Exception {
        // Parse command line arguments
        parseArgs(args);

        // Initialize Ghidra in headless mode
        initializeGhidra(layout);
        // Before the first repository connection: stalled RMI calls are aborted through these sockets.
        TrackingSSLSocketFactory.install();

        NamingPolicy.getInstance().setPreserveStructFieldNames(preserveStructFieldNames);
        // Create providers
        programProvider = new HeadlessProgramProvider();
        threadingStrategy = new DirectThreadingStrategy();

        // Create endpoint handler
        endpointHandler = new HeadlessEndpointHandler(programProvider, threadingStrategy);

        // Create server manager for shared Ghidra server support
        serverManager = new GhidraServerManager();

        managementService = new HeadlessManagementService(programProvider, serverManager);
        writeBatchManager = new WriteBatchManager(programProvider::inspectPendingWriteWork,
            programProvider::inspectBusyWriteWork);
        writeBatchService = new WriteBatchService(writeBatchManager);
        checkoutGuard = new CheckoutGuard(programProvider);
        threadingStrategy.setWriteAdmission(program -> {
            if (Boolean.TRUE.equals(checkoutScope.get())) checkoutGuard.require(program);
        });
        writeCheckpointService = new WriteCheckpointService(programProvider);
        writeCheckpointService.setNativeWorkCompletionSupplier(() -> {
            WriteBatchManager.Ticket ticket = admittedWrite.get();
            return ticket == null ? null : ticket.captureNativeWorkCompletion();
        });

        // Load initial programs if specified
        loadInitialPrograms(args);
        System.out.println("struct_field_auto_fix="
            + NamingPolicy.getInstance().shouldAutoFixStructFieldPrefixes());

        // Start the HTTP server
        startServer();
        programProvider.startRepositoryProbe();

        // Keep running until interrupted
        Runtime.getRuntime().addShutdownHook(new Thread(this::stop));

        System.out.println("GhidraMCP Headless Server v" + VERSION + " running on port " + port);
        System.out.println("Press Ctrl+C to stop");

        // Block main thread
        synchronized (this) {
            while (running) {
                try {
                    wait();
                } catch (InterruptedException e) {
                    break;
                }
            }
        }
    }

    private void parseArgs(String[] args) {
        // Check environment variable for bind address (Docker container support)
        String envBindAddress = System.getenv("GHIDRA_MCP_BIND_ADDRESS");
        if (envBindAddress != null && !envBindAddress.isEmpty()) {
            bindAddress = envBindAddress;
        }

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--port":
                case "-p":
                    if (i + 1 < args.length) {
                        try {
                            port = Integer.parseInt(args[++i]);
                        } catch (NumberFormatException e) {
                            System.err.println("Invalid port number: " + args[i]);
                        }
                    }
                    break;
                case "--bind":
                case "-b":
                    if (i + 1 < args.length) {
                        bindAddress = args[++i];
                    }
                    break;
                case "--preserve-struct-field-names":
                    preserveStructFieldNames = true;
                    break;
                case "--help":
                case "-h":
                    printUsage();
                    System.exit(0);
                    break;
                case "--version":
                case "-v":
                    System.out.println("GhidraMCP Headless Server v" + VERSION);
                    System.exit(0);
                    break;
            }
        }
    }

    private void printUsage() {
        System.out.println("GhidraMCP Headless Server v" + VERSION);
        System.out.println();
        System.out.println("Usage: java -jar GhidraMCPHeadless.jar [options]");
        System.out.println();
        System.out.println("Options:");
        System.out.println("  --port, -p <port>      Server port (default: 8089)");
        System.out.println("  --bind, -b <address>   Bind address (default: 127.0.0.1)");
        System.out.println("                         Use 0.0.0.0 to allow remote connections");
        System.out.println("  --file, -f <file>      Binary file to load");
        System.out.println("  --project <path>       Ghidra project path");
        System.out.println("  --program <name>       Program name within project");
        System.out.println("  --preserve-struct-field-names  Never rewrite field names, even if enabled by the project");
        System.out.println("  --help, -h             Show this help");
        System.out.println("  --version, -v          Show version");
        System.out.println();
        System.out.println("Environment Variables:");
        System.out.println("  GHIDRA_MCP_BIND_ADDRESS  Override bind address (for Docker)");
        System.out.println();
        System.out.println("Examples:");
        System.out.println("  # Start server with no initial program");
        System.out.println("  java -jar GhidraMCPHeadless.jar --port 8089");
        System.out.println();
        System.out.println("  # Start server accessible from Docker network");
        System.out.println("  java -jar GhidraMCPHeadless.jar --bind 0.0.0.0 --port 8089");
        System.out.println();
        System.out.println("  # Start server with a binary file");
        System.out.println("  java -jar GhidraMCPHeadless.jar --file /path/to/binary.exe");
        System.out.println();
        System.out.println("REST API endpoints available at http://<address>:<port>/");
    }

    private void initializeGhidra(GhidraApplicationLayout layout) throws Exception {
        if (!Application.isInitialized()) {
            ApplicationConfiguration config = new HeadlessGhidraApplicationConfiguration();
            Application.initializeApplication(layout, config);
            System.out.println("Ghidra initialized in headless mode");
        }

        // Initialize the OSGi/BundleHost subsystem used by GhidraScriptProvider.
        // In GUI mode this is done by GhidraScriptMgrPlugin; in headless we must do it
        // explicitly or every /run_ghidra_script and /run_script_inline call throws
        // NullPointerException at JavaScriptProvider.getScriptInstance() because
        // GhidraScriptUtil.bundleHost is null.
        //
        // Gated on GHIDRA_MCP_ALLOW_SCRIPTS (via SecurityConfig) to avoid the Felix
        // OSGi framework startup cost (~hundreds of ms) when script execution is
        // disabled (default since v5.4.1). Held for the lifetime of the server;
        // released by stop().
        if (SecurityConfig.getInstance().areScriptsAllowed()) {
            try {
                // BundleHost.add() inspects each path: an existing directory yields a
                // GhidraSourceBundle, anything else (missing path, plain file) yields a
                // GhidraPlaceholderBundle. A placeholder makes JavaScriptProvider crash
                // later with `ClassCastException: GhidraPlaceholderBundle cannot be cast
                // to GhidraSourceBundle`. Ensure the user script dir exists before
                // acquire so it gets registered as a real source bundle.
                java.io.File userScriptDir = GhidraScriptUtil.USER_SCRIPTS_DIR != null
                        ? new java.io.File(GhidraScriptUtil.USER_SCRIPTS_DIR)
                        : new java.io.File(System.getProperty("user.home"), "ghidra_scripts");
                boolean scriptDirExisted = userScriptDir.exists();
                if (!scriptDirExisted) {
                    userScriptDir.mkdirs();
                }
                // acquireBundleHostReference() registers GhidraScriptUtil.USER_SCRIPTS_DIR
                // itself — not a local override — so a temp-dir fallback would still
                // leave the canonical (missing) path registered as a
                // GhidraPlaceholderBundle, which crashes JavaScriptProvider later with a
                // ClassCastException. If the canonical directory isn't a real, writable
                // directory after the mkdir attempt we therefore short-circuit: scripts
                // stay disabled but the server keeps running, instead of acquiring on a
                // placeholder path.
                if (!userScriptDir.isDirectory() || !userScriptDir.canWrite()) {
                    System.err.println(
                            "User script directory is missing or not writable ("
                                    + userScriptDir.getAbsolutePath()
                                    + "); skipping BundleHost init, script execution disabled.");
                    return;
                }
                System.out.println((scriptDirExisted ? "Using" : "Created")
                        + " user script directory: " + userScriptDir.getAbsolutePath());

                GhidraScriptUtil.acquireBundleHostReference();
                scriptingBundleHostAcquired = true;
                System.out.println(
                        "GhidraScriptUtil BundleHost acquired (script execution enabled)");

                // acquireBundleHostReference() registers script directories but leaves
                // them DISABLED. JavaScriptProvider.loadClass() then fails with
                // "Failed to get OSGi bundle containing script" because the Felix
                // framework refuses to resolve classes from disabled bundles.
                // HeadlessAnalyzer explicitly calls bundleHost.add(paths, true, true)
                // — we do the equivalent by enabling the user script dir bundle here.
                try {
                    ghidra.app.plugin.core.osgi.BundleHost bh =
                            GhidraScriptUtil.getBundleHost();
                    generic.jar.ResourceFile userScriptResource =
                            new generic.jar.ResourceFile(userScriptDir);
                    ghidra.app.plugin.core.osgi.GhidraBundle bundle =
                            bh.getGhidraBundle(userScriptResource);
                    if (bundle == null) {
                        bh.add(userScriptResource, true, false);
                        System.out.println(
                                "Added user script directory bundle (enabled): "
                                        + userScriptDir.getAbsolutePath());
                    } else if (!bundle.isEnabled()) {
                        bh.enable(bundle);
                        System.out.println(
                                "Enabled existing user script directory bundle: "
                                        + userScriptDir.getAbsolutePath());
                    }
                } catch (Throwable t2) {
                    System.err.println(
                            "Failed to enable user script bundle: " + t2.getMessage());
                    t2.printStackTrace();
                }
            } catch (Throwable t) {
                System.err.println(
                        "Failed to initialize GhidraScriptUtil BundleHost; script execution will fail: "
                                + t.getMessage());
                t.printStackTrace();
            }
        }
    }

    private void loadInitialPrograms(String[] args) {
        String filePath = null;
        String projectPath = null;
        String programName = null;

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--file":
                case "-f":
                    if (i + 1 < args.length) {
                        filePath = args[++i];
                    }
                    break;
                case "--project":
                    if (i + 1 < args.length) {
                        projectPath = args[++i];
                    }
                    break;
                case "--program":
                    if (i + 1 < args.length) {
                        programName = args[++i];
                    }
                    break;
            }
        }

        // Load from file if specified
        if (filePath != null) {
            File file = new File(filePath);
            Program program = programProvider.loadProgramFromFile(file);
            if (program != null) {
                System.out.println("Loaded program: " + program.getName());
            } else {
                System.err.println("Failed to load program from: " + filePath);
            }
        }

        // Load from project if specified
        if (projectPath != null) {
            boolean success = programProvider.openProject(projectPath);
            if (success) {
                System.out.println("Opened project: " + programProvider.getProjectName());

                // If program name specified, load it
                if (programName != null) {
                    Program program = programProvider.loadProgramFromProject(programName);
                    if (program != null) {
                        System.out.println("Loaded program from project: " + program.getName());
                    } else {
                        System.err.println("Failed to load program: " + programName);
                        // List available programs
                        System.out.println("Available programs:");
                        for (String p : programProvider.listProjectPrograms()) {
                            System.out.println("  " + p);
                        }
                    }
                }
            } else {
                System.err.println("Failed to open project: " + projectPath);
            }
        }
    }

    private void startServer() throws IOException {
        // v5.4.1: refuse non-loopback bind without a token configured.
        String bindError = com.xebyte.core.SecurityConfig.getInstance()
                .requireAuthForNonLoopbackBind(bindAddress);
        if (bindError != null) {
            throw new IOException(bindError);
        }
        server = HttpServer.create(new InetSocketAddress(bindAddress, port), 0);
        registerEndpoints();
        server.setExecutor(java.util.concurrent.Executors.newFixedThreadPool(10));
        server.start();
        running = true;
        System.out.println("HTTP server started on " + bindAddress + ":" + port);
        if (com.xebyte.core.SecurityConfig.getInstance().isAuthEnabled()) {
            System.out.println("Auth: enabled (GHIDRA_MCP_AUTH_TOKEN)");
        }
    }

    private void registerEndpoints() {
        // ==========================================================================
        // INFRASTRUCTURE ENDPOINTS (not in service layer)
        // ==========================================================================

        safeContext("/check_connection", exchange -> {
            sendResponse(exchange, "Connection OK - GhidraMCP Headless Server v" + VERSION);
        });

        safeContext("/health", exchange -> {
            Map<String, Object> health = endpointHandler.getHealth();
            int status = "healthy".equals(health.get("status")) ? 200 : 503;
            writeResponse(exchange, JsonHelper.toJson(health), status, "application/json; charset=UTF-8");
        });

        safeContext("/get_version", exchange -> {
            sendResponse(exchange, endpointHandler.getVersion());
        });

        // ==========================================================================
        // SHARED ENDPOINTS — Annotation-driven registration via AnnotationScanner
        // ==========================================================================

        AnnotationScanner scanner = new AnnotationScanner(endpointHandler.getProgramProvider(),
            endpointHandler.getListingService(), endpointHandler.getFunctionService(),
            endpointHandler.getCommentService(), endpointHandler.getSymbolLabelService(),
            endpointHandler.getXrefCallGraphService(), endpointHandler.getDataTypeService(),
            endpointHandler.getAnalysisService(), endpointHandler.getDocumentationHashService(),
            endpointHandler.getMalwareSecurityService(), endpointHandler.getProgramScriptService(),
            endpointHandler.getEmulationService(), managementService, writeBatchService,
            writeCheckpointService);

        for (EndpointDef ep : scanner.getEndpoints()) {
            safeContext(ep.path(), exchange -> {
                try {
                    ParsedRequest request = parsedRequest.get();
                    Map<String, String> query = request.query();
                    Map<String, Object> body = request.body();
                    if (rejectMissingCheckout(exchange, scanner, ep, query, body)) return;
                    Response response = null;
                    Exception handlerFailure = null;
                    Map<String, Object> unreachable = null;
                    // Without a write ticket a request only reads, so it can be answered again. A dry run
                    // is not a read: it is a rolled-back write.
                    boolean replayable = admittedWrite.get() == null
                        && !"true".equalsIgnoreCase(query.get("dry_run"));
                    String target = scanner.requestedProgram(ep.path(), query, body);
                    // The Program this read uses: a stale one is reopened by identity, once, whoever finds it.
                    Program used = replayable ? programProvider.getProgram(target) : null;
                    // A read of an open versioned Program fetches pages from the server on this thread.
                    // A silent route must end in a structured error, not hold the request (and the
                    // Program's lifetime lock) for ever. Leased writes work on the local checkout.
                    try (RepositoryOperationGuard.Watch watch = admittedWrite.get() != null ? null
                            : programProvider.repositoryGuard().watchRead(ep.path())) {
                        try {
                            // The repository session was replaced since the Program was opened: its
                            // remote pages are gone, so reopen it first instead of failing the read.
                            if (replayable && scanner.findParam(ep.path(), "program") != null
                                    && programProvider.hasStaleSnapshot(used)) {
                                response = recoverStaleRead(used, false);
                            }
                            if (response == null) {
                                response = ep.handler().handle(query, body);
                                if (replayable && isStaleSignal(response)
                                        && (watch == null || watch.abortResult() == null)) {
                                    response = recoverStaleRead(used, true);
                                    if (response == null) response = ep.handler().handle(query, body);
                                }
                            }
                        } catch (Exception e) {
                            handlerFailure = e;
                        }
                        if (watch != null) unreachable = watch.abortResult();
                    }
                    if (unreachable != null) {
                        writeResponse(exchange, JsonHelper.toJson(unreachable), 503,
                            "application/json; charset=UTF-8");
                        return;
                    }
                    if (handlerFailure != null) throw handlerFailure;
                    if (response instanceof Response.ReadFailure && admittedWrite.get() == null) {
                        writeResponse(exchange, response.toJson(), 503, "application/json; charset=UTF-8");
                    } else if (response instanceof Response.Err && "/get_bulk_xrefs".equals(ep.path())) {
                        writeResponse(exchange, response.toJson(), 400, "application/json; charset=UTF-8");
                    } else {
                        sendResponse(exchange, response.toJson());
                    }
                } catch (Exception e) {
                    // Uncaught handler failure: log full detail, return generic
                    // (avoid leaking paths/class names to the client).
                    ghidra.util.Msg.error(GhidraMCPHeadlessServer.class,
                        "Unhandled error on " + ep.path(), e);
                    String error = JsonHelper.errorJson("Internal server error. See the Ghidra application log.");
                    if ("/get_bulk_xrefs".equals(ep.path())) {
                        writeResponse(exchange, error, 503, "application/json; charset=UTF-8");
                    } else {
                        sendResponse(exchange, error);
                    }
                }
            }, exchange -> refuseMisplacedParams(exchange, scanner, ep));
        }

        // Store scanner size for dynamic endpoint count reporting
        registeredEndpointCount = scanner.getEndpoints().size();

        // ==========================================================================
        // SCHEMA ENDPOINT — Serves machine-readable API metadata
        // ==========================================================================

        String schemaJson = scanner.generateSchema();
        safeContext("/mcp/schema", exchange -> {
            sendResponse(exchange, schemaJson);
        });

        // ==========================================================================
        // HEADLESS-ONLY ENDPOINTS (no GUI equivalent)
        // ==========================================================================

        safeContext("/get_current_address", exchange -> {
            sendResponse(exchange, "{\"error\": \"Headless mode - use address parameter with specific endpoints\"}");
        });

        safeContext("/get_current_function", exchange -> {
            sendResponse(exchange, "{\"error\": \"Headless mode - use get_function_by_address\"}");
        });

        // --- Program Management --- (registered via HeadlessManagementService)

        // GET_DATA_TYPE_SIZE - Not yet in service layer
        safeContext("/get_data_type_size", exchange -> {
            Map<String, String> params = parseQueryParams(exchange);
            String typeName = params.get("type_name");
            String programName = params.get("program");
            sendResponse(exchange, endpointHandler.getDataTypeSize(typeName, programName));
        });

        // --- Project Lifecycle --- (/create_project registered via HeadlessManagementService)

        safeContext("/delete_project", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            sendResponse(exchange, endpointHandler.deleteProject(params.get("projectPath")));
        });

        safeContext("/list_projects", exchange -> {
            Map<String, String> params = parseQueryParams(exchange);
            sendResponse(exchange, endpointHandler.listProjects(params.get("searchDir")));
        });

        // --- Project Organization ---
        // Note: /create_folder and /delete_file are NOT registered here because
        // they are already registered via @McpTool annotations on
        // ProgramScriptService.{createFolder,deleteFile} which the
        // AnnotationScanner picks up. Re-registering them manually causes
        // "cannot add context to list" on headless startup (see #180).
        // /move_file and /move_folder have no annotation, so they stay manual.

        safeContext("/move_file", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            sendResponse(exchange, endpointHandler.moveFile(params.get("filePath"), params.get("destFolder")));
        });

        safeContext("/move_folder", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            sendResponse(exchange, endpointHandler.moveFolder(params.get("sourcePath"), params.get("destPath")));
        });

        // --- Server Endpoints ---

        safeContext("/server/connect", exchange -> {
            sendResponse(exchange, serverCall("Server connect", RepositoryOperationGuard.Kind.MUTATION,
                () -> serverManager.connect()));
        });

        // /server/status registered via HeadlessManagementService

        safeContext("/server/repositories", exchange -> {
            sendResponse(exchange, serverCall("List repositories", RepositoryOperationGuard.Kind.READ,
                () -> serverManager.listRepositories()));
        });

        safeContext("/server/disconnect", exchange -> {
            sendResponse(exchange, serverCall("Server disconnect", RepositoryOperationGuard.Kind.MUTATION,
                () -> serverManager.disconnect()));
        });

        safeContext("/server/repository/files", exchange -> {
            Map<String, String> params = parseQueryParams(exchange);
            String repo = params.get("repo");
            String path = params.get("path");
            if (path == null) path = "/";
            String listPath = path;
            sendResponse(exchange, serverCall("List repository files", RepositoryOperationGuard.Kind.READ,
                () -> serverManager.listRepositoryFiles(repo, listPath)));
        });

        safeContext("/server/repository/file", exchange -> {
            Map<String, String> params = parseQueryParams(exchange);
            String repo = params.get("repo");
            String path = params.get("path");
            sendResponse(exchange, serverCall("Repository file info", RepositoryOperationGuard.Kind.READ,
                () -> serverManager.getFileInfo(repo, path)));
        });

        safeContext("/server/repository/create", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            sendResponse(exchange, serverCall("Create repository", RepositoryOperationGuard.Kind.MUTATION,
                () -> serverManager.createRepository(params.get("name"))));
        });

        // --- Version Control ---

        safeContext("/server/version_control/checkout", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            sendResponse(exchange, withProjectRepository(params.get("repo"), "Checkout",
                RepositoryOperationGuard.Kind.MUTATION,
                () -> programProvider.checkoutProgram(params.get("path"))));
        });

        safeContext("/server/version_control/checkin", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            boolean keepCheckedOut = parseBooleanOrDefault(params.get("keepCheckedOut"), false);
            sendResponse(exchange, withProjectRepository(params.get("repo"), "Checkin",
                RepositoryOperationGuard.Kind.MUTATION,
                () -> programProvider.checkinProgram(
                    params.get("path"), params.get("comment"), keepCheckedOut)));
        });

        safeContext("/server/version_control/undo_checkout", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            boolean keepCopy = parseBooleanOrDefault(params.get("keep"), true);
            sendResponse(exchange, withProjectRepository(params.get("repo"), "Undo checkout",
                RepositoryOperationGuard.Kind.MUTATION,
                () -> programProvider.undoCheckoutProgram(params.get("path"), keepCopy)));
        });

        safeContext("/server/version_control/release_orphaned_checkout", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String idParam = params.getOrDefault("checkout_id", params.get("checkoutId"));
            long checkoutId;
            try {
                checkoutId = Long.parseLong(idParam == null ? "" : idParam.trim());
            } catch (NumberFormatException invalid) {
                sendResponse(exchange, JsonHelper.toJson(JsonHelper.mapOf(
                    "success", false, "code", "invalid_checkout_id", "mutation_applied", false,
                    "error", "checkout_id must be the numeric id of an orphaned server checkout.")));
                return;
            }
            sendResponse(exchange, withProjectRepository(params.get("repo"), "Release orphaned checkout",
                RepositoryOperationGuard.Kind.MUTATION,
                () -> programProvider.releaseOrphanedCheckout(params.get("path"), checkoutId)));
        });

        safeContext("/server/version_history", exchange -> {
            Map<String, String> params = parseQueryParams(exchange);
            sendResponse(exchange, serverCall("Version history", RepositoryOperationGuard.Kind.READ,
                () -> serverManager.getVersionHistory(params.get("repo"), params.get("path"))));
        });

        safeContext("/server/checkouts", exchange -> {
            Map<String, String> params = parseQueryParams(exchange);
            sendResponse(exchange, serverCall("List checkouts", RepositoryOperationGuard.Kind.READ,
                () -> serverManager.getCheckouts(params.get("repo"), params.get("path"))));
        });

        // --- Admin ---

        safeContext("/server/admin/terminate_checkout", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String checkoutIdParam = params.getOrDefault("checkoutId", params.getOrDefault("checkout_id", "0"));
            long checkoutId = Long.parseLong(checkoutIdParam);
            sendResponse(exchange, serverCall("Terminate checkout", RepositoryOperationGuard.Kind.MUTATION,
                () -> serverManager.terminateCheckout(params.get("repo"), params.get("path"), checkoutId)));
        });

        safeContext("/server/admin/terminate_all_checkouts", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String folderPath = params.get("path");
            if (folderPath == null) folderPath = "/";
            String folder = folderPath;
            sendResponse(exchange, serverCall("Terminate all checkouts", RepositoryOperationGuard.Kind.MUTATION,
                () -> serverManager.terminateAllCheckouts(params.get("repo"), folder)));
        });

        safeContext("/server/admin/users", exchange -> {
            sendResponse(exchange, serverCall("List server users", RepositoryOperationGuard.Kind.READ,
                () -> serverManager.listServerUsers()));
        });

        safeContext("/server/admin/set_permissions", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            int accessLevel = parseIntOrDefault(params.get("accessLevel"), 1);
            sendResponse(exchange, serverCall("Set user permissions", RepositoryOperationGuard.Kind.MUTATION,
                () -> serverManager.setUserPermissions(params.get("repo"), params.get("user"), accessLevel)));
        });

        // --- Analysis Control ---

        safeContext("/configure_analyzer", exchange -> {
            if (refuseQueryProgram(exchange, "/configure_analyzer")) return;
            Map<String, String> params = parsePostParams(exchange);
            if (refuseWithoutCheckout(exchange, checkoutGuard.inspectRequest(
                    "/configure_analyzer", params.get("program"), null))) return;
            Boolean enabled = params.containsKey("enabled") ?
                parseBooleanOrDefault(params.get("enabled"), true) : null;
            sendResponse(exchange, endpointHandler.configureAnalyzer(
                params.get("program"), params.get("name"), enabled));
        });

        // --- Batch Variable Types (headless-specific parsing) ---

        safeContext("/batch_set_variable_types", exchange -> {
            if (refuseQueryProgram(exchange, "/batch_set_variable_types")) return;
            Map<String, String> params = parsePostParams(exchange);
            if (refuseWithoutCheckout(exchange, checkoutGuard.inspectRequest(
                    "/batch_set_variable_types", params.get("program"), null))) return;
            boolean forceIndividual = parseBooleanOrDefault(params.get("forceIndividual"), false);
            sendResponse(exchange, endpointHandler.batchSetVariableTypes(
                params.get("functionAddress"), params.get("variableTypes"), forceIndividual, params.get("program")));
        });

        // --- Exit ---

        safeContext("/exit_ghidra", exchange -> {
            sendResponse(exchange, endpointHandler.exitServer());
        });

        System.out.println("Registered " + countEndpoints() + " REST API endpoints");
    }

    /**
     * Reads the request once and refuses, before lease admission, the guard and any transaction, a
     * parameter sent where the route does not read it: the route's own binding would ignore it, and a
     * Program selector would then silently fall back to the current Program. The parsed query and body
     * are handed to the handler through {@link #parsedRequest}, on this thread.
     *
     * @return true when the request was refused (HTTP 400) and answered
     */
    private boolean refuseMisplacedParams(HttpExchange exchange, AnnotationScanner scanner, EndpointDef ep)
            throws IOException {
        Map<String, String> query = parseQueryParams(exchange);
        Map<String, Object> body = "POST".equalsIgnoreCase(exchange.getRequestMethod())
            ? JsonHelper.parseBody(exchange.getRequestBody()) : Map.of();
        parsedRequest.set(new ParsedRequest(query, body));
        AnnotationScanner.Misplacement misplaced = scanner.findMisplaced(ep.path(), query, body);
        if (misplaced == null) return false;
        writeResponse(exchange, JsonHelper.toJson(misplaced.toResult()), misplaced.status(),
            "application/json; charset=UTF-8");
        return true;
    }

    /**
     * Manual routes parse their POST parameters from the body only, so a Program named in the query
     * would be ignored and the route would act on the current Program.
     *
     * @return true when the request was refused (HTTP 400) and answered
     */
    private boolean refuseQueryProgram(HttpExchange exchange, String route) throws IOException {
        String program = parseQueryParams(exchange).get("program");
        if (program == null || program.trim().isEmpty()) return false;
        AnnotationScanner.Misplacement misplaced = new AnnotationScanner.Misplacement(route, List.of(
            new AnnotationScanner.MisplacedParam("program", "query string", "request body", program)));
        writeResponse(exchange, JsonHelper.toJson(misplaced.toResult()), misplaced.status(),
            "application/json; charset=UTF-8");
        return true;
    }

    /**
     * Admission for edits to a versioned Program: the target is read exactly as the tool's own
     * parameter binding reads it, so aliases, body-versus-query source and the current-Program
     * fallback cannot name a different Program than the one that is checked.
     * Runs before the handler, so no transaction exists yet.
     *
     * @return true when the request was refused and answered
     */
    private boolean rejectMissingCheckout(HttpExchange exchange, AnnotationScanner scanner, EndpointDef ep,
            Map<String, String> query, Map<String, Object> body) throws IOException {
        if (admittedWrite.get() == null || !WriteBatchPolicy.requiresProgramCheckout(ep.path())) return false;
        AnnotationScanner.ParamLookup lookup = scanner.findParam(ep.path(), WriteBatchPolicy.targetParameter(ep.path()));
        String target = lookup == null ? null : lookup.valueFrom(query, body);
        String dryRunTarget = null;
        if ("POST".equalsIgnoreCase(ep.method()) && "true".equalsIgnoreCase(query.get("dry_run"))) {
            // The scanner opens its rolled-back dry-run transaction on the tool's own "program"
            // parameter (when it declares one) or on the current Program.
            String requested = scanner.requestedProgram(ep.path(), query, body);
            dryRunTarget = requested == null ? "" : requested;
        }
        return refuseWithoutCheckout(exchange, checkoutGuard.inspectRequest(ep.path(), target, dryRunTarget));
    }

    private boolean refuseWithoutCheckout(HttpExchange exchange, CheckoutGuard.Violation violation)
            throws IOException {
        if (violation == null) return false;
        sendResponse(exchange, JsonHelper.toJson(violation.toResult()), violation.status());
        return true;
    }

    private int countEndpoints() {
        // registeredEndpointCount = annotation-scanned (shared services + HeadlessManagementService)
        // 30 = infrastructure + schema + remaining manual createContext registrations
        // (was 31; -2 after #180 dropped /create_folder + /delete_file as duplicates)
        // (was 29; +1 after adding /server/admin/terminate_all_checkouts for GUI parity)
        return registeredEndpointCount + 30;
    }

    public void stop() {
        running = false;
        synchronized (this) {
            notifyAll();
        }

        if (server != null) {
            System.out.println("Stopping HTTP server...");
            server.stop(2);
            server = null;
        }

        if (programProvider != null) {
            programProvider.stopRepositoryProbe();
        }

        if (serverManager != null && serverManager.isConnected()) {
            System.out.println("Disconnecting from Ghidra server...");
            serverManager.disconnect();
        }

        if (programProvider != null) {
            try {
                System.out.println("Closing programs...");
                programProvider.closeAllPrograms();
            } finally {
                // Release the .rep project lock. closeAllPrograms() only
                // releases Program handles; the project lock acquired by
                // GhidraProject.openProject() is freed by closeProject().
                // Without this, even a clean shutdown leaves the project
                // locked and the next /open_project (or GUI open) fails
                // with "project is locked". try/finally so a release
                // failure on one program doesn't skip the lock release.
                System.out.println("Closing project...");
                try {
                    programProvider.closeProject();
                } catch (Exception e) {
                    System.err.println("Error closing project: " + e.getMessage());
                }
            }
        }

        if (scriptingBundleHostAcquired) {
            try {
                GhidraScriptUtil.releaseBundleHostReference();
                scriptingBundleHostAcquired = false;
                System.out.println("GhidraScriptUtil BundleHost released");
            } catch (Throwable t) {
                System.err.println(
                        "Error releasing GhidraScriptUtil BundleHost: " + t.getMessage());
            }
        }

        System.out.println("Server stopped");
    }

    /**
     * Keep repository validation and the operation under the provider's project
     * lock so a concurrent project switch cannot redirect a validated request.
     * The whole sequence runs under the repository stall watchdog, which owns the
     * worker thread that takes the lock: the request thread never holds it while waiting.
     */
    private String withProjectRepository(String repository, String operationName,
            RepositoryOperationGuard.Kind kind, java.util.function.Supplier<Map<String, Object>> operation) {
        return JsonHelper.toJson(programProvider.guardedRepositoryOperation(operationName, kind, () -> {
            synchronized (programProvider) {
                HeadlessProgramProvider.ServerBindingInfo binding =
                    programProvider.getProjectServerInfo();
                if (binding == null || !binding.serverBound) {
                    return JsonHelper.mapOf(
                        "success", false, "error", "Open a server-bound project first.");
                }
                if (repository != null && !repository.equals(binding.repoName)) {
                    return JsonHelper.mapOf(
                        "success", false, "error", "repo must match the current project's repository.");
                }
                return operation.get();
            }
        }));
    }

    /** A server-manager call (its own repository connection) under the same stall watchdog. */
    private String serverCall(String operationName, RepositoryOperationGuard.Kind kind,
            java.util.function.Supplier<String> call) {
        return programProvider.repositoryGuard().run(operationName, kind, call, JsonHelper::toJson);
    }

    // ==========================================================================
    // HTTP UTILITY METHODS
    // ==========================================================================

    /**
     * v5.4.1: register a context with auth enforcement. Replaces the bare
     * {@code safeContext(path, handler)} pattern at every call site
     * so every endpoint honors {@code GHIDRA_MCP_AUTH_TOKEN}. Health-style
     * endpoints are exempted centrally in {@link #isAuthExempt(String)}.
     */
    private com.sun.net.httpserver.HttpContext safeContext(
            String path, com.sun.net.httpserver.HttpHandler handler) {
        return safeContext(path, handler, null);
    }

    /** Request-shape refusal that runs after authentication but before write-lease admission. */
    @FunctionalInterface
    private interface PreAdmission {
        /** @return true when the request was refused and the response already sent */
        boolean refuse(HttpExchange exchange) throws IOException;
    }

    private com.sun.net.httpserver.HttpContext safeContext(
            String path, com.sun.net.httpserver.HttpHandler handler, PreAdmission preAdmission) {
        return server.createContext(path, guardProgramLifetime(path, exchange -> {
            if (!isAuthExempt(path)) {
                com.xebyte.core.SecurityConfig sec = com.xebyte.core.SecurityConfig.getInstance();
                // Anti-CSRF / DNS-rebinding guard (no-op once a token is set).
                String crossOriginError = sec.rejectCrossOriginRequest(
                        exchange.getRequestHeaders().getFirst("Host"),
                        exchange.getRequestHeaders().getFirst("Origin"));
                if (crossOriginError != null) {
                    byte[] body = ("{\"error\": \"" + crossOriginError + "\"}").getBytes(StandardCharsets.UTF_8);
                    exchange.getResponseHeaders().set("Content-Type", "application/json");
                    exchange.sendResponseHeaders(403, body.length);
                    try (OutputStream os = exchange.getResponseBody()) {
                        os.write(body);
                    }
                    return;
                }
                if (sec.isAuthEnabled()) {
                    String authHeader = exchange.getRequestHeaders().getFirst("Authorization");
                    if (!sec.matchesBearerAuth(authHeader)) {
                        byte[] body = "{\"error\": \"Unauthorized\"}".getBytes(StandardCharsets.UTF_8);
                        exchange.getResponseHeaders().set("Content-Type", "application/json");
                        exchange.getResponseHeaders().set("WWW-Authenticate", "Bearer");
                        exchange.sendResponseHeaders(401, body.length);
                        try (OutputStream os = exchange.getResponseBody()) {
                            os.write(body);
                        }
                        return;
                    }
                }
            }
            if (preAdmission != null && preAdmission.refuse(exchange)) return;
            WriteBatchManager.Ticket ticket = null;
            if (WriteBatchPolicy.requiresLease(path)) {
                try {
                    ticket = writeBatchManager.admit(
                        exchange.getRequestHeaders().getFirst("X-Ghidra-Write-Token"), path);
                } catch (WriteBatchManager.Denied denied) {
                    byte[] body = JsonHelper.toJson(denied.result()).getBytes(StandardCharsets.UTF_8);
                    exchange.getResponseHeaders().set("Content-Type", "application/json");
                    exchange.sendResponseHeaders(423, body.length);
                    try (OutputStream os = exchange.getResponseBody()) {
                        os.write(body);
                    }
                    return;
                }
            }
            handleAdmittedRequest(path, exchange, handler, ticket);
        }));
    }

    private com.sun.net.httpserver.HttpHandler guardProgramLifetime(
            String path, com.sun.net.httpserver.HttpHandler handler) {
        if (isAuthExempt(path) || "/mcp/schema".equals(path)) return handler;
        return exchange -> {
            // A Program being reopened is back within moments: wait for it rather than fail the request.
            long stamp = 0;
            try {
                stamp = programLifetime.tryReadLock(STALE_RECOVERY_WAIT_SECONDS, TimeUnit.SECONDS);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            }
            if (stamp == 0) {
                writeResponse(exchange, JsonHelper.errorJson("A clean read-only Program is being reopened."),
                    503, "application/json; charset=UTF-8");
                return;
            }
            requestStamp.set(stamp);
            try {
                handler.handle(exchange);
            } finally {
                // 0: a stale-handle recovery gave the lock up and could not take it back.
                long held = requestStamp.get();
                requestStamp.remove();
                parsedRequest.remove();
                if (held != 0) programLifetime.unlock(held);
            }
        };
    }

    /** A read that failed on a dead remote buffer: through the typed failure, or the wrapped message. */
    static boolean isStaleSignal(Response response) {
        if (response instanceof Response.ReadFailure failure) return failure.staleProgramHandle();
        if (response instanceof Response.Err error) return Response.mentionsStaleObject(error.message());
        if (response instanceof Response.Text text) return Response.mentionsStaleObject(text.content());
        return false;
    }

    /**
     * Reopens the Program a read selected when its repository handle is dead, without ever closing a
     * DomainObject another request is using and without holding the lifetime lock while the Ghidra Server
     * is asked: a silent route delays this read, never the others. The request lets go of its share of the
     * lock (it uses no Program meanwhile), one request per stale Program does the repository work
     * ({@link HeadlessProgramProvider#prepareStaleRecovery}), and only the swap runs under the exclusive
     * lock, once the other requests in flight have finished. Requests that find the same Program stale
     * wait for that one result instead of reopening it again. Every request has its share again on return.
     *
     * @param stale the Program the read used
     * @return null when the read may run (again); otherwise the structured refusal to answer with
     */
    private Response recoverStaleRead(Program stale, boolean confirmedStale) {
        if (stale == null) return null;
        CompletableFuture<Response> mine = new CompletableFuture<>();
        CompletableFuture<Response> running;
        synchronized (staleRecoveries) {
            running = staleRecoveries.putIfAbsent(stale, mine);
        }
        boolean owner = running == null;
        long held = requestStamp.get();
        programLifetime.unlockRead(held);
        requestStamp.set(0L);
        Response outcome = new Response.ReadFailure("The stale Program was not reopened.", true, JsonHelper.mapOf(
            "recoverable", true, "reason", "recovery_failed",
            "recovery", "Repeat the read; nothing was changed."));
        try {
            if (!owner) {
                outcome = awaitStaleRecovery(running);
            } else {
                outcome = reopenStaleProgram(stale, confirmedStale);
            }
        } finally {
            if (owner) {
                synchronized (staleRecoveries) {
                    staleRecoveries.remove(stale, mine);
                }
                mine.complete(outcome);
            }
            // Held again when the owner swapped; otherwise queue for it as any request does.
            if (requestStamp.get() == 0L) retakeLifetimeShare();
        }
        if (requestStamp.get() == 0L) {
            return new Response.ReadFailure("A clean read-only Program is being reopened.", true, JsonHelper.mapOf(
                "recoverable", true, "reason", "requests_in_flight",
                "recovery", "Repeat the read in a moment; nothing was changed."));
        }
        return outcome;
    }

    /** The repository part without any lock, then the swap under the exclusive one. */
    private Response reopenStaleProgram(Program stale, boolean confirmedStale) {
        HeadlessProgramProvider.StalePreparation prepared =
            programProvider.prepareStaleRecovery(stale, confirmedStale);
        if (prepared.fresh() == null) return asResponse(prepared.outcome());
        long exclusive = 0;
        try {
            exclusive = programLifetime.tryWriteLock(STALE_RECOVERY_WAIT_SECONDS, TimeUnit.SECONDS);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        }
        if (exclusive == 0) {
            programProvider.abandonStalePreparation(prepared);
            return new Response.ReadFailure("The repository handle of this Program is stale and other "
                + "requests are still using it, so it was not reopened.", true, JsonHelper.mapOf(
                "recoverable", true, "reason", "requests_in_flight",
                "recovery", "Repeat the read when the other requests have finished; nothing was changed."));
        }
        try {
            return asResponse(programProvider.swapStaleProgram(prepared));
        } finally {
            requestStamp.set(programLifetime.tryConvertToReadLock(exclusive));
        }
    }

    /** What the owner of a reopening answered, or a retry when it is taking longer than any bound allows. */
    private Response awaitStaleRecovery(CompletableFuture<Response> running) {
        long limitMillis = 2 * programProvider.repositoryGuard().readStallMillis()
            + 2000 * STALE_RECOVERY_WAIT_SECONDS;
        try {
            return running.get(limitMillis, TimeUnit.MILLISECONDS);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        } catch (ExecutionException | TimeoutException failed) {
            // Falls through to the retry below.
        }
        return new Response.ReadFailure("The Program is still being reopened by another request.", true,
            JsonHelper.mapOf("recoverable", true, "reason", "recovery_in_progress",
                "recovery", "Repeat the read in a moment; nothing was changed."));
    }

    private static Response asResponse(HeadlessProgramProvider.StaleRecovery recovery) {
        return recovery.refusal() == null ? null
            : new Response.ReadFailure(recovery.refusal(), true, recovery.detail());
    }

    /** Takes a share of the lifetime lock again; the request has none when it cannot (the stamp stays 0). */
    private void retakeLifetimeShare() {
        long stamp = 0;
        try {
            stamp = programLifetime.tryReadLock(STALE_RECOVERY_WAIT_SECONDS, TimeUnit.SECONDS);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        }
        requestStamp.set(stamp);
    }

    private void handleAdmittedRequest(String path, HttpExchange exchange,
            com.sun.net.httpserver.HttpHandler handler, WriteBatchManager.Ticket ticket) throws IOException {
        if (ticket != null) {
            admittedWrite.set(ticket);
            admittedPath.set(path);
            if (WriteBatchPolicy.requiresProgramCheckout(path)) checkoutScope.set(Boolean.TRUE);
        }
        try {
            if (ticket != null && WriteBatchPolicy.requiresLifecycleCheckpoint(path)) {
                Map<String, Object> checkpoint = checkpointWork("before_lifecycle:" + path);
                if (Boolean.TRUE.equals(checkpoint.get("deferred"))) ticket.markNativeWork();
                if (!Boolean.TRUE.equals(checkpoint.get("success"))
                        || Boolean.TRUE.equals(checkpoint.get("deferred"))) {
                    writeResponse(exchange, JsonHelper.toJson(JsonHelper.mapOf(
                        "success", false, "code", "checkpoint_before_lifecycle_failed",
                        "mutation_applied", false,
                        "error", "Existing work is not durable; the lifecycle change was not executed.",
                        "checkpoint", checkpoint)));
                    return;
                }
            }
            handler.handle(exchange);
        } finally {
            admittedWrite.remove();
            admittedPath.remove();
            checkoutScope.remove();
            if (ticket != null) ticket.close();
        }
    }

    /**
     * Read-only endpoints that bypass auth. Kept minimal — anything that
     * reveals program state or accepts writes must require auth.
     */
    private static boolean isAuthExempt(String path) {
        return "/mcp/health".equals(path)
                || "/health".equals(path)
                || "/check_connection".equals(path);
    }

    private void sendResponse(HttpExchange exchange, String response) throws IOException {
        sendResponse(exchange, response, 200);
    }

    private void sendResponse(HttpExchange exchange, String response, int status) throws IOException {
        WriteBatchManager.Ticket ticket = admittedWrite.get();
        if (ticket != null) {
            Map<String, Object> operationResult = JsonHelper.parseJson(response);
            boolean succeeded = !Boolean.FALSE.equals(operationResult.get("success"))
                && !operationResult.containsKey("error");
            boolean explicitCheckpoint = "/checkpoint_write_batch".equals(admittedPath.get());
            if (Boolean.TRUE.equals(operationResult.get("deferred"))) ticket.markNativeWork();
            // Checkpoint before sending success: a failed save must never be
            // mistaken for a mutation that is safe to replay.
            if (!explicitCheckpoint) {
                Map<String, Object> checkpoint = checkpointWork(admittedPath.get());
                if (Boolean.TRUE.equals(checkpoint.get("deferred"))) ticket.markNativeWork();
                if (!Boolean.TRUE.equals(checkpoint.get("success"))
                        || Boolean.TRUE.equals(checkpoint.get("deferred"))) {
                    response = JsonHelper.toJson(JsonHelper.mapOf(
                        "success", false, "code", "mutation_applied_checkpoint_failed",
                        "mutation_applied", succeeded, "mutation_may_have_applied", true,
                        "do_not_replay", true,
                        "error", "Protected work ran, but its checkpoint is not durable. "
                            + "Inspect the original response and checkpoint before continuing; do not replay.",
                        "operation_response", response, "checkpoint", checkpoint));
                }
            }
            // A failed request alone is not activity. Successful native work
            // remains activity even when persistence or the connection fails.
            boolean savedWork = operationResult.get("programs") instanceof List<?> programs
                && !programs.isEmpty();
            if (succeeded && (!explicitCheckpoint || savedWork)) ticket.complete();
        }
        if (status == 200) {
            writeResponse(exchange, response);
        } else {
            writeResponse(exchange, response, status, "application/json; charset=UTF-8");
        }
    }

    private Map<String, Object> checkpointWork(String operation) {
        try {
            return writeCheckpointService.checkpoint(operation);
        } catch (Exception e) {
            Msg.error(GhidraMCPHeadlessServer.class, "Write checkpoint failed", e);
            return Map.of("success", false, "code", "checkpoint_failed",
                "error", "Persistence failed. See the Ghidra application log.");
        }
    }

    private void writeResponse(HttpExchange exchange, String response) throws IOException {
        writeResponse(exchange, response, 200, "text/plain; charset=UTF-8");
    }

    private void writeResponse(HttpExchange exchange, String response, int status, String contentType)
            throws IOException {
        byte[] bytes = response.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", contentType);
        // No Access-Control-Allow-Origin: the bridge is a same-host CLI
        // client, not a browser. Emitting ACAO:* on a no-auth loopback
        // server lets any web page the user visits read decompiled code
        // and drive write endpoints via fetch(). The GUI plugin's TCP
        // server has never emitted this header; aligning with it.
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    private Map<String, String> parseQueryParams(HttpExchange exchange) {
        Map<String, String> params = new HashMap<>();
        String query = exchange.getRequestURI().getRawQuery();
        if (query != null && !query.isEmpty()) {
            for (String param : query.split("&")) {
                String[] pair = param.split("=", 2);
                if (pair.length == 2) {
                    try {
                        String key = URLDecoder.decode(pair[0], StandardCharsets.UTF_8);
                        String value = URLDecoder.decode(pair[1], StandardCharsets.UTF_8);
                        params.put(key, value);
                    } catch (Exception e) {
                        // Skip malformed param
                    }
                }
            }
        }
        return params;
    }

    private Map<String, String> parsePostParams(HttpExchange exchange) throws IOException {
        Map<String, String> params = new HashMap<>();

        // Get content type
        String contentType = exchange.getRequestHeaders().getFirst("Content-Type");
        if (contentType == null) {
            contentType = "";
        }

        // Read body
        String body;
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(exchange.getRequestBody(), StandardCharsets.UTF_8))) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                sb.append(line);
                // Bound accumulation so a huge body can't exhaust memory.
                if (sb.length() > com.xebyte.core.SecurityConfig.MAX_REQUEST_BODY_BYTES) {
                    return params;  // oversized — treat as no params
                }
            }
            body = sb.toString();
        }

        if (body.isEmpty()) {
            return params;
        }

        // Parse based on content type
        if (contentType.contains("application/json")) {
            // Simple JSON parsing for flat objects
            body = body.trim();
            if (body.startsWith("{") && body.endsWith("}")) {
                body = body.substring(1, body.length() - 1);
                for (String pair : body.split(",")) {
                    String[] kv = pair.split(":", 2);
                    if (kv.length == 2) {
                        String key = kv[0].trim().replaceAll("^\"|\"$", "");
                        String value = kv[1].trim().replaceAll("^\"|\"$", "");
                        params.put(key, value);
                    }
                }
            }
        } else {
            // Form-urlencoded
            for (String param : body.split("&")) {
                String[] pair = param.split("=", 2);
                if (pair.length == 2) {
                    try {
                        String key = URLDecoder.decode(pair[0], StandardCharsets.UTF_8);
                        String value = URLDecoder.decode(pair[1], StandardCharsets.UTF_8);
                        params.put(key, value);
                    } catch (Exception e) {
                        // Skip malformed param
                    }
                }
            }
        }

        return params;
    }

    private int parseIntOrDefault(String value, int defaultValue) {
        if (value == null || value.isEmpty()) {
            return defaultValue;
        }
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    private boolean parseBooleanOrDefault(String value, boolean defaultValue) {
        if (value == null || value.isEmpty()) {
            return defaultValue;
        }
        return Boolean.parseBoolean(value);
    }

    private double parseDoubleOrDefault(String value, double defaultValue) {
        if (value == null || value.isEmpty()) {
            return defaultValue;
        }
        try {
            return Double.parseDouble(value);
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    // ==========================================================================
    // GETTERS
    // ==========================================================================

    public ProgramProvider getProgramProvider() {
        return programProvider;
    }

    public ThreadingStrategy getThreadingStrategy() {
        return threadingStrategy;
    }

    public boolean isRunning() {
        return running;
    }

    public int getPort() {
        return port;
    }
}
