package com.xebyte.fixtures;

import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;
import com.xebyte.headless.GhidraServerManager;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.GhidraApplicationLayout;
import ghidra.base.project.GhidraProject;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.framework.client.RepositoryAdapter;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.ProjectLocator;
import ghidra.framework.remote.User;
import ghidra.framework.store.CheckoutType;
import ghidra.framework.store.ItemCheckoutStatus;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.Data;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.task.TaskMonitor;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Map;

/** Synthetic shared-project fixture. Never opens an existing repository or firmware program. */
public class SharedProjectFixture {
    public static void main(String[] args) throws Exception {
        Path root = Path.of(args[0]).toRealPath();
        if (!root.getFileName().toString().startsWith("ghidra-mcp-shared-")) {
            throw new IllegalArgumentException("A dedicated temporary fixture directory is required");
        }
        Application.initializeApplication(
            new GhidraApplicationLayout(new File(System.getenv("GHIDRA_HOME"))),
            new HeadlessGhidraApplicationConfiguration());
        Map<String, String> passwords = new Gson().fromJson(
            Files.readString(root.resolve("passwords.json")),
            new TypeToken<Map<String, String>>() {}.getType());
        if (args[1].equals("users")) {
            Path repositories = Files.createDirectory(root.resolve("repositories"));
            Files.createFile(repositories.resolve("users"));
            ArrayList<String> commands = new ArrayList<>();
            commands.add(repositories.toString());
            StringBuilder input = new StringBuilder();
            for (String role : new String[]{"admin", "a", "b", "reader"}) {
                commands.add("-add");
                commands.add("fixture_" + role);
                commands.add("--p");
                input.append(passwords.get(role)).append('\n').append(passwords.get(role)).append('\n');
            }
            System.setIn(new ByteArrayInputStream(input.toString().getBytes(StandardCharsets.UTF_8)));
            // ServerAdmin is an optional runtime SDK module, not a plugin compile dependency.
            Class<?> admin = Class.forName("ghidra.server.ServerAdmin");
            admin.getMethod("execute", String[].class).invoke(
                admin.getConstructor().newInstance(), (Object) commands.toArray(String[]::new));
        } else if (args[1].equals("bootstrap")) {
            GhidraServerManager server = new GhidraServerManager(
                "127.0.0.1", 18100, "fixture_admin", passwords.get("admin"));
            String connection = server.connect();
            if (!server.isConnected()) throw new IllegalStateException(connection);
            try {
                RepositoryAdapter repository = server.getServerAdapter().createRepository("mcp_fixture");
                repository.connect();
                repository.setUserList(new User[]{
                    new User("fixture_admin", User.ADMIN),
                    new User("fixture_a", User.WRITE),
                    new User("fixture_b", User.WRITE),
                    new User("fixture_reader", User.READ_ONLY)
                }, false);
                for (String role : new String[]{"admin", "a", "b", "reader", "local"}) {
                    Path directory = Files.createDirectories(root.resolve("clients").resolve(role));
                    GhidraProject project = GhidraProject.createProject(directory.toString(), "client", false);
                    try {
                        if (!role.equals("local")) {
                            project.getProjectData().convertProjectToShared(repository, TaskMonitor.DUMMY);
                        }
                    }
                    finally {
                        project.close();
                    }
                }
                // Conversion replaces the versioned store; reopen to rebuild cached folder handles.
                Path adminDirectory = root.resolve("clients").resolve("admin");
                GhidraProject adminProject = GhidraProject.openProject(adminDirectory.toString(), "client");
                try {
                    addProgram(adminProject, "Alpha");
                    addProgram(adminProject, "Beta");
                    addProgram(adminProject, "Gamma");
                    addProgram(adminProject, "Delta");
                    addProgram(adminProject, "Contract");
                } finally {
                    adminProject.close();
                }
            } finally {
                server.disconnect();
            }
        } else if (args[1].equals("checkout")) {
            // Arguments: role, exact file path, project directory, project name. Takes an exclusive
            // server checkout as that role for the given project location and records no local state:
            // the state a client leaves behind when it dies after the server granted the checkout.
            GhidraServerManager server = new GhidraServerManager(
                "127.0.0.1", 18100, "fixture_" + args[2], passwords.get(args[2]));
            String connection = server.connect();
            if (!server.isConnected()) throw new IllegalStateException(connection);
            try {
                RepositoryAdapter repository = server.getServerAdapter().getRepository("mcp_fixture");
                repository.connect();
                int split = args[3].lastIndexOf('/');
                ItemCheckoutStatus checkout = repository.checkout(
                    split == 0 ? "/" : args[3].substring(0, split), args[3].substring(split + 1),
                    CheckoutType.EXCLUSIVE,
                    ItemCheckoutStatus.getProjectPath(new ProjectLocator(args[4], args[5]).toString(), false));
                System.out.println("CHECKOUT " + checkout.getCheckoutId() + " " + checkout.getCheckoutVersion());
            } finally {
                server.disconnect();
            }
        } else if (args[1].equals("partial") || args[1].equals("inspect") || args[1].equals("discard") || args[1].equals("readcheck")) {
            // Arguments: role, exact file path [, file id]. "partial" starts the creation of a repository item the
            // way a publication does and walks away, as a client whose connection was cut mid-upload does:
            // the item has no version, only the creation checkout. "inspect" and "discard" report on it and try
            // to delete it as that user.
            GhidraServerManager server = new GhidraServerManager(
                "127.0.0.1", 18100, "fixture_" + args[2], passwords.get(args[2]));
            String connection = server.connect();
            if (!server.isConnected()) throw new IllegalStateException(connection);
            try {
                RepositoryAdapter repository = server.getServerAdapter().getRepository("mcp_fixture");
                repository.connect();
                int split = args[3].lastIndexOf('/');
                String folder = split == 0 ? "/" : args[3].substring(0, split);
                String name = args[3].substring(split + 1);
                if (args[1].equals("readcheck")) {
                    // Read every buffer of the newest version, as an opening client would.
                    var file = repository.openDatabase(folder, name, -1, -1);
                    try {
                        int count = file.getIndexCount();
                        int read = 0;
                        try {
                            for (int index = 0; index < count; index++) {
                                file.get(null, index);
                                read++;
                            }
                            System.out.println("READ_OK " + read + " of " + count);
                        } catch (Exception e) {
                            System.out.println("READ_FAILED after " + read + " of " + count + ": " + e);
                        }
                    } finally {
                        file.dispose();
                    }
                } else if (args[1].equals("partial")) {
                    repository.createDatabase(folder, name, 16384, "Program", args[4], null);
                    System.out.println("PARTIAL " + name);
                } else {
                    StringBuilder listing = new StringBuilder();
                    for (var other : repository.getItemList(folder)) listing.append(other.getName()).append(' ');
                    System.out.println("LISTING " + listing);
                    var item = repository.getItem(folder, name);
                    System.out.println("ITEM " + (item == null ? "none" : item.getVersion() + " " + item.getFileID()));
                    if (item != null) {
                        for (ItemCheckoutStatus status : repository.getCheckouts(folder, name)) {
                            System.out.println("CHECKOUT " + status.getCheckoutId() + " " + status.getUser() + " "
                                + status.getCheckoutVersion() + " " + status.getProjectPath());
                        }
                    }
                    if (args[1].equals("discard")) {
                        try {
                            for (ItemCheckoutStatus status : repository.getCheckouts(folder, name)) {
                                repository.terminateCheckout(folder, name, status.getCheckoutId(), false);
                            }
                            StringBuilder listed = new StringBuilder();
                            for (var other : repository.getItemList(folder)) listed.append(other.getName()).append(' ');
                            System.out.println("LISTED_AFTER_TERMINATE " + listed);
                            repository.deleteItem(folder, name, -1);
                            System.out.println("DELETED");
                        } catch (Exception e) {
                            System.out.println("DELETE_FAILED " + e);
                        }
                        var after = repository.getItem(folder, name);
                        System.out.println("AFTER " + (after == null ? "none" : after.getVersion()));
                    }
                }
            } finally {
                server.disconnect();
            }
        } else if (args[1].equals("copyfrom")) {
            // Arguments: role, source project directory, source project name, source file, new name. Copies one
            // file of an OFFLINE copy of another project into the role's project as a new private Program.
            GhidraServerManager server = new GhidraServerManager(
                "127.0.0.1", 18100, "fixture_" + args[2], passwords.get(args[2]));
            String connection = server.connect();
            if (!server.isConnected()) throw new IllegalStateException(connection);
            try {
                GhidraProject source = GhidraProject.openProject(args[3], args[4]);
                GhidraProject project = GhidraProject.openProject(
                    root.resolve("clients").resolve(args[2]).toString(), "client");
                try {
                    DomainFile original = source.getProjectData().getRootFolder().getFile(args[5]);
                    DomainFile copy = original.copyTo(project.getProjectData().getRootFolder(), TaskMonitor.DUMMY);
                    copy.setName(args[6]);
                    System.out.println("COPIED " + args[6]);
                } finally {
                    project.close();
                    source.close();
                }
            } finally {
                server.disconnect();
            }
        } else if (args[1].equals("private")) {
            // Arguments: role, program name, megabytes of incompressible memory. Adds a new private
            // (never versioned) Program of that size to the role's project; run it while that
            // project is not open elsewhere.
            GhidraServerManager server = new GhidraServerManager(
                "127.0.0.1", 18100, "fixture_" + args[2], passwords.get(args[2]));
            String connection = server.connect();
            if (!server.isConnected()) throw new IllegalStateException(connection);
            try {
                GhidraProject project = GhidraProject.openProject(
                    root.resolve("clients").resolve(args[2]).toString(), "client");
                try {
                    addProgram(project, args[3], Integer.parseInt(args[4]), false);
                } finally {
                    project.close();
                }
            } finally {
                server.disconnect();
            }
        } else {
            throw new IllegalArgumentException("Unknown fixture operation");
        }
        System.exit(0);
    }

    private static void addProgram(GhidraProject project, String name) throws Exception {
        addProgram(project, name, 0, true);
    }

    private static void addProgram(GhidraProject project, String name, int randomMegabytes,
            boolean publish) throws Exception {
        boolean contract = name.equals("Contract");
        Language language = DefaultLanguageService.getLanguageService().getLanguage(
            new LanguageID(contract ? "x86:LE:32:default" : "x86:LE:64:default"));
        Object consumer = new Object();
        ProgramDB program = new ProgramDB(name, language, language.getDefaultCompilerSpec(), consumer);
        DomainFile file;
        try {
            int transaction = program.startTransaction("Create synthetic function");
            try {
                Address entry = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x1000);
                program.getMemory().createInitializedBlock(
                    "text", entry, 0x100, (byte) 0, TaskMonitor.DUMMY, false);
                if (contract) {
                    // Return the first integer parameter so the decompiler retains it.
                    program.getMemory().setBytes(entry,
                        new byte[]{(byte) 0x8b, 0x44, 0x24, 0x04, (byte) 0xc3});
                    Address extraFunction = entry.add(0x21);
                    program.getMemory().setByte(entry.add(0x20), (byte) 0xc3);
                    program.getMemory().setByte(extraFunction, (byte) 0xc3);
                    if (!new DisassembleCommand(extraFunction, new AddressSet(extraFunction, extraFunction), true)
                            .applyTo(program)) {
                        throw new IllegalStateException("Could not disassemble synthetic uncalled function");
                    }
                    Address dataAddress = entry.add(0x1000);
                    program.getMemory().createInitializedBlock(
                        "data", dataAddress, 0x100, (byte) 0, TaskMonitor.DUMMY, false);
                    Data data = program.getListing().createData(dataAddress, DWordDataType.dataType);
                    if (data == null) {
                        throw new IllegalStateException("Could not define synthetic global data");
                    }
                } else {
                    program.getMemory().setByte(entry, (byte) 0xc3);
                }
                if (!new DisassembleCommand(entry, null, true).applyTo(program)) {
                    throw new IllegalStateException("Could not disassemble synthetic return");
                }
                if (randomMegabytes > 0) {
                    // Incompressible content: the database grows with it, and so does an upload.
                    byte[] bytes = new byte[randomMegabytes * 1024 * 1024];
                    new java.util.Random(1135).nextBytes(bytes);
                    program.getMemory().createInitializedBlock("noise",
                        program.getAddressFactory().getDefaultAddressSpace().getAddress(0x10000000L),
                        new ByteArrayInputStream(bytes), bytes.length, TaskMonitor.DUMMY, false);
                }
                program.getFunctionManager().createFunction(
                    "GetInitialValue", entry, new AddressSet(entry, entry.add(15)), SourceType.USER_DEFINED);
            } finally {
                program.endTransaction(transaction, true);
            }
            file = project.getRootFolder().createFile(name, program, TaskMonitor.DUMMY);
        } finally {
            program.release(consumer);
        }
        if (publish) {
            file.addToVersionControl("Synthetic collaboration fixture", false, TaskMonitor.DUMMY);
        }
    }
}
