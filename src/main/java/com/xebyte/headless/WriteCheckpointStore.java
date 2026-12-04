package com.xebyte.headless;

import com.google.gson.Gson;
import com.google.gson.JsonParseException;
import ghidra.framework.model.ProjectLocator;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.LinkedHashMap;
import java.util.Map;

/** Private local recovery metadata. Contains no transport or lease state. */
class WriteCheckpointStore implements AutoCloseable {
    private static final Gson GSON = new Gson();
    private final Path directory;
    private final FileChannel channel;
    private final FileLock lock;
    private final Map<String, Entry> latest;
    private String lastId;

    static final class Entry {
        String project;
        String path;
        String file_id;
        String kind;
        String checkpoint_id;
        String snapshot_path;
        String operation;
        long modification;
        String save_error;

        String key() { return project + "\0" + path + "\0" + file_id; }

        Map<String, Object> result() {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("path", path);
            out.put("file_id", file_id);
            out.put("kind", kind);
            out.put("checkpoint_id", checkpoint_id);
            if (snapshot_path != null) out.put("snapshot_path", snapshot_path);
            if (save_error != null) out.put("native_save_error", save_error);
            return out;
        }
    }

    private static final class Manifest {
        int format = 1;
        String checkpoint_id;
        Map<String, Entry> latest = new LinkedHashMap<>();
    }

    WriteCheckpointStore(Path requested, ProjectLocator project) throws IOException {
        Path absolute = requested.toAbsolutePath().normalize();
        for (Path part : absolute) {
            String name = part.toString();
            if (name.endsWith(".gpr") || name.endsWith(".rep") || name.equals(".git")) {
                throw new IOException("Checkpoint storage must be outside project and Git data.");
            }
        }
        // Reject symlink components, including existing ancestors of a new directory.
        for (Path p = absolute; p != null; p = p.getParent()) {
            if (Files.isSymbolicLink(p) || Files.exists(p.resolve(".git"), LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("Checkpoint storage must be private and outside Git worktrees.");
            }
        }
        if (project != null && project.getProjectDir() != null
                && absolute.startsWith(project.getProjectDir().toPath().toAbsolutePath().normalize())) {
            throw new IOException("Checkpoint storage must be outside the project database.");
        }
        java.util.List<Path> newDirectories = new java.util.ArrayList<>();
        for (Path p = absolute; p != null && !Files.exists(p, LinkOption.NOFOLLOW_LINKS); p = p.getParent()) {
            newDirectories.add(p);
        }
        Files.createDirectories(absolute, PosixFilePermissions.asFileAttribute(
            PosixFilePermissions.fromString("rwx------")));
        Files.setPosixFilePermissions(absolute, PosixFilePermissions.fromString("rwx------"));
        for (Path created : newDirectories) forceDirectory(created.getParent());
        directory = absolute;
        Path lockPath = directory.resolve("manifest.lock");
        if (Files.isSymbolicLink(lockPath)) throw new IOException("Invalid checkpoint lock file.");
        channel = FileChannel.open(lockPath, StandardOpenOption.CREATE, StandardOpenOption.WRITE,
            LinkOption.NOFOLLOW_LINKS);
        FileLock acquired = null;
        try {
            Files.setPosixFilePermissions(lockPath, PosixFilePermissions.fromString("rw-------"));
            acquired = channel.lock();
            Path manifest = directory.resolve("manifest.json");
            Manifest saved = new Manifest();
            if (Files.exists(manifest, LinkOption.NOFOLLOW_LINKS)) {
                if (!Files.isRegularFile(manifest, LinkOption.NOFOLLOW_LINKS)) {
                    throw new IOException("Checkpoint manifest is not a regular file.");
                }
                Files.setPosixFilePermissions(manifest, PosixFilePermissions.fromString("rw-------"));
                saved = GSON.fromJson(Files.readString(manifest), Manifest.class);
                if (saved == null || saved.format != 1 || saved.latest == null) {
                    throw new IOException("Invalid checkpoint manifest.");
                }
                for (Map.Entry<String, Entry> item : saved.latest.entrySet()) {
                    Entry e = item.getValue();
                    if (e == null || e.path == null || e.project == null || e.checkpoint_id == null
                            || !item.getKey().equals(e.key())
                            || !("native_save".equals(e.kind) || "snapshot".equals(e.kind))) {
                        throw new IOException("Invalid checkpoint entry.");
                    }
                    if ("snapshot".equals(e.kind)) {
                        Path snapshot = e.snapshot_path == null ? null : Path.of(e.snapshot_path);
                        if (snapshot == null || !directory.equals(snapshot.getParent())
                                || !Files.isRegularFile(snapshot, LinkOption.NOFOLLOW_LINKS)) {
                            throw new IOException("Checkpoint snapshot is missing or outside private storage.");
                        }
                    }
                }
            }
            latest = saved.latest;
            lastId = saved.checkpoint_id;
            lock = acquired;
        } catch (IOException | RuntimeException e) {
            if (acquired != null) acquired.close();
            channel.close();
            if (e instanceof JsonParseException) throw new IOException("Invalid checkpoint manifest.", e);
            throw e;
        }
    }

    Path snapshotPath(String id) { return directory.resolve(id + ".gzf"); }
    String lastId() { return lastId; }

    Map<String, String> latestByProgram(String project) {
        Map<String, String> out = new LinkedHashMap<>();
        for (Entry e : latest.values()) {
            if (project.equals(e.project)) out.put(e.path, e.checkpoint_id);
        }
        return out;
    }

    boolean contains(Entry entry) {
        Entry stored = latest.get(entry.key());
        return stored != null && entry.checkpoint_id.equals(stored.checkpoint_id);
    }

    /** Flush a completed snapshot before publishing its manifest entry. Never delete failed output. */
    void syncSnapshot(Path snapshot) throws IOException {
        if (!snapshot.getParent().equals(directory)
                || !Files.isRegularFile(snapshot, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Checkpoint snapshot was not created as a regular private file.");
        }
        Files.setPosixFilePermissions(snapshot, PosixFilePermissions.fromString("rw-------"));
        try (FileChannel file = FileChannel.open(snapshot, StandardOpenOption.WRITE,
                LinkOption.NOFOLLOW_LINKS)) {
            file.force(true);
        }
        syncDirectory();
    }

    void record(Entry entry) throws IOException {
        Manifest manifest = new Manifest();
        manifest.latest.putAll(latest);
        // A replacement identity at the same project path must supersede the old lookup.
        manifest.latest.values().removeIf(e -> e.project.equals(entry.project) && e.path.equals(entry.path));
        manifest.latest.put(entry.key(), entry);
        manifest.checkpoint_id = entry.checkpoint_id;
        Path temporary = Files.createTempFile(directory, "manifest-", ".tmp",
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        try (FileChannel file = FileChannel.open(temporary, StandardOpenOption.WRITE,
                LinkOption.NOFOLLOW_LINKS)) {
            ByteBuffer bytes = StandardCharsets.UTF_8.encode(GSON.toJson(manifest));
            while (bytes.hasRemaining()) file.write(bytes);
            file.force(true);
        }
        Files.move(temporary, directory.resolve("manifest.json"),
            StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        syncDirectory();
        latest.clear();
        latest.putAll(manifest.latest);
        lastId = entry.checkpoint_id;
    }

    void syncDirectory() throws IOException {
        forceDirectory(directory);
    }

    private static void forceDirectory(Path directory) throws IOException {
        try (FileChannel dir = FileChannel.open(directory, StandardOpenOption.READ)) {
            dir.force(true);
        }
    }

    @Override
    public void close() throws IOException {
        try { lock.close(); }
        finally { channel.close(); }
    }
}
