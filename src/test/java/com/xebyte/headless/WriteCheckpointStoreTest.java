package com.xebyte.headless;

import junit.framework.TestCase;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;

/** Offline fault injection at the filesystem durability boundary, without a native project. */
public class WriteCheckpointStoreTest extends TestCase {
    private Path temporary;

    @Override
    protected void setUp() throws Exception {
        temporary = Files.createTempDirectory("mcp-checkpoint-store-test-");
    }

    @Override
    protected void tearDown() throws Exception {
        try (var paths = Files.walk(temporary)) {
            for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) Files.delete(path);
        }
    }

    private WriteCheckpointStore.Entry entry(String id) {
        WriteCheckpointStore.Entry entry = new WriteCheckpointStore.Entry();
        entry.project = "fixture";
        entry.path = "/Gamma";
        entry.file_id = "fixture-file-id";
        entry.kind = "native_save";
        entry.checkpoint_id = id;
        entry.operation = "rename";
        return entry;
    }

    public void testSnapshotDirectoryFsyncFailureKeepsOutputButPublishesNoId() throws Exception {
        Path directory = temporary.resolve("checkpoints");
        try (WriteCheckpointStore store = new WriteCheckpointStore(directory, null) {
            @Override
            void syncDirectory() throws IOException { throw new IOException("injected fsync failure"); }
        }) {
            Path snapshot = store.snapshotPath("fixture-snapshot");
            Files.writeString(snapshot, "recoverable state");
            try {
                store.syncSnapshot(snapshot);
                fail("fsync failure must not claim durable success");
            } catch (IOException expected) {
                assertEquals("injected fsync failure", expected.getMessage());
            }
            assertNull(store.lastId());
            assertTrue(store.latestByProgram("fixture").isEmpty());
            assertEquals("recoverable state", Files.readString(snapshot));
            assertFalse(Files.exists(directory.resolve("manifest.json")));
        }
    }

    public void testManifestDirectoryFsyncFailureDoesNotAdvanceConfirmedId() throws Exception {
        Path directory = temporary.resolve("checkpoints");
        try (WriteCheckpointStore store = new WriteCheckpointStore(directory, null) {
            @Override
            void syncDirectory() throws IOException { throw new IOException("manifest fsync failure"); }
        }) {
            try {
                store.record(entry("new-id"));
                fail("failed manifest flush must not become confirmed in memory");
            } catch (IOException expected) {
                assertEquals("manifest fsync failure", expected.getMessage());
            }
            assertNull(store.lastId());
            assertTrue(store.latestByProgram("fixture").isEmpty());
        }
    }

    public void testRestartRecoversLatestPerProgramAndReplacementIdentity() throws Exception {
        Path directory = temporary.resolve("checkpoints");
        try (WriteCheckpointStore store = new WriteCheckpointStore(directory, null)) {
            store.record(entry("first-id"));
            WriteCheckpointStore.Entry replacement = entry("replacement-id");
            replacement.file_id = "replacement-file-id";
            store.record(replacement);
        }
        try (WriteCheckpointStore restarted = new WriteCheckpointStore(directory, null)) {
            assertEquals("replacement-id", restarted.lastId());
            assertEquals("replacement-id", restarted.latestByProgram("fixture").get("/Gamma"));
        }
    }

    public void testProjectAndGitStorageAreRejectedBeforeWriting() throws Exception {
        for (String suffix : new String[] { "Fixture.rep", "Fixture.gpr", ".git" }) {
            Path directory = temporary.resolve(suffix).resolve("checkpoints");
            try {
                new WriteCheckpointStore(directory, null).close();
                fail("checkpoint data must stay outside project and Git storage");
            } catch (IOException expected) {
                assertFalse(Files.exists(directory));
            }
        }
        Files.createDirectory(temporary.resolve(".git"));
        Path inWorktree = temporary.resolve("checkpoint-data");
        try {
            new WriteCheckpointStore(inWorktree, null).close();
            fail("Git worktree storage must be rejected");
        } catch (IOException expected) {
            assertFalse(Files.exists(inWorktree));
        }
    }
}
