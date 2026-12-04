package com.xebyte.offline;

import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectData;
import ghidra.framework.model.ProjectLocator;
import ghidra.framework.model.TransactionInfo;
import ghidra.program.model.listing.Program;
import junit.framework.TestCase;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** Offline durability tests: no SDK application, native repository, or real project is opened. */
public class WriteCheckpointTest extends TestCase {
    private Path temporary;
    private Path directory;
    private HeadlessProgramProvider provider;
    private Project project;
    private Program program;
    private DomainFile file;
    private DomainFile backing;
    private AtomicBoolean dirty;
    private AtomicLong modification;

    @Override
    protected void setUp() throws Exception {
        temporary = Files.createTempDirectory("mcp-checkpoint-test-");
        directory = temporary.resolve("private-checkpoints");
        project = mock(Project.class);
        ProjectData data = mock(ProjectData.class);
        ProjectLocator locator = mock(ProjectLocator.class);
        when(locator.getLocation()).thenReturn(temporary.toString());
        when(locator.getName()).thenReturn("Fixture");
        when(project.getProjectData()).thenReturn(data);
        when(data.getProjectLocator()).thenReturn(locator);
        file = mock(DomainFile.class);
        backing = mock(DomainFile.class);
        program = mock(Program.class);
        when(data.getFile("/Gamma")).thenReturn(backing);
        when(backing.getPathname()).thenReturn("/Gamma");
        when(backing.getProjectLocator()).thenReturn(locator);
        when(backing.getFileID()).thenReturn("fixture-file-id");
        when(file.getPathname()).thenReturn("/Gamma");
        when(file.getProjectLocator()).thenReturn(locator);
        when(file.getFileID()).thenReturn("fixture-file-id");
        when(file.exists()).thenReturn(true);
        when(file.isInWritableProject()).thenReturn(true);
        when(program.getDomainFile()).thenReturn(file);
        when(program.getName()).thenReturn("Gamma");
        when(program.canSave()).thenReturn(true);
        when(program.lock(anyString())).thenReturn(true);
        dirty = new AtomicBoolean(true);
        modification = new AtomicLong(1);
        when(program.isChanged()).thenAnswer(call -> dirty.get());
        when(program.getModificationNumber()).thenAnswer(call -> modification.get());
        doAnswer(call -> { dirty.set(false); return null; }).when(program).save(anyString(), any());
        doAnswer(call -> {
            Files.writeString(((File) call.getArgument(0)).toPath(), "fixture state " + modification.get());
            return null;
        }).when(program).saveToPackedFile(any(), any());
        provider = new HeadlessProgramProvider(project);
        when(program.getConsumerList()).thenReturn(List.of(provider));
        provider.setCurrentProgram(program);
    }

    @Override
    protected void tearDown() throws Exception {
        // Clear any scoped watcher without waiting on or mutating a native transaction.
        when(program.isClosed()).thenReturn(true);
        provider.checkpointWriteWork(directory, "cleanup");
        try (var paths = Files.walk(temporary)) {
            for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) Files.delete(path);
        }
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> entries(Map<String, Object> result) {
        return (List<Map<String, Object>>) result.get("programs");
    }

    public void testNativeSaveAndRestartLookupWithoutCopyingCleanData() throws Exception {
        Map<String, Object> saved = provider.checkpointWriteWork(directory, "rename_function");
        assertEquals(Boolean.TRUE, saved.get("success"));
        assertEquals("native_save", entries(saved).get(0).get("kind"));
        Object id = saved.get("checkpoint_id");
        assertNotNull(id);
        verify(program).save(anyString(), any());
        verify(program, never()).saveToPackedFile(any(), any());
        Map<String, Object> clean = provider.checkpointWriteWork(directory, "clean");
        assertTrue(entries(clean).isEmpty());
        assertEquals(id, clean.get("checkpoint_id"));
        HeadlessProgramProvider restarted = new HeadlessProgramProvider(project);
        Map<String, Object> recovered = restarted.checkpointWriteWork(directory, "recover");
        assertEquals(Boolean.TRUE, recovered.get("success"));
        assertEquals(id, ((Map<?, ?>) recovered.get("latest_by_program")).get("/Gamma"));
        assertEquals(PosixFilePermissions.fromString("rwx------"), Files.getPosixFilePermissions(directory));
        assertEquals(PosixFilePermissions.fromString("rw-------"),
            Files.getPosixFilePermissions(directory.resolve("manifest.json")));
    }

    public void testDirtyReadonlySnapshotIsReusedUntilActualMutation() throws Exception {
        when(file.exists()).thenReturn(false); // persisted read-only DomainFileProxy
        when(program.canSave()).thenReturn(false);
        Map<String, Object> first = provider.checkpointWriteWork(directory, "first");
        assertEquals(Boolean.TRUE, first.get("success"));
        assertEquals("snapshot", entries(first).get(0).get("kind"));
        Path snapshot = Path.of((String) entries(first).get(0).get("snapshot_path"));
        assertEquals("fixture state 1", Files.readString(snapshot));
        assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(snapshot));
        assertTrue(dirty.get()); // packed output does not clear live dirty state
        Map<String, Object> unchanged = provider.checkpointWriteWork(directory, "unchanged");
        assertTrue(entries(unchanged).isEmpty());
        assertEquals(first.get("checkpoint_id"), unchanged.get("checkpoint_id"));
        verify(program).saveToPackedFile(any(), any());
        modification.incrementAndGet();
        Map<String, Object> next = provider.checkpointWriteWork(directory, "mutated");
        assertEquals(Boolean.TRUE, next.get("success"));
        assertFalse(first.get("checkpoint_id").equals(next.get("checkpoint_id")));
        verify(program, times(2)).saveToPackedFile(any(), any());
        verify(program, never()).save(anyString(), any());
    }

    public void testCleanReadonlyReaderCreatesNoCheckpointGeneration() throws Exception {
        dirty.set(false);
        when(file.exists()).thenReturn(false);
        when(program.canSave()).thenReturn(false);
        Map<String, Object> result = provider.checkpointWriteWork(directory, "reader");
        assertEquals(Boolean.TRUE, result.get("success"));
        assertNull(result.get("checkpoint_id"));
        assertFalse(Files.exists(directory.resolve("manifest.json")));
        verify(program, never()).saveToPackedFile(any(), any());
        verify(program, never()).save(anyString(), any());
    }

    public void testDetachedTransientProgramIsSnapshottedNotSavedUnderBorrowedName() throws Exception {
        when(file.exists()).thenReturn(false);
        when(file.getFileID()).thenReturn("detached-file-id");
        Map<String, Object> result = provider.checkpointWriteWork(directory, "transient");
        assertEquals(Boolean.TRUE, result.get("success"));
        assertEquals("snapshot", entries(result).get(0).get("kind"));
        verify(program, never()).save(anyString(), any());
    }

    public void testBusyTransactionDefersThenCompletesWithoutAnotherRequest() throws Exception {
        AtomicBoolean busy = new AtomicBoolean(true);
        TransactionInfo transaction = mock(TransactionInfo.class);
        when(program.getCurrentTransactionInfo()).thenAnswer(call -> busy.get() ? transaction : null);
        CountDownLatch saved = new CountDownLatch(1);
        CountDownLatch completion = new CountDownLatch(1);
        provider.setNativeWorkCompletionSupplier(() -> () -> {
            assertFalse(Thread.holdsLock(provider));
            completion.countDown();
        });
        doAnswer(call -> { dirty.set(false); saved.countDown(); return null; })
            .when(program).save(anyString(), any());
        Map<String, Object> result = provider.checkpointWriteWork(directory, "analysis");
        assertEquals(Boolean.FALSE, result.get("success"));
        assertEquals(Boolean.TRUE, result.get("deferred"));
        assertNull(result.get("checkpoint_id"));
        verify(program, never()).save(anyString(), any());
        verify(program, never()).forceLock(anyBoolean(), anyString());
        busy.set(false);
        assertTrue("scoped worker should save after native idle", saved.await(2, TimeUnit.SECONDS));
        assertTrue("scope completion must reach lease owner", completion.await(2, TimeUnit.SECONDS));
        Map<String, Object> durable = provider.checkpointWriteWork(directory, "observe");
        assertEquals(Boolean.TRUE, durable.get("success"));
        assertNotNull(durable.get("checkpoint_id"));
    }

    public void testForeignConsumerNeverGetsSavedOrPacked() throws Exception {
        when(program.getConsumerList()).thenReturn(List.of(provider, new Object()));
        Map<String, Object> result = provider.checkpointWriteWork(directory, "foreign");
        assertEquals(Boolean.FALSE, result.get("success"));
        assertEquals(Boolean.TRUE, result.get("deferred"));
        verify(program, never()).save(anyString(), any());
        verify(program, never()).saveToPackedFile(any(), any());
    }

    public void testManifestFailureRetainsSavedNativeWorkAndRetriesMetadataOnly() throws Exception {
        doAnswer(call -> {
            dirty.set(false);
            Files.createDirectory(directory.resolve("manifest.json"));
            return null;
        }).when(program).save(anyString(), any());
        Map<String, Object> failed = provider.checkpointWriteWork(directory, "rename");
        assertEquals(Boolean.FALSE, failed.get("success"));
        assertNull(failed.get("checkpoint_id"));
        assertTrue(entries(failed).isEmpty());
        assertFalse(dirty.get());
        Files.delete(directory.resolve("manifest.json"));
        Map<String, Object> repaired = provider.checkpointWriteWork(directory, "repair_metadata");
        assertEquals(Boolean.TRUE, repaired.get("success"));
        assertEquals("native_save", entries(repaired).get(0).get("kind"));
        verify(program).save(anyString(), any());
        verify(program, never()).saveToPackedFile(any(), any());
    }

    public void testNativeSaveFailurePreservesSnapshotAndReportsFallback() throws Exception {
        doThrow(new java.io.IOException("native disk failure")).when(program).save(anyString(), any());
        Map<String, Object> result = provider.checkpointWriteWork(directory, "save_failure");
        assertEquals(Boolean.TRUE, result.get("success"));
        assertEquals("snapshot", entries(result).get(0).get("kind"));
        assertTrue(entries(result).get(0).get("native_save_error").toString().contains("native disk failure"));
        assertTrue(dirty.get());
    }

    public void testInitiallyCleanNativeWorkIsCheckpointedAfterItsFirstMutation() throws Exception {
        dirty.set(false);
        AtomicBoolean busy = new AtomicBoolean(true);
        when(program.isLocked()).thenAnswer(call -> busy.get());
        CountDownLatch saved = new CountDownLatch(1);
        doAnswer(call -> { dirty.set(false); saved.countDown(); return null; })
            .when(program).save(anyString(), any());
        Map<String, Object> deferred = provider.checkpointWriteWork(directory, "scheduled_analysis");
        assertEquals(Boolean.FALSE, deferred.get("success"));
        assertEquals(Boolean.TRUE, deferred.get("deferred"));
        assertNull(deferred.get("checkpoint_id"));
        dirty.set(true);
        modification.incrementAndGet();
        busy.set(false);
        assertTrue("native work must be saved even if initially clean", saved.await(2, TimeUnit.SECONDS));
        Map<String, Object> durable = provider.checkpointWriteWork(directory, "observe");
        assertEquals(Boolean.TRUE, durable.get("success"));
        assertNotNull(durable.get("checkpoint_id"));
    }

    public void testFatalNativeInspectionStopsWorkerWithoutRetryingOrDiscardingWork() throws Exception {
        Thread caller = Thread.currentThread();
        var worker = new java.util.concurrent.atomic.AtomicReference<Thread>();
        CountDownLatch inspected = new CountDownLatch(1);
        when(program.isLocked()).thenAnswer(call -> {
            if (Thread.currentThread() != caller) {
                worker.set(Thread.currentThread());
                inspected.countDown();
                throw new NoClassDefFoundError("native analysis implementation unavailable");
            }
            return true;
        });
        Map<String, Object> pending = provider.checkpointWriteWork(directory, "native_work");
        assertEquals(Boolean.TRUE, pending.get("deferred"));
        assertTrue(inspected.await(2, TimeUnit.SECONDS));
        worker.get().join(2000);
        assertFalse("failed worker must terminate", worker.get().isAlive());
        var active = HeadlessProgramProvider.class.getDeclaredField("checkpointWorker");
        active.setAccessible(true);
        synchronized (provider) {
            assertNull("a native failure must not automatically spawn a replacement", active.get(provider));
        }
        assertTrue("unpublished work must remain available", dirty.get());
        verify(program, never()).save(anyString(), any());
        when(program.isClosed()).thenReturn(true);
        Map<String, Object> observed = provider.checkpointWriteWork(directory, "observe_failure");
        assertEquals("checkpoint_failed",
            ((Map<?, ?>) observed.get("last_background_checkpoint")).get("code"));
    }
}
