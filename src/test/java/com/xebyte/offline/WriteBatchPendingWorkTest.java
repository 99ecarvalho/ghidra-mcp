package com.xebyte.offline;

import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.framework.data.DefaultProjectData;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectLocator;
import ghidra.framework.store.FileSystem;
import ghidra.framework.store.FolderItem;
import ghidra.program.model.listing.Program;
import junit.framework.TestCase;

import java.util.List;
import java.util.Map;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** Read-only SDK proxies must not turn a clean reader into an abandoned write batch. */
public class WriteBatchPendingWorkTest extends TestCase {
    private HeadlessProgramProvider provider;
    private Program program;
    private DomainFile proxy;

    @Override
    protected void setUp() throws Exception {
        Project project = mock(Project.class);
        DefaultProjectData data = mock(DefaultProjectData.class);
        FileSystem storage = mock(FileSystem.class);
        ProjectLocator locator = mock(ProjectLocator.class);
        DomainFile backing = mock(DomainFile.class);
        proxy = mock(DomainFile.class);
        program = mock(Program.class);
        when(project.getProjectData()).thenReturn(data);
        when(data.getPrivateFileSystem()).thenReturn(storage);
        when(data.getProjectLocator()).thenReturn(locator);
        when(storage.isOnline()).thenReturn(true);
        when(storage.getItems("/")).thenReturn(new FolderItem[0]);
        when(storage.getFolderNames("/")).thenReturn(new String[0]);
        when(data.getFile("/Gamma")).thenReturn(backing);
        when(backing.getFileID()).thenReturn("stored-file-id");
        when(proxy.getProjectLocator()).thenReturn(locator);
        when(proxy.getPathname()).thenReturn("/Gamma");
        when(proxy.getFileID()).thenReturn("stored-file-id");
        // DomainFileProxy.exists() always returns false, even for a persisted read-only snapshot.
        when(proxy.exists()).thenReturn(false);
        when(program.getDomainFile()).thenReturn(proxy);
        when(program.getName()).thenReturn("Gamma");
        provider = new HeadlessProgramProvider(project);
        provider.setCurrentProgram(program);
    }

    public void testCleanVersionedReadProxyDoesNotRequireRecovery() throws Exception {
        assertTrue(provider.inspectPendingWriteWork().isEmpty());
    }

    public void testDirtyReadProxyStillRequiresRecovery() throws Exception {
        when(program.isChanged()).thenReturn(true);
        List<Map<String, Object>> pending = provider.inspectPendingWriteWork();
        assertEquals(1, pending.size());
        assertEquals("/Gamma", pending.get(0).get("path"));
        assertEquals(Boolean.TRUE, pending.get(0).get("dirty"));
        assertEquals(Boolean.FALSE, pending.get(0).get("transient"));
    }

    public void testDetachedProxyCannotBorrowAStoredFilesName() throws Exception {
        when(proxy.getFileID()).thenReturn("different-unsaved-file-id");
        List<Map<String, Object>> pending = provider.inspectPendingWriteWork();
        assertEquals(1, pending.size());
        assertEquals("/Gamma", pending.get(0).get("path"));
        assertEquals(Boolean.TRUE, pending.get(0).get("transient"));
    }
}
