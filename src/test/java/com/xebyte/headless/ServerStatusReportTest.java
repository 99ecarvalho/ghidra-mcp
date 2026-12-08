package com.xebyte.headless;

import com.xebyte.core.JsonHelper;
import ghidra.framework.client.RepositoryAdapter;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectData;
import junit.framework.TestCase;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * TKE #1287. {@code /server/status} used to report only the optional management connection that
 * {@code /server/connect} opens, so it said {@code connected: false} while the open shared project's
 * repository session was connected and every read and check-in worked. It now reports that session (the
 * state {@code /health} reports) and keeps the management connection under its own name.
 */
public class ServerStatusReportTest extends TestCase {
    private HeadlessProgramProvider provider;

    @Override
    protected void tearDown() {
        if (provider != null) provider.stopRepositoryProbe();
    }

    private static Map<String, Object> management(boolean connected) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("connected", connected);
        out.put("host", "server.example");
        out.put("port", 13100);
        out.put("credentials_configured", true);
        return out;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object value) {
        return (Map<String, Object>) value;
    }

    public void testAConnectedProjectRepositoryIsConnectedWithoutAManagementConnection() {
        Map<String, Object> report = HeadlessManagementService.serverStatusReport(
            HeadlessProgramProvider.RepositoryHealth.CONNECTED, management(false));
        assertEquals(Boolean.TRUE, report.get("connected"));
        assertEquals("project_repository", report.get("source"));
        assertEquals("connected", report.get("repository_session"));
        assertEquals(Boolean.FALSE, asMap(report.get("management_connection")).get("connected"));
        assertEquals("server.example", asMap(report.get("management_connection")).get("host"));
    }

    public void testALostProjectRepositoryIsNotConnectedEvenWithAManagementConnection() {
        Map<String, Object> report = HeadlessManagementService.serverStatusReport(
            HeadlessProgramProvider.RepositoryHealth.UNAVAILABLE, management(true));
        assertEquals(Boolean.FALSE, report.get("connected"));
        assertEquals("project_repository", report.get("source"));
        assertEquals("lost", report.get("repository_session"));
        assertEquals(Boolean.TRUE, asMap(report.get("management_connection")).get("connected"));
    }

    public void testWithoutASharedProjectTheManagementConnectionDecides() {
        Map<String, Object> connected = HeadlessManagementService.serverStatusReport(
            HeadlessProgramProvider.RepositoryHealth.NOT_APPLICABLE, management(true));
        assertEquals(Boolean.TRUE, connected.get("connected"));
        assertEquals("management", connected.get("source"));
        assertEquals("not_applicable", connected.get("repository_session"));

        Map<String, Object> idle = HeadlessManagementService.serverStatusReport(
            HeadlessProgramProvider.RepositoryHealth.NOT_APPLICABLE, management(false));
        assertEquals(Boolean.FALSE, idle.get("connected"));
        assertEquals("management", idle.get("source"));
    }

    public void testTheSessionLabelIsTheOneHealthReports() {
        assertEquals("not_applicable",
            HeadlessProgramProvider.sessionLabel(HeadlessProgramProvider.RepositoryHealth.NOT_APPLICABLE));
        assertEquals("connected",
            HeadlessProgramProvider.sessionLabel(HeadlessProgramProvider.RepositoryHealth.CONNECTED));
        assertEquals("lost",
            HeadlessProgramProvider.sessionLabel(HeadlessProgramProvider.RepositoryHealth.UNAVAILABLE));
    }

    private Map<String, Object> statusOf(HeadlessProgramProvider active) {
        HeadlessManagementService service =
            new HeadlessManagementService(active, new GhidraServerManager("server.example", 13100, null, null));
        return JsonHelper.parseJson(service.serverStatus().toJson());
    }

    private void waitFor(java.util.function.BooleanSupplier condition, String what) throws InterruptedException {
        long deadline = System.nanoTime() + 10_000_000_000L;
        while (!condition.getAsBoolean()) {
            assertTrue("timed out waiting for " + what, System.nanoTime() < deadline);
            Thread.sleep(50);
        }
    }

    /** The endpoint on a real provider whose repository the probe samples, with /server/connect never called. */
    public void testTheEndpointFollowsTheActiveProjectsRepositorySession() throws Exception {
        RepositoryAdapter repository = mock(RepositoryAdapter.class);
        when(repository.isConnected()).thenReturn(true);
        when(repository.folderExists("/")).thenReturn(true);
        ProjectData data = mock(ProjectData.class);
        when(data.getRepository()).thenReturn(repository);
        Project project = mock(Project.class);
        when(project.getProjectData()).thenReturn(data);

        provider = new HeadlessProgramProvider();
        Map<String, Object> none = statusOf(provider);
        assertEquals("management", none.get("source"));
        assertEquals(Boolean.FALSE, none.get("connected"));

        provider.setProject(project);
        provider.startRepositoryProbe();
        waitFor(() -> provider.repositoryHealth() == HeadlessProgramProvider.RepositoryHealth.CONNECTED,
            "the probe to sample the repository");
        Map<String, Object> connected = statusOf(provider);
        assertEquals(Boolean.TRUE, connected.get("connected"));
        assertEquals("project_repository", connected.get("source"));
        assertEquals("connected", connected.get("repository_session"));
        assertEquals(Boolean.FALSE, asMap(connected.get("management_connection")).get("connected"));

        when(repository.isConnected()).thenReturn(false);
        Map<String, Object> lost = statusOf(provider);
        assertEquals(Boolean.FALSE, lost.get("connected"));
        assertEquals("lost", lost.get("repository_session"));
    }
}
