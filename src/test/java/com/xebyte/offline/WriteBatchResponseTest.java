package com.xebyte.offline;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.xebyte.core.JsonHelper;
import com.xebyte.headless.GhidraMCPHeadlessServer;
import com.xebyte.headless.WriteBatchManager;
import com.xebyte.headless.WriteCheckpointService;
import junit.framework.TestCase;
import org.mockito.InOrder;

import java.io.ByteArrayOutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** Exercise the real response boundary without starting an HTTP or native server. */
public class WriteBatchResponseTest extends TestCase {
    private final AtomicLong clock = new AtomicLong();
    private GhidraMCPHeadlessServer server;
    private WriteCheckpointService checkpoints;
    private WriteBatchManager manager;
    private HttpExchange exchange;
    private ByteArrayOutputStream output;
    private String token;

    @Override
    protected void setUp() throws Exception {
        server = new GhidraMCPHeadlessServer();
        checkpoints = mock(WriteCheckpointService.class);
        field("writeCheckpointService").set(server, checkpoints);
        manager = new WriteBatchManager(List::of, List::of, clock::get);
        token = (String) manager.begin("writer", 300, false).get("write_token");
        exchange = mock(HttpExchange.class);
        output = new ByteArrayOutputStream();
        when(exchange.getResponseHeaders()).thenReturn(new Headers());
        when(exchange.getResponseBody()).thenReturn(output);
    }

    private Field field(String name) throws Exception {
        Field field = GhidraMCPHeadlessServer.class.getDeclaredField(name);
        field.setAccessible(true);
        return field;
    }

    @SuppressWarnings("unchecked")
    private <T> ThreadLocal<T> context(String name) throws Exception {
        return (ThreadLocal<T>) field(name).get(server);
    }

    private Map<String, Object> send(String path, String response) throws Exception {
        try (WriteBatchManager.Ticket ticket = manager.admit(token, path)) {
            this.<WriteBatchManager.Ticket>context("admittedWrite").set(ticket);
            this.<String>context("admittedPath").set(path);
            try {
                Method send = GhidraMCPHeadlessServer.class.getDeclaredMethod(
                    "sendResponse", HttpExchange.class, String.class);
                send.setAccessible(true);
                send.invoke(server, exchange, response);
            } finally {
                context("admittedWrite").remove();
                context("admittedPath").remove();
            }
        }
        return JsonHelper.parseJson(output.toString(StandardCharsets.UTF_8));
    }

    public void testCheckpointCompletesBeforeSuccessfulResponseHeaders() throws Exception {
        when(checkpoints.checkpoint("/rename_function")).thenReturn(Map.of("success", true));
        clock.set(TimeUnit.SECONDS.toNanos(250));
        Map<String, Object> result = send("/rename_function", "{\"success\":true,\"renamed\":\"NewName\"}");
        assertEquals("NewName", result.get("renamed"));
        InOrder order = inOrder(checkpoints, exchange);
        order.verify(checkpoints).checkpoint("/rename_function");
        order.verify(exchange).sendResponseHeaders(eq(200), anyLong());
        assertEquals(300L, manager.status().get("expires_in_seconds"));
    }

    public void testPersistenceFailurePreservesAppliedResultAndForbidsReplay() throws Exception {
        when(checkpoints.checkpoint("/rename_function")).thenReturn(Map.of(
            "success", false, "code", "checkpoint_failed", "error", "disk unavailable"));
        Map<String, Object> result = send("/rename_function", "{\"success\":true,\"renamed\":\"NewName\"}");
        assertEquals(Boolean.FALSE, result.get("success"));
        assertEquals("mutation_applied_checkpoint_failed", result.get("code"));
        assertEquals(Boolean.TRUE, result.get("mutation_applied"));
        assertEquals(Boolean.TRUE, result.get("do_not_replay"));
        assertEquals("NewName", JsonHelper.parseJson((String) result.get("operation_response")).get("renamed"));
        assertEquals("checkpoint_failed", ((Map<?, ?>) result.get("checkpoint")).get("code"));
    }

    public void testThrownPersistenceFailureDoesNotLoseAppliedResult() throws Exception {
        when(checkpoints.checkpoint("/rename_function")).thenThrow(new IllegalStateException("disk unavailable"));
        Map<String, Object> result = send("/rename_function", "{\"success\":true}");
        assertEquals("mutation_applied_checkpoint_failed", result.get("code"));
        assertEquals(Boolean.TRUE, result.get("mutation_applied"));
        assertEquals(Boolean.TRUE, result.get("do_not_replay"));
    }

    public void testDeferredPersistenceCannotClaimDurableSuccess() throws Exception {
        when(checkpoints.checkpoint("/run_analysis")).thenReturn(Map.of("success", true, "deferred", true));
        Map<String, Object> result = send("/run_analysis", "{\"success\":true}");
        assertEquals(Boolean.FALSE, result.get("success"));
        assertEquals(Boolean.TRUE, result.get("do_not_replay"));
        assertEquals(Boolean.TRUE, ((Map<?, ?>) result.get("checkpoint")).get("deferred"));
    }

    public void testExplicitCheckpointIsNotRepeatedAtResponseBoundary() throws Exception {
        Map<String, Object> result = send("/checkpoint_write_batch",
            "{\"success\":true,\"checkpoint_id\":\"durable-id\"}");
        assertEquals("durable-id", result.get("checkpoint_id"));
        verifyNoInteractions(checkpoints);
    }

    public void testEmptyCheckpointCannotActAsIdleRenewal() throws Exception {
        clock.set(TimeUnit.SECONDS.toNanos(250));
        Map<String, Object> result = send("/checkpoint_write_batch",
            "{\"success\":true,\"checkpoint_id\":\"prior-id\",\"programs\":[]}");
        assertEquals(Boolean.TRUE, result.get("success"));
        assertEquals(50L, manager.status().get("expires_in_seconds"));
        clock.set(TimeUnit.SECONDS.toNanos(300));
        assertEquals("write_batch_expired", manager.renew(token, 300).get("code"));
        verifyNoInteractions(checkpoints);
    }

    public void testCheckpointOfChangedProgramsCountsAsRealProgress() throws Exception {
        clock.set(TimeUnit.SECONDS.toNanos(250));
        send("/checkpoint_write_batch",
            "{\"success\":true,\"programs\":[{\"path\":\"/program\",\"checkpoint_id\":\"new-id\"}]}");
        assertEquals(300L, manager.status().get("expires_in_seconds"));
        verifyNoInteractions(checkpoints);
    }

    public void testFailedProtectedRequestDoesNotManufactureIdleActivity() throws Exception {
        when(checkpoints.checkpoint("/rename_function")).thenReturn(Map.of("success", true));
        clock.set(TimeUnit.SECONDS.toNanos(250));
        Map<String, Object> result = send("/rename_function", "{\"error\":\"Invalid name\"}");
        assertEquals("Invalid name", result.get("error"));
        assertEquals(50L, manager.status().get("expires_in_seconds"));
        clock.set(TimeUnit.SECONDS.toNanos(300));
        assertEquals("write_batch_expired", manager.renew(token, 300).get("code"));
    }

    private void lifecycle(String path, Runnable action) throws Exception {
        Method handle = GhidraMCPHeadlessServer.class.getDeclaredMethod("handleAdmittedRequest",
            String.class, HttpExchange.class, com.sun.net.httpserver.HttpHandler.class,
            WriteBatchManager.Ticket.class);
        handle.setAccessible(true);
        com.sun.net.httpserver.HttpHandler handler = ignored -> action.run();
        handle.invoke(server, path, exchange, handler, manager.admit(token, path));
    }

    public void testCloseCannotDiscardWorkWhoseCheckpointFailed() throws Exception {
        StringBuilder work = new StringBuilder("costly analyst edits");
        when(checkpoints.checkpoint("before_lifecycle:/close_program")).thenReturn(Map.of(
            "success", false, "code", "checkpoint_failed", "error", "storage unavailable"));
        lifecycle("/close_program", () -> work.setLength(0));
        assertEquals("costly analyst edits", work.toString());
        Map<String, Object> result = JsonHelper.parseJson(output.toString(StandardCharsets.UTF_8));
        assertEquals("checkpoint_before_lifecycle_failed", result.get("code"));
        assertEquals(Boolean.FALSE, result.get("mutation_applied"));
        assertEquals(Boolean.FALSE, manager.status().get("mutation_ticket_active"));
    }

    public void testProjectSwitchCannotDiscardBusyUncheckpointedWork() throws Exception {
        AtomicBoolean replaced = new AtomicBoolean();
        when(checkpoints.checkpoint("before_lifecycle:/open_project")).thenReturn(Map.of(
            "success", false, "deferred", true, "code", "checkpoint_deferred"));
        lifecycle("/open_project", () -> replaced.set(true));
        assertFalse(replaced.get());
        Map<String, Object> result = JsonHelper.parseJson(output.toString(StandardCharsets.UTF_8));
        assertEquals("checkpoint_before_lifecycle_failed", result.get("code"));
    }

    public void testClosingWaitsForDurabilityBeforeReleasingWork() throws Exception {
        AtomicBoolean durable = new AtomicBoolean();
        AtomicBoolean closed = new AtomicBoolean();
        when(checkpoints.checkpoint("before_lifecycle:/close_project")).thenAnswer(ignored -> {
            durable.set(true);
            return Map.of("success", true);
        });
        lifecycle("/close_project", () -> {
            assertTrue(durable.get());
            closed.set(true);
        });
        assertTrue(closed.get());
    }
}
