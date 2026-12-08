package com.xebyte.headless;

import com.sun.net.httpserver.HttpServer;
import ghidra.program.model.listing.Program;
import junit.framework.TestCase;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * TKE #1262. The JDK HTTP server keeps {@code HttpExchange} attributes in the attribute map of the
 * route's {@code HttpContext}, so every concurrent request to one route shares them. The headless
 * server used to hand the parsed query and body from admission to the handler that way: a request that
 * arrived while another was between its admission and its handler replaced the other's parameters. A
 * read of Gamma then ran as a read of Alpha (it was driven into Alpha's stale-handle recovery over a
 * dropped route and answered 503), and a request refused for lack of a write token replaced the body of
 * the leased write in flight.
 *
 * <p>The real server, its real routes and a real HTTP client; the Programs and the checkpoint are mocks.
 * The leased write is held between its admission and its handler by its lifecycle checkpoint, so the
 * interleaving is forced and not left to timing.
 */
public class RequestParameterIsolationTest extends TestCase {
    private static final String ROUTE = "/load_program_from_project";

    private GhidraMCPHeadlessServer server;
    private HttpServer http;
    private HeadlessProgramProvider provider;
    private WriteBatchManager writeBatches;
    private final CountDownLatch writeHeldAtCheckpoint = new CountDownLatch(1);
    private final CountDownLatch releaseWrite = new CountDownLatch(1);
    private String token;

    private void set(String name, Object value) throws Exception {
        Field field = GhidraMCPHeadlessServer.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(server, value);
    }

    @Override
    protected void setUp() throws Exception {
        server = new GhidraMCPHeadlessServer();
        provider = mock(HeadlessProgramProvider.class);
        Program loaded = mock(Program.class);
        when(loaded.getName()).thenReturn("Loaded");
        when(provider.hasProject()).thenReturn(true);
        when(provider.loadProgramFromProjectDetailed(anyString()))
            .thenReturn(HeadlessProgramProvider.ProgramLoadResult.success(loaded));
        DirectThreadingStrategy threading = new DirectThreadingStrategy();
        GhidraServerManager serverManager = mock(GhidraServerManager.class);
        writeBatches = new WriteBatchManager(List::of, List::of);
        token = (String) writeBatches.begin("writer", 300, false).get("write_token");
        WriteCheckpointService checkpoints = mock(WriteCheckpointService.class);
        when(checkpoints.checkpoint(anyString())).thenAnswer(call -> {
            String operation = call.getArgument(0);
            if (operation.startsWith("before_lifecycle:")) {
                writeHeldAtCheckpoint.countDown();
                assertTrue("the test released the write", releaseWrite.await(20, TimeUnit.SECONDS));
            }
            return Map.of("success", true);
        });
        http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        http.setExecutor(Executors.newFixedThreadPool(4));
        set("server", http);
        set("programProvider", provider);
        set("threadingStrategy", threading);
        set("endpointHandler", new HeadlessEndpointHandler(provider, threading));
        set("serverManager", serverManager);
        set("managementService", new HeadlessManagementService(provider, serverManager));
        set("writeBatchManager", writeBatches);
        set("writeBatchService", new WriteBatchService(writeBatches));
        set("checkoutGuard", mock(CheckoutGuard.class));
        set("writeCheckpointService", checkpoints);
        Method register = GhidraMCPHeadlessServer.class.getDeclaredMethod("registerEndpoints");
        register.setAccessible(true);
        register.invoke(server);
        http.start();
    }

    @Override
    protected void tearDown() {
        releaseWrite.countDown();
        http.stop(0);
        ((java.util.concurrent.ExecutorService) http.getExecutor()).shutdownNow();
    }

    private CompletableFuture<HttpResponse<String>> post(String programPath, boolean leased) {
        HttpRequest.Builder request = HttpRequest.newBuilder(
                URI.create("http://127.0.0.1:" + http.getAddress().getPort() + ROUTE))
            .timeout(Duration.ofSeconds(30))
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString("{\"path\":\"" + programPath + "\"}"));
        if (leased) request.header("X-Ghidra-Write-Token", token);
        return HttpClient.newHttpClient().sendAsync(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    public void testARequestRefusedWhileAWriteIsInFlightDoesNotReplaceTheWritesParameters() throws Exception {
        CompletableFuture<HttpResponse<String>> write = post("/Alpha", true);
        assertTrue("the leased write reached its checkpoint, admitted and parsed",
            writeHeldAtCheckpoint.await(20, TimeUnit.SECONDS));

        // Same route, other body, no token: refused (HTTP 423), after it was parsed.
        HttpResponse<String> refused = post("/Gamma", false).get(20, TimeUnit.SECONDS);
        assertEquals(refused.body(), 423, refused.statusCode());

        releaseWrite.countDown();
        HttpResponse<String> answered = write.get(20, TimeUnit.SECONDS);
        assertEquals(answered.body(), 200, answered.statusCode());
        assertTrue(answered.body(), answered.body().contains("\"path\": \"/Alpha\"")
            || answered.body().contains("\"path\":\"/Alpha\""));
        verify(provider).loadProgramFromProjectDetailed("/Alpha");
        verify(provider, never()).loadProgramFromProjectDetailed("/Gamma");
    }
}
