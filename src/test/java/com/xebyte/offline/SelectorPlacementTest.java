package com.xebyte.offline;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.xebyte.core.AnnotationScanner;
import com.xebyte.core.EndpointDef;
import com.xebyte.core.JsonHelper;
import com.xebyte.core.McpTool;
import com.xebyte.core.Param;
import com.xebyte.core.ParamSource;
import com.xebyte.core.ProgramProvider;
import com.xebyte.core.Response;
import com.xebyte.core.SymbolLabelService;
import com.xebyte.headless.GhidraMCPHeadlessServer;
import ghidra.program.model.listing.Program;
import junit.framework.TestCase;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.lang.reflect.Method;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * A parameter sent where the route does not read it is refused with HTTP 400 before anything runs;
 * it used to be ignored, so a Program named in the JSON body of a query-selector route fell back to
 * the current Program (#1087, path a).
 */
public class SelectorPlacementTest extends TestCase {
    private ProgramProvider provider;
    private Program current;
    private AnnotationScanner scanner;

    @Override
    protected void setUp() {
        provider = mock(ProgramProvider.class);
        current = mock(Program.class);
        when(provider.getCurrentProgram()).thenReturn(current);
        when(current.getName()).thenReturn("Startup");
        scanner = new AnnotationScanner(provider, new SymbolLabelService(provider, new NoopThreadingStrategy()));
    }

    private static Map<String, Object> labelBody(String program) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("address", "0x00058600");
        body.put("name", "tke_write_probe");
        if (program != null) body.put("program", program);
        return body;
    }

    private EndpointDef endpoint(String path) {
        for (EndpointDef ep : scanner.getEndpoints()) {
            if (ep.path().equals(path)) return ep;
        }
        throw new AssertionError("route not registered: " + path);
    }

    /** The three routes of the first SPA write test, with the body-only selector that test sent. */
    public void testBodyProgramOnTheLabelRoutesIsRefusedAndNothingRuns() throws Exception {
        for (String route : new String[] {"/rename_or_label", "/create_label", "/delete_label"}) {
            AnnotationScanner.Misplacement m = scanner.findMisplaced(route, Map.of(), labelBody("libtkelib.so"));
            assertNotNull(route, m);
            assertEquals(400, m.status());
            Map<String, Object> result = m.toResult();
            assertEquals(false, result.get("success"));
            assertEquals(false, result.get("mutation_applied"));
            assertEquals("param_in_wrong_source", result.get("code"));
            assertEquals("libtkelib.so", result.get("requested_program"));
            assertTrue(String.valueOf(result.get("error")).contains("libtkelib.so"));

            // Even a front-end that does not refuse earlier never runs the tool.
            Response response = endpoint(route).handler().handle(Map.of(), labelBody("libtkelib.so"));
            assertTrue(route, response instanceof Response.Err);
            assertTrue(response.toJson().contains("libtkelib.so"));
        }
        verify(provider, never()).getCurrentProgram();
        verify(provider, never()).getProgram(anyString());
        verify(current, never()).startTransaction(anyString());
    }

    public void testQueryProgramStillReachesTheNamedProgram() throws Exception {
        for (String route : new String[] {"/rename_or_label", "/create_label", "/delete_label"}) {
            assertNull(route, scanner.findMisplaced(route, Map.of("program", "libtkelib.so"), labelBody(null)));
            endpoint(route).handler().handle(Map.of("program", "libtkelib.so"), labelBody(null));
        }
        verify(provider, org.mockito.Mockito.atLeast(3)).getProgram("libtkelib.so");
        verify(provider, never()).getCurrentProgram();
        verify(current, never()).startTransaction(anyString());
    }

    public void testEmptySelectorAndIdenticalDuplicateAreNotMisplaced() {
        assertNull(scanner.findMisplaced("/create_label", Map.of(), labelBody(null)));
        assertNull("blank body value is absent", scanner.findMisplaced("/create_label", Map.of(), labelBody("  ")));
        assertNull("same value where the route reads it is harmless",
            scanner.findMisplaced("/create_label", Map.of("program", "A"), labelBody("A")));
        assertNotNull("a different body value would be ignored while the query one wins",
            scanner.findMisplaced("/create_label", Map.of("program", "A"), labelBody("B")));
    }

    public void testMergeTargetInTheQueryIsRefusedToo() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("source", "src_recovered");
        AnnotationScanner full = new AnnotationScanner(provider, ServiceFactory.buildAllServices());
        AnnotationScanner.Misplacement m = full.findMisplaced("/merge_program_documentation",
            Map.of("target", "libtkelib.so"), body);
        assertNotNull("merge reads target from the body only", m);
        assertEquals("libtkelib.so", m.toResult().get("requested_program"));
        assertNull(full.findMisplaced("/merge_program_documentation", Map.of(),
            Map.of("source", "src_recovered", "target", "libtkelib.so")));
    }

    public void testBodyDryRunFlagIsRefusedInsteadOfRunningForReal() {
        Map<String, Object> body = labelBody(null);
        body.put("dry_run", true);
        AnnotationScanner.Misplacement m = scanner.findMisplaced("/create_label", Map.of(), body);
        assertNotNull(m);
        assertEquals("dry_run", m.params().get(0).name());
        assertNull(scanner.findMisplaced("/create_label", Map.of("dry_run", "true"), labelBody(null)));
    }

    public static class Tools {
        int calls;

        @McpTool(path = "/edit_tool", method = "POST")
        public Response edit(@Param("program") String program) {
            calls++;
            return Response.ok(Map.of());
        }

        @McpTool(path = "/body_select_tool", method = "POST")
        public Response bodySelect(@Param(value = "program", source = ParamSource.BODY) String program) {
            calls++;
            return Response.ok(Map.of());
        }
    }

    public void testDryRunNamingAnUnopenProgramNeverRunsTheToolForReal() throws Exception {
        Tools tools = new Tools();
        AnnotationScanner s = new AnnotationScanner(provider, tools);
        Response r = s.getEndpoints().stream().filter(e -> e.path().equals("/edit_tool")).findFirst().get()
            .handler().handle(Map.of("program", "libtkelib.so", "dry_run", "true"), Map.of());
        assertTrue(r instanceof Response.Err);
        assertTrue(r.toJson().contains("libtkelib.so"));
        assertEquals(0, tools.calls);
        verify(current, never()).startTransaction(anyString());
    }

    public void testDryRunFollowsTheToolsOwnProgramSource() throws Exception {
        Tools tools = new Tools();
        Program named = mock(Program.class);
        when(provider.getProgram("libtkelib.so")).thenReturn(named);
        when(named.startTransaction(anyString())).thenReturn(7);
        AnnotationScanner s = new AnnotationScanner(provider, tools);
        s.getEndpoints().stream().filter(e -> e.path().equals("/body_select_tool")).findFirst().get()
            .handler().handle(Map.of("dry_run", "true"), Map.of("program", "libtkelib.so"));
        assertEquals(1, tools.calls);
        verify(named).startTransaction("[DRY RUN] /body_select_tool");
        verify(named).endTransaction(7, false);
        verify(current, never()).startTransaction(anyString());
    }

    // ---- the HTTP boundary: 400 answered before lease admission ----

    private static final class Http {
        final HttpExchange exchange = mock(HttpExchange.class);
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        final Map<String, Object> attributes = new LinkedHashMap<>();
        final GhidraMCPHeadlessServer server = new GhidraMCPHeadlessServer();
    }

    private Http post(String route, String rawQuery, String json) throws Exception {
        Http h = new Http();
        when(h.exchange.getRequestMethod()).thenReturn("POST");
        when(h.exchange.getRequestURI()).thenReturn(new URI(route + (rawQuery == null ? "" : "?" + rawQuery)));
        when(h.exchange.getRequestBody()).thenReturn(
            new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8)));
        when(h.exchange.getResponseHeaders()).thenReturn(new Headers());
        when(h.exchange.getResponseBody()).thenReturn(h.out);
        org.mockito.Mockito.doAnswer(i -> h.attributes.put(i.getArgument(0), i.getArgument(1)))
            .when(h.exchange).setAttribute(anyString(), org.mockito.ArgumentMatchers.any());
        return h;
    }

    private boolean refuse(Http h, String route) throws Exception {
        Method m = GhidraMCPHeadlessServer.class.getDeclaredMethod("refuseMisplacedParams",
            HttpExchange.class, AnnotationScanner.class, EndpointDef.class);
        m.setAccessible(true);
        return (Boolean) m.invoke(h.server, h.exchange, scanner, endpoint(route));
    }

    /** The parsed request the server keeps for the thread: never an exchange attribute (#1262). */
    private static Object parsed(Http h, String accessor) throws Exception {
        java.lang.reflect.Field field = GhidraMCPHeadlessServer.class.getDeclaredField("parsedRequest");
        field.setAccessible(true);
        Object request = ((ThreadLocal<?>) field.get(h.server)).get();
        assertNotNull("the parsed request is kept for the thread", request);
        Method read = request.getClass().getDeclaredMethod(accessor);
        read.setAccessible(true);
        return read.invoke(request);
    }

    public void testServerAnswers400BeforeAdmissionForABodyProgram() throws Exception {
        Http h = post("/create_label", null,
            "{\"address\":\"0x00058600\",\"name\":\"tke_write_probe\",\"program\":\"libtkelib.so\"}");
        assertTrue(refuse(h, "/create_label"));
        verify(h.exchange).sendResponseHeaders(eq(400), anyLong());
        Map<String, Object> body = JsonHelper.parseJson(h.out.toString(StandardCharsets.UTF_8));
        assertEquals(false, body.get("success"));
        assertEquals(false, body.get("mutation_applied"));
        assertEquals("libtkelib.so", body.get("requested_program"));
        assertTrue(String.valueOf(body.get("error")).contains("libtkelib.so"));
    }

    public void testServerPassesTheParsedRequestOnWhenTheProgramIsInTheQuery() throws Exception {
        Http h = post("/create_label", "program=libtkelib.so",
            "{\"address\":\"0x00058600\",\"name\":\"tke_write_probe\"}");
        assertFalse(refuse(h, "/create_label"));
        verify(h.exchange, never()).sendResponseHeaders(org.mockito.ArgumentMatchers.anyInt(), anyLong());
        assertTrue("nothing is shared through the exchange", h.attributes.isEmpty());
        @SuppressWarnings("unchecked")
        Map<String, String> query = (Map<String, String>) parsed(h, "query");
        @SuppressWarnings("unchecked")
        Map<String, Object> body = (Map<String, Object>) parsed(h, "body");
        assertEquals("libtkelib.so", query.get("program"));
        assertEquals("tke_write_probe", body.get("name"));
        assertFalse(body.containsKey("program"));
    }

    public void testServerKeepsTheEmptySelectorRequestUnchanged() throws Exception {
        Http h = post("/create_label", null, "{\"address\":\"0x00058600\",\"name\":\"tke_write_probe\"}");
        assertFalse(refuse(h, "/create_label"));
        assertEquals(List.of(), List.copyOf(((Map<?, ?>) parsed(h, "query")).keySet()));
    }
}
