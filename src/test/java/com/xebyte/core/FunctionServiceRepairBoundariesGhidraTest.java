package com.xebyte.core;

import com.xebyte.headless.DirectThreadingStrategy;
import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import org.junit.After;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import java.io.File;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/** Real-SDK behaviour of /repair_function_boundaries and the transactional create/delete routes. */
public class FunctionServiceRepairBoundariesGhidraTest {

    private ProgramBuilder builder;
    private ProgramDB program;
    private FunctionService service;
    private EndpointDef repairEndpoint;

    @BeforeClass
    public static void initializeGhidra() throws Exception {
        String installDir = System.getenv("GHIDRA_INSTALL_DIR");
        assumeTrue("GHIDRA_INSTALL_DIR is required for real Ghidra tests",
            installDir != null && !installDir.isBlank());
        if (!Application.isInitialized()) {
            ApplicationConfiguration configuration = new ApplicationConfiguration();
            configuration.setInitializeLogging(false);
            Application.initializeApplication(new GhidraApplicationLayout(new File(installDir)),
                configuration);
        }
    }

    @Before
    public void setUp() throws Exception {
        builder = new ProgramBuilder("repair-boundaries", ProgramBuilder._X64, "gcc", this);
        program = builder.getProgram();
        builder.createMemory(".text", "0x1000", 0x100);
        int setup = program.startTransaction("Executable fixture memory");
        try {
            program.getMemory().getBlock(".text").setExecute(true);
        } finally {
            program.endTransaction(setup, true);
        }
        // A 0x1000..0x1004, B 0x1005..0x1009 (NOP x4; RET each), C 0x1010..0x1011 (NOP; RET),
        // D 0x1020..0x1021 and U 0x1030 are instructions without functions, 0x1040 is undefined.
        builder.setBytes("0x1000", "90 90 90 90 c3 90 90 90 90 c3");
        builder.setBytes("0x1010", "90 c3");
        builder.setBytes("0x1020", "90 c3");
        builder.setBytes("0x1030", "90");
        builder.setBytes("0x1040", "90 90 90");
        builder.disassemble("0x1000", 10);
        builder.disassemble("0x1010", 2);
        builder.disassemble("0x1020", 2);
        builder.disassemble("0x1030", 1);
        builder.createFunction("0x1000");
        builder.createFunction("0x1005");
        builder.createFunction("0x1010");
        int tx = program.startTransaction("name functions");
        try {
            Function a = function("0x1000");
            a.setName("Alpha", SourceType.USER_DEFINED);
            a.setComment("alpha comment");
            function("0x1005").setName("Beta", SourceType.USER_DEFINED);
        } finally {
            program.endTransaction(tx, true);
        }

        HeadlessProgramProvider provider = new HeadlessProgramProvider();
        provider.setCurrentProgram(program);
        service = new FunctionService(provider, new DirectThreadingStrategy());
        AnnotationScanner scanner = new AnnotationScanner(provider, service);
        for (EndpointDef endpoint : scanner.getEndpoints()) {
            if (endpoint.path().equals("/repair_function_boundaries")) repairEndpoint = endpoint;
        }
        assertNotNull(repairEndpoint);
    }

    @After
    public void tearDown() {
        if (builder != null) builder.dispose();
    }

    private Function function(String entry) {
        return program.getFunctionManager().getFunctionAt(builder.addr(entry));
    }

    private static Map<String, Object> range(String start, String end) {
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("start", start);
        r.put("end", end);
        return r;
    }

    @SafeVarargs
    private static List<Map<String, Object>> ranges(Map<String, Object>... items) {
        return new ArrayList<>(List.of(items));
    }

    private static Map<String, Object> op(String entry, List<Map<String, Object>> expected,
                                          List<Map<String, Object>> replacement) {
        Map<String, Object> o = new LinkedHashMap<>();
        o.put("entry", entry);
        o.put("expected_ranges", expected);
        o.put("ranges", replacement);
        return o;
    }

    /** Sends the request through the real parameter binder, as the HTTP route does. */
    @SuppressWarnings("unchecked")
    private Map<String, Object> repair(Map<String, Object>... ops) throws Exception {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("changes", new ArrayList<>(List.of(ops)));
        Response response = repairEndpoint.handler().handle(Map.of(), body);
        return JsonHelper.parseJson(response.toJson());
    }

    private void assertRefused(Map<String, Object> result, String code) {
        assertEquals(result.toString(), Boolean.FALSE, result.get("success"));
        assertEquals(result.toString(), Boolean.FALSE, result.get("mutation_applied"));
        assertEquals(result.toString(), code, result.get("code"));
    }

    private String bodyOf(String entry) {
        Function f = function(entry);
        return f == null ? null : f.getBody().toString();
    }

    @SuppressWarnings("unchecked")
    @Test
    public void mergesTwoFunctionsIntoTheFirstKeepingItsIdentity() throws Exception {
        long instructions = program.getListing().getNumInstructions();

        Map<String, Object> result = repair(
            op("0x1000", ranges(range("0x1000", "0x1004")), ranges(range("0x1000", "0x1009"))),
            op("0x1005", ranges(range("0x1005", "0x1009")), ranges()));

        assertEquals(result.toString(), Boolean.TRUE, result.get("success"));
        assertEquals(Boolean.TRUE, result.get("mutation_applied"));
        Function merged = function("0x1000");
        assertEquals("Alpha", merged.getName());
        assertEquals("alpha comment", merged.getComment());
        assertEquals(10, merged.getBody().getNumAddresses());
        assertNull(function("0x1005"));
        assertEquals(instructions, program.getListing().getNumInstructions());
    }

    @Test
    public void mergeDeclaredInEitherOrderWorks() throws Exception {
        Map<String, Object> result = repair(
            op("0x1005", ranges(range("0x1005", "0x1009")), ranges()),
            op("0x1000", ranges(range("0x1000", "0x1004")), ranges(range("0x1000", "0x1009"))));

        assertEquals(result.toString(), Boolean.TRUE, result.get("success"));
        assertEquals(10, function("0x1000").getBody().getNumAddresses());
    }

    @Test
    public void splitsOneFunctionShrinkingItBeforeCreatingTheNewOne() throws Exception {
        assertEquals(Boolean.TRUE, repair(
            op("0x1000", ranges(range("0x1000", "0x1004")), ranges(range("0x1000", "0x1009"))),
            op("0x1005", ranges(range("0x1005", "0x1009")), ranges())).get("success"));

        Map<String, Object> split = new LinkedHashMap<>(
            op("0x1005", ranges(), ranges(range("0x1005", "0x1009"))));
        split.put("name", "Gamma");
        Map<String, Object> result = repair(
            // The new function is declared first: order of operations must not matter.
            split,
            op("0x1000", ranges(range("0x1000", "0x1009")), ranges(range("0x1000", "0x1004"))));

        assertEquals(result.toString(), Boolean.TRUE, result.get("success"));
        assertEquals(5, function("0x1000").getBody().getNumAddresses());
        assertEquals("Alpha", function("0x1000").getName());
        assertEquals("Gamma", function("0x1005").getName());
        assertEquals(5, function("0x1005").getBody().getNumAddresses());
    }

    @Test
    public void growsAcrossASeparatedRangeSet() throws Exception {
        Map<String, Object> result = repair(
            op("0x1010", ranges(range("0x1010", "0x1011")),
                ranges(range("0x1010", "0x1011"), range("0x1020", "0x1021"))));

        assertEquals(result.toString(), Boolean.TRUE, result.get("success"));
        AddressSet expected = new AddressSet(builder.addr("0x1010"), builder.addr("0x1011"));
        expected.add(new AddressSet(builder.addr("0x1020"), builder.addr("0x1021")));
        assertTrue(function("0x1010").getBody().hasSameAddresses(expected));
    }

    @Test
    public void wrongExpectedBodyOrNameRefusesTheWholeRequest() throws Exception {
        String before = bodyOf("0x1000");

        Map<String, Object> staleBody = repair(
            op("0x1010", ranges(range("0x1010", "0x1011")), ranges()),
            op("0x1000", ranges(range("0x1000", "0x1003")), ranges(range("0x1000", "0x1002"))));
        assertRefused(staleBody, "expected_mismatch");
        assertEquals(1, ((Number) staleBody.get("operation_index")).intValue());
        assertNotNull("the valid first deletion must not be applied", function("0x1010"));
        assertEquals(before, bodyOf("0x1000"));

        Map<String, Object> wrongName = op("0x1000", ranges(range("0x1000", "0x1004")),
            ranges(range("0x1000", "0x1003")));
        wrongName.put("expected_name", "NotAlpha");
        assertRefused(repair(wrongName), "expected_mismatch");
        assertEquals(before, bodyOf("0x1000"));
    }

    @Test
    public void refusesOverlapWithAFunctionTheRequestDoesNotRepair() throws Exception {
        Map<String, Object> result = repair(
            op("0x1000", ranges(range("0x1000", "0x1004")), ranges(range("0x1000", "0x1006"))));
        assertRefused(result, "overlap");
        assertEquals(5, function("0x1000").getBody().getNumAddresses());
        assertEquals(5, function("0x1005").getBody().getNumAddresses());
    }

    @Test
    public void refusesOverlapBetweenTwoOperations() throws Exception {
        Map<String, Object> result = repair(
            op("0x1000", ranges(range("0x1000", "0x1004")), ranges(range("0x1000", "0x1007"))),
            op("0x1005", ranges(range("0x1005", "0x1009")), ranges(range("0x1005", "0x1009"))));
        assertRefused(result, "overlap");
        assertEquals(5, function("0x1000").getBody().getNumAddresses());
    }

    @Test
    public void refusesRangesWithoutWholeInstructions() throws Exception {
        // 0x1040 holds undefined bytes.
        assertRefused(repair(op("0x1020", ranges(), ranges(range("0x1020", "0x1021"), range("0x1040", "0x1041")))),
            "missing_instructions");
        // A range that starts in the middle of nothing.
        assertRefused(repair(op("0x1030", ranges(), ranges(range("0x1030", "0x1031")))),
            "missing_instructions");
        // A range ending after the first byte of a two-byte... use RET as last byte: end before it.
        Map<String, Object> noInstructionAtEntry = repair(op("0x1040", ranges(), ranges(range("0x1040", "0x1040"))));
        assertRefused(noInstructionAtEntry, "missing_instructions");
        assertNull(function("0x1020"));
        assertNull(function("0x1030"));
        assertNull(function("0x1040"));
    }

    @Test
    public void preparesOnlyTheReviewedUndefinedBody() throws Exception {
        // A two-byte short jump outside the body must not define its destination.
        builder.setBytes("0x1040", "eb 0e");
        builder.setBytes("0x1050", "c3");
        Map<String, Object> create = op("0x1040", ranges(), ranges(range("0x1040", "0x1041")));
        create.put("disassemble_missing", true);
        Map<String, Object> result = repair(create);
        assertEquals(result.toString(), Boolean.TRUE, result.get("success"));
        assertEquals(2, function("0x1040").getBody().getNumAddresses());
        assertEquals(2, program.getListing().getInstructionAt(builder.addr("0x1040")).getLength());
        assertNull(program.getListing().getInstructionAt(builder.addr("0x1050")));
    }

    @Test
    public void refusesMipsReturnWithoutItsDelaySlot() throws Exception {
        ProgramBuilder mips = new ProgramBuilder("mips-boundary", "MIPS:LE:32:default", "default", this);
        try {
            mips.createMemory(".text", "0x1000", 8);
            // JR ra with an OR in its delay slot.
            mips.setBytes("0x1000", "08 00 e0 03 25 10 00 00");
            ProgramDB target = mips.getProgram();
            int tx = target.startTransaction("Executable fixture memory");
            try {
                target.getMemory().getBlock(".text").setExecute(true);
            } finally {
                target.endTransaction(tx, true);
            }
            HeadlessProgramProvider provider = new HeadlessProgramProvider();
            provider.setCurrentProgram(target);
            FunctionService mipsService = new FunctionService(provider, new DirectThreadingStrategy());
            var create = op("0x1000", ranges(), ranges(range("0x1000", "0x1003")));
            create.put("disassemble_missing", true);
            var gson = new com.google.gson.Gson();
            assertRefused(JsonHelper.parseJson(mipsService.repairFunctionBoundaries(gson.toJson(List.of(create)), null)
                .toJson()), "missing_instructions");
            assertNull(target.getFunctionManager().getFunctionAt(mips.addr("0x1000")));
            assertNull(target.getListing().getInstructionAt(mips.addr("0x1000")));
            assertNull(target.getListing().getInstructionAt(mips.addr("0x1004")));

            create = op("0x1000", ranges(), ranges(range("0x1000", "0x1007")));
            create.put("disassemble_missing", true);
            var repaired = JsonHelper.parseJson(mipsService.repairFunctionBoundaries(gson.toJson(List.of(create)),
                null).toJson());
            assertEquals(repaired.toString(), Boolean.TRUE, repaired.get("success"));
            assertEquals(8, target.getFunctionManager().getFunctionAt(mips.addr("0x1000")).getBody().getNumAddresses());
        } finally {
            mips.dispose();
        }
    }

    @Test
    public void rollsBackPreparedInstructionsIfAnotherCreationFails() throws Exception {
        Map<String, Object> decoded = op("0x1040", ranges(), ranges(range("0x1040", "0x1041")));
        decoded.put("disassemble_missing", true);
        Map<String, Object> invalid = op("0x1020", ranges(), ranges(range("0x1020", "0x1021")));
        invalid.put("name", "has spaces");
        assertRefused(repair(decoded, invalid), "operation_failed");
        assertNull(function("0x1040"));
        assertNull(program.getListing().getInstructionAt(builder.addr("0x1040")));
    }

    @Test
    public void refusesInvalidSelectedRanges() throws Exception {
        assertRefused(repair(op("0x1020", ranges(), ranges(range("0x1021", "0x1020")))), "invalid_range");
        assertRefused(repair(op("0x1020", ranges(), ranges(range("0x1021", "0x1021")))), "invalid_range");
        assertRefused(repair(op("0x1020", ranges(), ranges(range("0x1020", "0x1021"), range("0x1021", "0x1021")))),
            "invalid_range");
        assertRefused(repair(op("0x1020", ranges(), ranges(range("0x1020", "0x20000")))), "invalid_range");
        assertRefused(repair(op("0x1020", ranges(), ranges())), "invalid_request");
        assertNull(function("0x1020"));
    }

    @Test
    public void refusesMalformedRequests() throws Exception {
        Map<String, Object> withName = op("0x1000", ranges(range("0x1000", "0x1004")),
            ranges(range("0x1000", "0x1004")));
        withName.put("name", "Renamed");
        assertRefused(repair(withName), "invalid_request");
        assertEquals("Alpha", function("0x1000").getName());

        Map<String, Object> unknown = op("0x1000", ranges(range("0x1000", "0x1004")), ranges());
        unknown.put("force", true);
        assertRefused(repair(unknown), "invalid_request");

        Map<String, Object> missing = new LinkedHashMap<>();
        missing.put("entry", "0x1000");
        missing.put("ranges", ranges());
        assertRefused(repair(missing), "invalid_request");

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("changes", "not json");
        assertRefused(JsonHelper.parseJson(repairEndpoint.handler().handle(Map.of(), body).toJson()),
            "invalid_request");

        assertRefused(repair(
            op("0x1000", ranges(range("0x1000", "0x1004")), ranges()),
            op("0x1000", ranges(range("0x1000", "0x1004")), ranges())), "invalid_request");
        assertNotNull(function("0x1000"));
    }

    @Test
    public void entryMustStayInsideTheNewBody() throws Exception {
        assertRefused(repair(op("0x1000", ranges(range("0x1000", "0x1004")), ranges(range("0x1001", "0x1004")))),
            "invalid_range");
        assertEquals(5, function("0x1000").getBody().getNumAddresses());
    }

    @Test
    public void createsAndDeletesOnlyWhenExplicitlyRequested() throws Exception {
        Map<String, Object> named = op("0x1020", ranges(), ranges(range("0x1020", "0x1021")));
        named.put("name", "Delta");
        Map<String, Object> result = repair(named,
            op("0x1030", ranges(), ranges(range("0x1030", "0x1030"))),
            op("0x1010", ranges(range("0x1010", "0x1011")), ranges()));

        assertEquals(result.toString(), Boolean.TRUE, result.get("success"));
        assertEquals("Delta", function("0x1020").getName());
        assertNotNull(function("0x1030"));
        assertNull(function("0x1010"));
        assertNotNull("untouched functions stay", function("0x1005"));
        // Deleting a function keeps its instructions.
        assertNotNull(program.getListing().getInstructionAt(builder.addr("0x1010")));
    }

    @Test
    public void createRefusesAnExistingEntry() throws Exception {
        assertRefused(repair(op("0x1010", ranges(), ranges(range("0x1010", "0x1011")))), "expected_mismatch");
    }

    @Test
    public void failureInTheMutationPhaseRollsBackEverything() throws Exception {
        Map<String, Object> invalidName = op("0x1020", ranges(), ranges(range("0x1020", "0x1021")));
        invalidName.put("name", "has spaces");
        Map<String, Object> result = repair(
            op("0x1000", ranges(range("0x1000", "0x1004")), ranges(range("0x1000", "0x1004"), range("0x1010", "0x1011"))),
            op("0x1010", ranges(range("0x1010", "0x1011")), ranges()),
            op("0x1005", ranges(range("0x1005", "0x1009")), ranges()),
            invalidName);

        assertRefused(result, "operation_failed");
        assertNotNull("deletion must be rolled back", function("0x1010"));
        assertNotNull("deletion must be rolled back", function("0x1005"));
        assertEquals(5, function("0x1000").getBody().getNumAddresses());
        assertNull(function("0x1020"));
    }

    @Test
    public void renameRejectionsSayNoMutationWasApplied() {
        Map<String, Object> result = JsonHelper.parseJson(
            service.renameFunctionByAddress("0x1000", "Process", "", "enforce").toJson());
        assertEquals("rejected", result.get("status"));
        assertEquals(Boolean.FALSE, result.get("mutation_applied"));
        assertEquals("Alpha", function("0x1000").getName());

        // warn mode still writes, and its success response carries no refusal flag
        Map<String, Object> warned = JsonHelper.parseJson(
            service.renameFunctionByAddress("0x1000", "Process", "", "warn").toJson());
        assertEquals("success", warned.get("status"));
        assertNull(warned.get("mutation_applied"));
        assertEquals("Process", function("0x1000").getName());
    }

    @Test
    public void deleteFunctionDeletesAndReportsMissingFunction() {
        assertTrue(service.deleteFunctionAtAddress("0x1010") instanceof Response.Ok);
        assertNull(function("0x1010"));
        assertTrue(service.deleteFunctionAtAddress("0x1010") instanceof Response.Err);
    }

    @Test
    public void failedCreateFunctionKeepsNoPartialDisassembly() throws Exception {
        long before = program.getListing().getNumInstructions();
        assertNull(program.getListing().getInstructionAt(builder.addr("0x1040")));

        // Disassembly and creation succeed, then the name is refused: everything must roll back.
        Response response = service.createFunctionAtAddress("0x1040", "bad name", true);

        assertTrue(response.toJson(), response instanceof Response.Err);
        assertEquals(before, program.getListing().getNumInstructions());
        assertNull(program.getListing().getInstructionAt(builder.addr("0x1040")));
        assertNull(function("0x1040"));
    }
}
