package com.xebyte.core;

import com.xebyte.headless.DirectThreadingStrategy;
import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.UnsignedLongLongDataType;
import org.junit.After;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * Real-SDK tests for TKE #1398: a struct write must land where it was asked, or change nothing.
 *
 * <p>On a packed structure Ghidra places a field by ordinal and alignment, not by offset: the
 * {@code /Intercom.CallSvc} {@code CApp} case asked {@code add_struct_field abResolvStat byte[144]} at
 * 132, the field landed at 129 (right after a 1-byte field at 128) and the tool still answered
 * {@code success: true, offset: 132}. Every struct mutation now reads the placed component back
 * (offset, length, type) and checks that no other field moved and the size did not change unasked;
 * on a mismatch the transaction is rolled back and the answer is {@code placement_mismatch}.
 *
 * <p>The fixture mirrors the CApp neighbourhood with packing on: {@code int} at 124, {@code byte} at
 * 128, a 4-byte-aligned {@code int} and an 8-byte {@code ulonglong} behind it.
 */
public class DataTypeServicePackedPlacementGhidraTest {

    private ProgramBuilder builder;
    private ProgramDB program;
    private DataTypeManager dtm;
    private DataTypeService service;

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
        builder = new ProgramBuilder("packed-placement", ProgramBuilder._X64, "gcc", this);
        program = builder.getProgram();
        dtm = program.getDataTypeManager();

        tx(() -> {
            // Packed: int[31] at 0 (124 bytes), int at 124, byte at 128, int at 132, ulonglong at 136.
            StructureDataType packed = new StructureDataType("PackedApp", 0);
            packed.setPackingEnabled(true);
            packed.add(new ArrayDataType(IntegerDataType.dataType, 31, 4), "anHead", null);
            packed.add(IntegerDataType.dataType, "nResolvByteSum", null);
            packed.add(ByteDataType.dataType, "bRestartRequested", null);
            packed.add(IntegerDataType.dataType, "nSyncRuntimeStatus", null);
            packed.add(UnsignedLongLongDataType.dataType, "qwSyncRuntimeStatusMs", null);
            dtm.addDataType(packed, null);

            // Unpacked with an explicit 8-byte minimum alignment (the other way CApp can report
            // "Alignment: 8"): undefined bytes 129..275 between the byte and the int.
            StructureDataType aligned = new StructureDataType("AlignedApp", 288);
            aligned.replaceAtOffset(124, IntegerDataType.dataType, 4, "nResolvByteSum", null);
            aligned.replaceAtOffset(128, ByteDataType.dataType, 1, "bRestartRequested", null);
            aligned.replaceAtOffset(276, IntegerDataType.dataType, 4, "nSyncRuntimeStatus", null);
            aligned.replaceAtOffset(280, UnsignedLongLongDataType.dataType, 8, "qwSyncRuntimeStatusMs", null);
            aligned.setExplicitMinimumAlignment(8);
            dtm.addDataType(aligned, null);
        });

        HeadlessProgramProvider provider = new HeadlessProgramProvider();
        provider.setCurrentProgram(program);
        service = new DataTypeService(provider, new DirectThreadingStrategy());
    }

    @After
    public void tearDown() {
        if (builder != null) {
            builder.dispose();
        }
    }

    // ---------------------------------------------------------------- helpers

    private interface Step {
        void run() throws Exception;
    }

    private void tx(Step step) {
        int id = program.startTransaction("fixture");
        boolean ok = false;
        try {
            step.run();
            ok = true;
        } catch (Exception e) {
            throw new AssertionError(e);
        } finally {
            program.endTransaction(id, ok);
        }
    }

    private Structure struct(String name) {
        return (Structure) dtm.getDataType("/" + name);
    }

    /** One line per defined component from offset 124 on: {@code offset+length type name}. */
    private List<String> tail(String name) {
        List<String> out = new ArrayList<>();
        for (DataTypeComponent c : struct(name).getDefinedComponents()) {
            if (c.getOffset() >= 124) {
                out.add(String.format("%d+%d %s %s", c.getOffset(), c.getLength(),
                    c.getDataType().getName(), c.getFieldName()));
            }
        }
        return out;
    }

    private static Map<?, ?> body(Response response) {
        assertTrue(response.toJson(), response instanceof Response.Ok);
        return (Map<?, ?>) ((Response.Ok) response).data();
    }

    private static void assertSuccess(Response response) {
        assertTrue(response.toJson(), DataTypeService.isSuccess(response));
    }

    private static Map<?, ?> assertMismatch(Response response) {
        Map<?, ?> map = body(response);
        assertEquals(response.toJson(), Boolean.FALSE, map.get("success"));
        assertEquals(response.toJson(), "placement_mismatch", map.get("error"));
        assertEquals(response.toJson(), "rejected", map.get("status"));
        return map;
    }

    private static final List<String> PACKED_TAIL = List.of(
        "124+4 int nResolvByteSum",
        "128+1 byte bRestartRequested",
        "132+4 int nSyncRuntimeStatus",
        "136+8 ulonglong qwSyncRuntimeStatusMs");

    // ------------------------------------------------------------------ tests

    @Test
    public void fixtureLayoutIsAsDescribed() {
        assertTrue(struct("PackedApp").isPackingEnabled());
        assertEquals(PACKED_TAIL, tail("PackedApp"));
        assertEquals(144, struct("PackedApp").getLength());
        assertFalse(struct("AlignedApp").isPackingEnabled());
        assertEquals(8, struct("AlignedApp").getAlignment());
        assertEquals(288, struct("AlignedApp").getLength());
    }

    /** The CallSvc v43 case: the request said 132, Ghidra's packing put it at 129. */
    @Test
    public void packedAddThatLandsElsewhereIsRefusedAndRolledBack() {
        Response r = service.addStructField("PackedApp", "aResolvStat", "byte[144]", 132);
        Map<?, ?> map = assertMismatch(r);
        assertEquals(r.toJson(), 132, map.get("requested_offset"));
        assertEquals(r.toJson(), 129, map.get("placed_offset"));
        assertEquals(r.toJson(), 144, map.get("requested_length"));
        assertEquals(r.toJson(), Boolean.TRUE, map.get("packed"));
        assertTrue(r.toJson(), String.valueOf(map.get("message")).contains("packed"));
        assertEquals("nothing may stay changed", PACKED_TAIL, tail("PackedApp"));
        assertEquals(144, struct("PackedApp").getLength());
    }

    /**
     * The CallSvc v43 shape exactly: packed, an explicit filler array from 129 to 276. Ghidra replaces the
     * filler that contains 132, so the field starts at 129; size and the later fields happen to stay, which
     * is why the old answer (offset 132, size 288, no split arrays) looked right.
     */
    @Test
    public void packedAddOverFillerArrayThatLandsAtTheFillerStartIsRefused() {
        tx(() -> {
            StructureDataType filler = new StructureDataType("PackedFillerApp", 0);
            filler.setPackingEnabled(true);
            filler.add(new ArrayDataType(IntegerDataType.dataType, 31, 4), "anHead", null);
            filler.add(IntegerDataType.dataType, "nResolvByteSum", null);
            filler.add(ByteDataType.dataType, "bRestartRequested", null);
            filler.add(new ArrayDataType(ByteDataType.dataType, 147, 1), "abPad", null);
            filler.add(IntegerDataType.dataType, "nSyncRuntimeStatus", null);
            filler.add(UnsignedLongLongDataType.dataType, "qwSyncRuntimeStatusMs", null);
            dtm.addDataType(filler, null);
        });
        List<String> before = List.of(
            "124+4 int nResolvByteSum",
            "128+1 byte bRestartRequested",
            "129+147 byte[147] abPad",
            "276+4 int nSyncRuntimeStatus",
            "280+8 ulonglong qwSyncRuntimeStatusMs");
        assertEquals(before, tail("PackedFillerApp"));
        assertEquals(288, struct("PackedFillerApp").getLength());

        Response r = service.addStructField("PackedFillerApp", "aResolvStat", "byte[144]", 132);
        Map<?, ?> map = assertMismatch(r);
        assertEquals(r.toJson(), 129, map.get("placed_offset"));
        assertEquals(r.toJson(), 144, map.get("placed_length"));
        assertEquals(r.toJson(), List.of(), map.get("shifted_fields"));
        assertEquals(r.toJson(), 288, map.get("size_after"));
        assertEquals("the filler must be back", before, tail("PackedFillerApp"));
    }

    @Test
    public void packedAddThatShiftsLaterFieldsIsRefusedAndNamesThem() {
        // An int asked in the 3 padding bytes at 129: alignment puts it at 132 and pushes the rest.
        Response r = service.addStructField("PackedApp", "nNew", "int", 129);
        Map<?, ?> map = assertMismatch(r);
        assertEquals(r.toJson(), 132, map.get("placed_offset"));
        List<?> shifted = (List<?>) map.get("shifted_fields");
        assertNotNull(r.toJson(), shifted);
        assertEquals(r.toJson(), 2, shifted.size());
        Map<?, ?> first = (Map<?, ?>) shifted.get(0);
        assertEquals(r.toJson(), "nSyncRuntimeStatus", first.get("field_name"));
        assertEquals(r.toJson(), 132, first.get("offset"));
        assertEquals(r.toJson(), 136, first.get("now_offset"));
        assertEquals(PACKED_TAIL, tail("PackedApp"));
    }

    @Test
    public void packedAddThatFitsInAlignmentPaddingStillSucceeds() {
        // byte at 129 sits in the alignment gap after the byte at 128: nothing else moves.
        Response r = service.addStructField("PackedApp", "bExtra", "byte", 129);
        assertSuccess(r);
        assertEquals(List.of(
            "124+4 int nResolvByteSum",
            "128+1 byte bRestartRequested",
            "129+1 byte bExtra",
            "132+4 int nSyncRuntimeStatus",
            "136+8 ulonglong qwSyncRuntimeStatusMs"), tail("PackedApp"));
        assertEquals(144, struct("PackedApp").getLength());
    }

    @Test
    public void packedModifyThatShiftsLaterFieldsIsRefusedAndRolledBack() {
        // byte -> int[2] at 128 grows the field past the padding: packing pushes the two fields after it.
        Response r = service.modifyStructField("PackedApp", "bRestartRequested", "int[2]", "", null);
        Map<?, ?> map = assertMismatch(r);
        assertEquals(r.toJson(), 128, map.get("placed_offset"));
        assertEquals(r.toJson(), 2, ((List<?>) map.get("shifted_fields")).size());
        assertEquals(PACKED_TAIL, tail("PackedApp"));
        assertEquals(144, struct("PackedApp").getLength());
    }

    @Test
    public void packedModifyThatFitsInAlignmentPaddingStillSucceeds() {
        // byte -> int at 128 uses the 3 padding bytes: nothing else moves.
        Response r = service.modifyStructField("PackedApp", "bRestartRequested", "int", "", null);
        assertSuccess(r);
        assertEquals(List.of(
            "124+4 int nResolvByteSum",
            "128+4 int bRestartRequested",
            "132+4 int nSyncRuntimeStatus",
            "136+8 ulonglong qwSyncRuntimeStatusMs"), tail("PackedApp"));
    }

    @Test
    public void packedModifyByOffsetThatMovesTheFieldIsRefused() {
        // byte at 128 -> ulonglong: alignment 8 moves the field itself to 136.
        Response r = service.modifyStructFieldType("PackedApp", "offset:128", "ulonglong", null);
        Map<?, ?> map = assertMismatch(r);
        assertEquals(r.toJson(), 128, map.get("requested_offset"));
        assertEquals(PACKED_TAIL, tail("PackedApp"));
    }

    @Test
    public void packedModifyOfTheSameSizeStillSucceeds() {
        Response r = service.modifyStructField("PackedApp", "nSyncRuntimeStatus", "uint", "", null);
        assertSuccess(r);
        assertEquals(List.of(
            "124+4 int nResolvByteSum",
            "128+1 byte bRestartRequested",
            "132+4 uint nSyncRuntimeStatus",
            "136+8 ulonglong qwSyncRuntimeStatusMs"), tail("PackedApp"));
    }

    @Test
    public void packedEmbedThatShiftsLaterFieldsIsRefused() {
        tx(() -> {
            StructureDataType pair = new StructureDataType("Pair", 8);
            pair.replaceAtOffset(0, IntegerDataType.dataType, 4, "a", null);
            pair.replaceAtOffset(4, IntegerDataType.dataType, 4, "b", null);
            dtm.addDataType(pair, null);
        });
        Response r = service.embedStructField("PackedApp", "nSyncRuntimeStatus", "Pair", null);
        assertMismatch(r);
        assertEquals(PACKED_TAIL, tail("PackedApp"));
    }

    @Test
    public void alignedUnpackedAddLandsAtTheRequestedOffset() {
        Response r = service.addStructField("AlignedApp", "aResolvStat", "byte[144]", 132);
        assertSuccess(r);
        assertEquals(List.of(
            "124+4 int nResolvByteSum",
            "128+1 byte bRestartRequested",
            "132+144 byte[144] aResolvStat",
            "276+4 int nSyncRuntimeStatus",
            "280+8 ulonglong qwSyncRuntimeStatusMs"), tail("AlignedApp"));
        assertEquals(288, struct("AlignedApp").getLength());
        assertEquals(132, body(r).get("offset"));
    }

    @Test
    public void successReportsThePlacedOffsetAndLength() {
        Response r = service.addStructField("AlignedApp", "aResolvStat", "byte[144]", 132);
        Map<?, ?> map = body(r);
        assertEquals(r.toJson(), 132, map.get("placed_offset"));
        assertEquals(r.toJson(), 144, map.get("placed_length"));
    }
}
