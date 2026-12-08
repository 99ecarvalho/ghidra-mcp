package com.xebyte.core;

import com.xebyte.headless.DirectThreadingStrategy;
import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.EnumDataType;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.UnsignedIntegerDataType;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.symbol.SourceType;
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
 * Real-SDK tests for #1239: placing a field inside padding (an explicit array field or undefined bytes)
 * must replace only the bytes the field covers, and replacing a structure must keep its identity.
 *
 * <p>The structure mirrors the {@code Manifest} of /fwupdater: named fields, an explicit
 * {@code char[0x20]} padding array at 0x20, then a tail field and undefined bytes.
 */
public class DataTypeServiceStructPlacementGhidraTest {

    private ProgramBuilder builder;
    private ProgramDB program;
    private DataTypeManager dtm;
    private DataTypeService service;
    private Structure manifest;
    private long manifestUniversalId;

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
        builder = new ProgramBuilder("struct-placement", ProgramBuilder._X64, "gcc", this);
        program = builder.getProgram();
        dtm = program.getDataTypeManager();
        builder.createMemory(".text", "0x1000", 0x100);
        builder.createMemory(".data", "0x4000", 0x100);
        builder.setBytes("0x1000", "c3");
        builder.createFunction("0x1000");

        tx(() -> {
            StructureDataType def = new StructureDataType("Manifest", 0x50);
            def.replaceAtOffset(0x00, UnsignedIntegerDataType.dataType, 4, "dwMagic", null);
            def.replaceAtOffset(0x04, UnsignedIntegerDataType.dataType, 4, "dwVersion", null);
            def.replaceAtOffset(0x08, new ArrayDataType(CharDataType.dataType, 0x18, 1), 0x18,
                "aName", null);
            def.replaceAtOffset(0x20, new ArrayDataType(CharDataType.dataType, 0x20, 1), 0x20,
                "aPad", "padding for later fields");
            def.replaceAtOffset(0x40, UnsignedIntegerDataType.dataType, 4, "dwTail", null);
            manifest = (Structure) dtm.addDataType(def, null);

            // Identity witnesses: a by-value member, a pointer member, a function parameter and data.
            StructureDataType holder = new StructureDataType("Holder", 0x60);
            holder.replaceAtOffset(0, manifest, manifest.getLength(), "inner", null);
            holder.replaceAtOffset(0x50, new PointerDataType(manifest), 8, "pManifest", null);
            dtm.addDataType(holder, null);

            Function function = program.getFunctionManager().getFunctionAt(builder.addr("0x1000"));
            function.addParameter(new ParameterImpl("pM", new PointerDataType(manifest), program),
                SourceType.USER_DEFINED);
            program.getListing().createData(builder.addr("0x4000"), manifest);
        });
        manifestUniversalId = manifest.getUniversalID().getValue();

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

    /** One line per defined component: {@code offset+length type name}. */
    private List<String> layout() {
        List<String> out = new ArrayList<>();
        for (DataTypeComponent c : manifest.getDefinedComponents()) {
            out.add(String.format("0x%x+0x%x %s %s", c.getOffset(), c.getLength(),
                c.getDataType().getName(), c.getFieldName()));
        }
        return out;
    }

    private static void assertSuccess(Response response) {
        assertTrue(response.toJson(), DataTypeService.isSuccess(response));
    }

    private static void assertRejected(Response response, String code) {
        assertTrue(response.toJson(), response instanceof Response.Ok);
        Map<?, ?> map = (Map<?, ?>) ((Response.Ok) response).data();
        assertEquals(response.toJson(), Boolean.FALSE, map.get("success"));
        assertEquals(response.toJson(), code, map.get("error"));
    }

    private void assertIdentityKept() {
        assertIdentityKept(true);
    }

    /**
     * @param sameInstance false after a rolled-back transaction, which makes the database hand out a
     *                     fresh object for the same type; the id and path must still match
     */
    private void assertIdentityKept(boolean sameInstance) {
        Structure current = (Structure) dtm.getDataType(manifest.getDataTypePath());
        if (!sameInstance) {
            assertNotNull("the Manifest type is gone", current);
            assertEquals(manifestUniversalId, current.getUniversalID().getValue());
            manifest = current;
        }
        assertSame("the Manifest type must stay the same instance", manifest, current);
        assertFalse("the Manifest type was deleted", manifest.isDeleted());
        assertEquals(manifestUniversalId, manifest.getUniversalID().getValue());
        assertSame(manifest, dtm.findDataTypeForID(manifest.getUniversalID()));

        Structure holder = (Structure) dtm.getDataType("/Holder");
        assertSame("by-value member lost the type", manifest, holder.getComponentAt(0).getDataType());
        Pointer ptr = (Pointer) holder.getComponentAt(0x50).getDataType();
        assertSame("pointer member lost the type", manifest, ptr.getDataType());

        Function function = program.getFunctionManager().getFunctionAt(builder.addr("0x1000"));
        Pointer param = (Pointer) function.getParameter(0).getDataType();
        assertSame("function parameter lost the type", manifest, param.getDataType());

        Data data = program.getListing().getDataAt(builder.addr("0x4000"));
        assertNotNull(data);
        assertSame("global data lost the type", manifest, data.getDataType());
        assertFalse(data.getDataType().getName().contains("BAD"));
    }

    private static final List<String> UNTOUCHED_HEAD = List.of(
        "0x0+0x4 uint dwMagic",
        "0x4+0x4 uint dwVersion",
        "0x8+0x18 char[24] aName");

    // ------------------------------------------------------------------ tests

    @Test
    public void fixtureLayoutIsAsDescribed() {
        assertEquals(List.of(
            "0x0+0x4 uint dwMagic",
            "0x4+0x4 uint dwVersion",
            "0x8+0x18 char[24] aName",
            "0x20+0x20 char[32] aPad",
            "0x40+0x4 uint dwTail"), layout());
    }

    @Test
    public void addFieldInsideExplicitPaddingArrayKeepsRemainingPaddingAsArrays() {
        Response r = service.addStructField("Manifest", "qwBlob", "uint64", 0x28);
        assertSuccess(r);

        List<String> expected = new ArrayList<>(UNTOUCHED_HEAD);
        expected.add("0x20+0x8 char[8] aPad");
        expected.add("0x28+0x8 ulonglong qwBlob");
        expected.add("0x30+0x10 char[16] null");
        expected.add("0x40+0x4 uint dwTail");
        assertEquals(expected, layout());
        assertEquals("padding comment follows the kept head", "padding for later fields",
            manifest.getComponentAt(0x20).getComment());
        assertEquals(0x50, manifest.getLength());
        assertIdentityKept();
    }

    @Test
    public void fwupdaterManifestCaseVersionAndModelStringsInsidePadding() {
        assertSuccess(service.addStructField("Manifest", "aVersionStr", "char[16]", 0x28));
        assertSuccess(service.addStructField("Manifest", "aModelStr", "char[8]", 0x38));

        List<String> expected = new ArrayList<>(UNTOUCHED_HEAD);
        expected.add("0x20+0x8 char[8] aPad");
        expected.add("0x28+0x10 char[16] aVersionStr");
        expected.add("0x38+0x8 char[8] aModelStr");
        expected.add("0x40+0x4 uint dwTail");
        assertEquals(expected, layout());
        assertEquals(0x50, manifest.getLength());
        assertIdentityKept();
    }

    @Test
    public void addFieldAtStartOfPaddingArrayKeepsTail() {
        assertSuccess(service.addStructField("Manifest", "dwFlags", "uint", 0x20));
        List<String> expected = new ArrayList<>(UNTOUCHED_HEAD);
        expected.add("0x20+0x4 uint dwFlags");
        expected.add("0x24+0x1c char[28] null");
        expected.add("0x40+0x4 uint dwTail");
        assertEquals(expected, layout());
        assertIdentityKept();
    }

    @Test
    public void addFieldAtEndOfPaddingArrayKeepsHead() {
        assertSuccess(service.addStructField("Manifest", "dwEnd", "uint", 0x3c));
        List<String> expected = new ArrayList<>(UNTOUCHED_HEAD);
        expected.add("0x20+0x1c char[28] aPad");
        expected.add("0x3c+0x4 uint dwEnd");
        expected.add("0x40+0x4 uint dwTail");
        assertEquals(expected, layout());
        assertIdentityKept();
    }

    @Test
    public void addFieldInUndefinedBytesKeepsEverythingElse() {
        assertSuccess(service.addStructField("Manifest", "dwExtra", "uint", 0x48));
        List<String> expected = new ArrayList<>(UNTOUCHED_HEAD);
        expected.add("0x20+0x20 char[32] aPad");
        expected.add("0x40+0x4 uint dwTail");
        expected.add("0x48+0x4 uint dwExtra");
        assertEquals(expected, layout());
        assertEquals(0x50, manifest.getLength());
        assertIdentityKept();
    }

    @Test
    public void addFieldCoveringWholePaddingReplacesIt() {
        assertSuccess(service.addStructField("Manifest", "aBody", "byte[32]", 0x20));
        List<String> expected = new ArrayList<>(UNTOUCHED_HEAD);
        expected.add("0x20+0x20 byte[32] aBody");
        expected.add("0x40+0x4 uint dwTail");
        assertEquals(expected, layout());
        assertIdentityKept();
    }

    @Test
    public void addFieldAtEndGrowsStructure() {
        assertSuccess(service.addStructField("Manifest", "dwGrown", "uint", 0x50));
        assertEquals(0x54, manifest.getLength());
        assertEquals("0x50+0x4 uint dwGrown", layout().get(layout().size() - 1));
        assertIdentityKept();
    }

    @Test
    public void addFieldStartingInsideScalarFieldIsRefusedAndChangesNothing() {
        List<String> before = layout();
        assertRejected(service.addStructField("Manifest", "wBad", "ushort", 0x02), "field_overlap");
        assertRejected(service.addStructField("Manifest", "qwBad", "uint64", 0x3c), "field_overlap");
        assertEquals(before, layout());
        assertEquals(0x50, manifest.getLength());
        assertIdentityKept();
    }

    @Test
    public void addFieldCoveringAnotherNamedFieldIsRefusedNotSilentlyDeleted() {
        List<String> before = layout();
        // starts inside dwVersion (0x04..0x08)
        assertRejected(service.addStructField("Manifest", "qwBig", "uint64", 0x06), "field_overlap");
        // covers all of aName (0x08..0x20) without starting at its offset
        assertRejected(service.addStructField("Manifest", "aBig", "byte[40]", 0x04), "field_overlap");
        assertEquals(before, layout());
        assertIdentityKept();
    }

    @Test
    public void responseListsTheSplitPadding() {
        Response r = service.addStructField("Manifest", "qwBlob", "uint64", 0x28);
        String json = r.toJson();
        assertTrue(json, json.contains("\"split_arrays\""));
        assertTrue(json, json.contains("\"field_name\":\"aPad\""));
        assertTrue(json, json.contains("\"kept\""));
        assertTrue(json, json.contains("\"type\":\"char[8]\""));
        assertTrue(json, json.contains("\"type\":\"char[16]\""));
    }

    @Test
    public void arrayWithWideElementsKeepsWholeElementsAndLeavesTheRestUndefined() {
        tx(() -> {
            StructureDataType def = new StructureDataType("Wide", 0x20);
            def.replaceAtOffset(0x00, new ArrayDataType(UnsignedIntegerDataType.dataType, 8, 4), 0x20,
                "adwSlots", null);
            dtm.addDataType(def, null);
        });
        assertSuccess(service.addStructField("Wide", "wMid", "ushort", 0x0a));
        Structure wide = (Structure) dtm.getDataType("/Wide");
        List<String> out = new ArrayList<>();
        for (DataTypeComponent c : wide.getDefinedComponents()) {
            out.add(String.format("0x%x+0x%x %s", c.getOffset(), c.getLength(), c.getDataType().getName()));
        }
        // 0x00..0x0a is not a whole number of uints, nor is 0x0c..0x20 a problem: head stays undefined,
        // the tail (0x0c..0x20, 5 uints) stays an array
        assertEquals(List.of("0xa+0x2 ushort", "0xc+0x14 uint[5]"), out);
    }

    @Test
    public void addSmallerFieldAtStartOfScalarFieldReplacesThatFieldOnly() {
        assertSuccess(service.addStructField("Manifest", "wLow", "ushort", 0x00));
        List<String> actual = layout();
        assertEquals("0x0+0x2 ushort wLow", actual.get(0));
        assertEquals("0x4+0x4 uint dwVersion", actual.get(1));
        assertEquals(0x50, manifest.getLength());
        assertIdentityKept();
    }

    @Test
    public void modifyByOffsetInsidePaddingPlacesTypeAtThatOffset() {
        assertSuccess(service.modifyStructField("Manifest", "offset:0x28", "uint64", "qwBlob", null));
        List<String> expected = new ArrayList<>(UNTOUCHED_HEAD);
        expected.add("0x20+0x8 char[8] aPad");
        expected.add("0x28+0x8 ulonglong qwBlob");
        expected.add("0x30+0x10 char[16] null");
        expected.add("0x40+0x4 uint dwTail");
        assertEquals(expected, layout());
        assertIdentityKept();
    }

    @Test
    public void modifyByOffsetInsideUndefinedBytesPlacesTypeAtThatOffset() {
        assertSuccess(service.modifyStructField("Manifest", "offset:0x4a", "ushort", "wExtra", null));
        List<String> actual = layout();
        assertEquals("0x4a+0x2 ushort wExtra", actual.get(actual.size() - 1));
        assertEquals(5 + 1, actual.size());
        assertIdentityKept();
    }

    @Test
    public void modifyPaddingArrayByNameKeepsTheBytesItDoesNotCover() {
        assertSuccess(service.modifyStructField("Manifest", "aPad", "uint", null, null));
        List<String> expected = new ArrayList<>(UNTOUCHED_HEAD);
        expected.add("0x20+0x4 uint aPad");
        expected.add("0x24+0x1c char[28] null");
        expected.add("0x40+0x4 uint dwTail");
        assertEquals(expected, layout());
        assertIdentityKept();
    }

    @Test
    public void modifyScalarFieldToSmallerTypeLeavesUndefinedRemainder() {
        assertSuccess(service.modifyStructField("Manifest", "dwTail", "ushort", null, null));
        List<String> actual = layout();
        assertEquals("0x40+0x2 ushort dwTail", actual.get(actual.size() - 1));
        assertEquals(0x50, manifest.getLength());
        assertIdentityKept();
    }

    @Test
    public void modifyRenameOnlyKeepsLayout() {
        List<String> before = layout();
        assertSuccess(service.modifyStructField("Manifest", "dwTail", "", "dwTrailer", null));
        List<String> after = layout();
        assertEquals(before.size(), after.size());
        assertEquals("0x40+0x4 uint dwTrailer", after.get(after.size() - 1));
    }

    // ------------------------------------------------------------ recreate_struct

    private static final String NEW_FIELDS =
        "[{\"name\":\"dwMagic\",\"type\":\"uint\",\"offset\":0},"
            + "{\"name\":\"aBody\",\"type\":\"byte[16]\",\"offset\":4}]";

    @Test
    public void recreateStructReplacesComponentsInPlaceAndKeepsIdentity() {
        Response r = service.recreateStruct("Manifest", NEW_FIELDS, 0x20, true, true, null);
        assertSuccess(r);
        assertEquals(List.of("0x0+0x4 uint dwMagic", "0x4+0x10 byte[16] aBody"), layout());
        assertEquals(0x20, manifest.getLength());
        assertIdentityKept();
    }

    @Test
    public void recreateStructWithoutForceStillRefusesFullSizedType() {
        List<String> before = layout();
        assertRejected(service.recreateStruct("Manifest", NEW_FIELDS, 0, true, false, null),
            "already_exists");
        assertEquals(before, layout());
        assertIdentityKept();
    }

    @Test
    public void recreateStructRefusesToDeleteANonStructureAndNamesTheSafeTool() {
        tx(() -> {
            EnumDataType e = new EnumDataType("Mode", 4);
            e.add("A", 1);
            dtm.addDataType(e, null);
        });
        Response r = service.recreateStruct("Mode", NEW_FIELDS, 0, true, true, null);
        assertRejected(r, "type_identity_would_be_lost");
        assertTrue(r.toJson(), r.toJson().contains("delete_data_type"));
        assertNotNull(dtm.getDataType("/Mode"));
        assertTrue(dtm.getDataType("/Mode") instanceof ghidra.program.model.data.Enum);
    }

    @Test
    public void recreateStructCanPointAtItselfWithoutLosingTheType() {
        String selfRef = "[{\"name\":\"dwMagic\",\"type\":\"uint\",\"offset\":0},"
            + "{\"name\":\"pNext\",\"type\":\"Manifest *\",\"offset\":8}]";
        assertSuccess(service.recreateStruct("Manifest", selfRef, 0, true, true, null));
        Pointer next = (Pointer) manifest.getComponentAt(8).getDataType();
        assertSame(manifest, next.getDataType());
        assertIdentityKept();
    }

    @Test
    public void recreateStructReportsThatIdentityWasPreserved() {
        Response r = service.recreateStruct("Manifest", NEW_FIELDS, 0, true, true, null);
        assertTrue(r.toJson(), r.toJson().contains("\"identity_preserved\":true"));
    }

    @Test
    public void createStructReplacePlaceholderKeepsAOneByteStructureInPlace() {
        tx(() -> dtm.addDataType(new StructureDataType("Tiny", 1), null));
        Structure tiny = (Structure) dtm.getDataType("/Tiny");
        long uid = tiny.getUniversalID().getValue();
        assertSuccess(service.createStruct("Tiny", NEW_FIELDS, true, null));
        assertSame(tiny, dtm.getDataType("/Tiny"));
        assertEquals(uid, tiny.getUniversalID().getValue());
        assertEquals(0x14, tiny.getLength());
    }

    @Test
    public void createStructReplacePlaceholderRefusesAOneByteEnum() {
        tx(() -> {
            EnumDataType e = new EnumDataType("Flag", 1);
            e.add("ON", 1);
            dtm.addDataType(e, null);
        });
        assertRejected(service.createStruct("Flag", NEW_FIELDS, true, null), "type_identity_would_be_lost");
        assertTrue(dtm.getDataType("/Flag") instanceof ghidra.program.model.data.Enum);
    }

    @Test
    public void recreateStructFailureRollsBackAndKeepsTheOldLayout() {
        List<String> before = layout();
        String bad = "[{\"name\":\"dwMagic\",\"type\":\"uint\",\"offset\":0},"
            + "{\"name\":\"x\",\"type\":\"NoSuchType\",\"offset\":4}]";
        assertRejected(service.recreateStruct("Manifest", bad, 0, true, true, null),
            "unknown_field_type");
        assertIdentityKept(false);
        assertEquals(before, layout());
    }

    @Test
    public void recreateStructRejectsClippingSizeWithoutTouchingTheOldLayout() {
        List<String> before = layout();
        assertRejected(service.recreateStruct("Manifest", NEW_FIELDS, 8, true, true, null),
            "size_clips_fields");
        assertIdentityKept(false);
        assertEquals(before, layout());
    }

    @Test
    public void recreateStructStillCreatesWhenTypeDoesNotExist() {
        Response r = service.recreateStruct("Fresh", NEW_FIELDS, 0, true, false, null);
        assertSuccess(r);
        Structure fresh = (Structure) dtm.getDataType("/Fresh");
        assertNotNull(fresh);
        assertEquals(0x14, fresh.getLength());
    }

    @Test
    public void recreateStructStillReplacesDemanglerPlaceholder() {
        tx(() -> dtm.addDataType(
            new StructureDataType(new CategoryPath("/Demangler"), "Stubby", 1), null));
        Response r = service.recreateStruct("Stubby", NEW_FIELDS, 0, true, false, null);
        assertSuccess(r);
        Structure canonical = (Structure) dtm.getDataType("/Stubby");
        assertNotNull(canonical);
        assertEquals(0x14, canonical.getLength());
        assertNull(dtm.getDataType("/Demangler/Stubby"));
    }
}
