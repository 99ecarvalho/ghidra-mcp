package com.xebyte.offline;

import com.xebyte.core.ProgramProvider;
import com.xebyte.core.Response;
import com.xebyte.core.XrefCallGraphService;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.RefType;
import junit.framework.TestCase;

import java.util.List;
import java.util.Map;

import static org.mockito.Mockito.*;

/**
 * Contract for get_bulk_xrefs / get_xrefs_to failure handling: any invalid address or reference
 * read/iteration failure fails the whole batch (never a partial or empty-looking success), while
 * a truly unreferenced address still maps to an empty list.
 */
public class XrefCallGraphServiceBulkXrefsTest extends TestCase {

    private Program program;
    private AddressFactory addressFactory;
    private ReferenceManager refMgr;
    private XrefCallGraphService service;

    @Override
    protected void setUp() {
        program = mock(Program.class);
        addressFactory = mock(AddressFactory.class);
        refMgr = mock(ReferenceManager.class);
        ProgramProvider provider = mock(ProgramProvider.class);
        when(provider.getCurrentProgram()).thenReturn(program);
        when(program.getAddressFactory()).thenReturn(addressFactory);
        when(program.getReferenceManager()).thenReturn(refMgr);
        when(addressFactory.getAddressSpaces()).thenReturn(new AddressSpace[0]);
        service = new XrefCallGraphService(provider, new NoopThreadingStrategy());
    }

    private Address address(String text) {
        Address addr = mock(Address.class);
        when(addr.toString()).thenReturn(text);
        when(addr.toString(false)).thenReturn(text);
        when(addressFactory.getAddress(text)).thenReturn(addr);
        return addr;
    }

    private static ReferenceIterator iteratorOf(Reference... refs) {
        ReferenceIterator it = mock(ReferenceIterator.class);
        Boolean[] hasNext = new Boolean[refs.length + 1];
        java.util.Arrays.fill(hasNext, Boolean.TRUE);
        hasNext[refs.length] = Boolean.FALSE;
        when(it.hasNext()).thenReturn(hasNext[0], java.util.Arrays.copyOfRange(hasNext, 1, hasNext.length));
        if (refs.length > 0) {
            when(it.next()).thenReturn(refs[0], java.util.Arrays.copyOfRange(refs, 1, refs.length));
        }
        return it;
    }

    private Reference reference(Address from, String type) {
        Reference ref = mock(Reference.class);
        RefType refType = mock(RefType.class);
        when(refType.getName()).thenReturn(type);
        when(ref.getFromAddress()).thenReturn(from);
        when(ref.getReferenceType()).thenReturn(refType);
        return ref;
    }

    private static void assertReadFailure(Response r, String messagePart) {
        assertTrue("expected typed read failure, got: " + r, r instanceof Response.ReadFailure);
        assertTrue("message should contain '" + messagePart + "': " + r.toJson(),
                r.toJson().contains(messagePart));
    }

    public void testBulkXrefsReturnsReferencesAndEmptyListForUnreferencedAddress() {
        Address referenced = address("00401000");
        Address unreferenced = address("00402000");
        Address caller = address("00500000");
        doReturn(iteratorOf(reference(caller, "FLOW"))).when(refMgr).getReferencesTo(referenced);
        doReturn(iteratorOf()).when(refMgr).getReferencesTo(unreferenced);

        Response r = service.getBulkXrefs(List.of("00401000", "00402000"), null);

        assertTrue("expected Ok, got: " + r, r instanceof Response.Ok);
        Map<?, ?> map = (Map<?, ?>) ((Response.Ok) r).data();
        assertEquals(List.of("00401000", "00402000"), List.copyOf(map.keySet()));
        List<?> refs = (List<?>) map.get("00401000");
        assertEquals(1, refs.size());
        Map<?, ?> ref = (Map<?, ?>) refs.get(0);
        assertEquals("00500000", ref.get("from"));
        assertEquals("FLOW", ref.get("type"));
        assertEquals(List.of(), map.get("00402000"));
    }

    public void testBulkXrefsFailsWholeBatchWhenLaterAddressIterationAborts() {
        Address first = address("00401000");
        Address aborted = address("00402000");
        Address caller = address("00500000");
        doReturn(iteratorOf(reference(caller, "FLOW"))).when(refMgr).getReferencesTo(first);
        ReferenceIterator broken = mock(ReferenceIterator.class);
        when(broken.hasNext()).thenReturn(true);
        when(broken.next()).thenThrow(new IllegalStateException("reference table aborted"));
        when(refMgr.getReferencesTo(aborted)).thenReturn(broken);

        Response r = service.getBulkXrefs(List.of("00401000", "00402000"), null);

        assertReadFailure(r, "reference table aborted");
        assertTrue(r.toJson().contains("00402000"));
        assertFalse(r.toJson().contains("00401000"));
    }

    public void testBulkXrefsFailsWholeBatchWhenReferenceLookupThrows() {
        Address first = address("00401000");
        Address broken = address("00402000");
        doReturn(iteratorOf()).when(refMgr).getReferencesTo(first);
        when(refMgr.getReferencesTo(broken)).thenThrow(new IllegalStateException("lookup failed"));

        assertReadFailure(service.getBulkXrefs(List.of("00401000", "00402000"), null), "lookup failed");
    }

    public void testBulkXrefsFailsWholeBatchWhenHasNextThrows() {
        Address broken = address("00401000");
        ReferenceIterator it = mock(ReferenceIterator.class);
        when(it.hasNext()).thenThrow(new IllegalStateException("hasNext failed"));
        when(refMgr.getReferencesTo(broken)).thenReturn(it);

        assertReadFailure(service.getBulkXrefs("00401000", null), "hasNext failed");
    }

    public void testBulkXrefsInvalidAddressFailsBatchWithoutReadingAnything() {
        address("00401000");
        when(addressFactory.getAddress("nonsense")).thenReturn(null);

        Response r = service.getBulkXrefs(List.of("00401000", "nonsense"), null);

        assertTrue("expected validation error, got: " + r, r instanceof Response.Err);
        assertTrue(r.toJson().contains("nonsense"));
        verify(refMgr, never()).getReferencesTo(any(Address.class));
    }

    public void testBulkXrefsBlankEntryFailsBatch() {
        address("00401000");

        Response r = service.getBulkXrefs("00401000, ,00402000", null);

        assertTrue("expected validation error, got: " + r, r instanceof Response.Err);
    }

    public void testGetXrefsToReadFailureIsTyped() {
        Address broken = address("00401000");
        when(refMgr.getReferencesTo(broken)).thenThrow(
            new IllegalStateException(new java.rmi.NoSuchObjectException("invalidated handle")));

        Response result = service.getXrefsTo("00401000", 0, 100, "");
        assertReadFailure(result, "invalidated handle");
        assertTrue(((Response.ReadFailure) result).staleProgramHandle());
    }

    public void testGetXrefsToInvalidAddressStaysValidationError() {
        when(addressFactory.getAddress("nonsense")).thenReturn(null);

        Response r = service.getXrefsTo("nonsense", 0, 100, "");

        assertTrue("expected validation error, got: " + r, r instanceof Response.Err);
    }
}
