package com.xebyte.core;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Atomic repair of function bodies: create, delete and re-bound functions by exact address ranges,
 * without touching bytes or defined data. Instructions are unchanged unless a creation
 * explicitly requests bounded disassembly of undefined executable memory.
 *
 * <p>{@link #parse} turns the request into operations before any transaction opens. {@link #apply}
 * must run inside one write transaction: it verifies every operation against the live program
 * first and only then mutates; any {@link Refusal} it throws leaves the program untouched once the
 * caller's transaction is rolled back.
 */
final class FunctionBoundaryRepair {
    static final int MAX_OPERATIONS = 5000;
    static final int MAX_RANGES_PER_OPERATION = 4096;

    private FunctionBoundaryRepair() {}

    /** A deterministic refusal; the enclosing transaction must be rolled back, never committed. */
    static final class Refusal extends RuntimeException {
        final String code;
        final Integer operationIndex;
        final String entry;

        Refusal(String code, String message, Integer operationIndex, String entry) {
            super(message);
            this.code = code;
            this.operationIndex = operationIndex;
            this.entry = entry;
        }

        Map<String, Object> toResult() {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("success", false);
            out.put("status", "rejected");
            out.put("mutation_applied", false);
            out.put("code", code);
            out.put("error", getMessage());
            if (operationIndex != null) out.put("operation_index", operationIndex);
            if (entry != null) out.put("entry", entry);
            return out;
        }
    }

    enum Kind { CREATE, DELETE, CHANGE }

    static final class Operation {
        final int index;
        final Kind kind;
        final String entryText;
        final Address entry;
        final String name;
        final String expectedName;
        final AddressSet expected;
        final AddressSet replacement;
        final boolean disassembleMissing;

        Operation(int index, Kind kind, String entryText, Address entry, String name,
                  String expectedName, AddressSet expected, AddressSet replacement, boolean disassembleMissing) {
            this.index = index;
            this.kind = kind;
            this.entryText = entryText;
            this.entry = entry;
            this.name = name;
            this.expectedName = expectedName;
            this.expected = expected;
            this.replacement = replacement;
            this.disassembleMissing = disassembleMissing;
        }

        Refusal refuse(String code, String message) {
            return new Refusal(code, "Operation " + index + " (" + entryText + "): " + message, index, entryText);
        }
    }

    // ------------------------------------------------------------------
    // Request parsing
    // ------------------------------------------------------------------

    private static final Set<String> OPERATION_KEYS =
        Set.of("entry", "name", "expected_name", "expected_ranges", "ranges", "disassemble_missing");

    static List<Operation> parse(Program program, String changesJson) {
        if (changesJson == null || changesJson.isBlank()) {
            throw new Refusal("invalid_request", "changes is required: a JSON array of operations", null, null);
        }
        JsonElement root;
        try {
            root = JsonParser.parseString(changesJson);
        } catch (JsonParseException e) {
            throw new Refusal("invalid_request", "changes is not valid JSON: " + e.getMessage(), null, null);
        }
        if (!root.isJsonArray()) {
            throw new Refusal("invalid_request", "changes must be a JSON array of operations", null, null);
        }
        JsonArray array = root.getAsJsonArray();
        if (array.isEmpty()) {
            throw new Refusal("invalid_request", "changes is empty", null, null);
        }
        if (array.size() > MAX_OPERATIONS) {
            throw new Refusal("invalid_request",
                "changes holds " + array.size() + " operations; the limit is " + MAX_OPERATIONS, null, null);
        }

        List<Operation> ops = new ArrayList<>(array.size());
        Set<Address> entries = new HashSet<>();
        for (int i = 0; i < array.size(); i++) {
            Operation op = parseOperation(program, i, array.get(i));
            if (!entries.add(op.entry)) {
                throw op.refuse("invalid_request", "entry appears in more than one operation");
            }
            ops.add(op);
        }
        return ops;
    }

    private static Operation parseOperation(Program program, int index, JsonElement element) {
        String label = "Operation " + index;
        if (!element.isJsonObject()) {
            throw new Refusal("invalid_request", label + " must be a JSON object", index, null);
        }
        JsonObject obj = element.getAsJsonObject();
        for (String key : obj.keySet()) {
            if (!OPERATION_KEYS.contains(key)) {
                throw new Refusal("invalid_request", label + " has unknown field '" + key + "'", index, null);
            }
        }
        String entryText = requiredString(obj, "entry", index, null);
        Address entry = ServiceUtils.parseAddress(program, entryText);
        if (entry == null) {
            throw new Refusal("invalid_request", label + ": entry: " + ServiceUtils.getLastParseError(),
                index, entryText);
        }
        String name = optionalString(obj, "name", index, entryText);
        String expectedName = optionalString(obj, "expected_name", index, entryText);
        AddressSet expected = ranges(program, obj, "expected_ranges", index, entryText);
        AddressSet replacement = ranges(program, obj, "ranges", index, entryText);

        Kind kind;
        if (expected.isEmpty() && replacement.isEmpty()) {
            throw new Refusal("invalid_request",
                label + " (" + entryText + "): expected_ranges and ranges are both empty", index, entryText);
        } else if (expected.isEmpty()) {
            kind = Kind.CREATE;
        } else if (replacement.isEmpty()) {
            kind = Kind.DELETE;
        } else {
            kind = Kind.CHANGE;
        }
        JsonElement disassemble = obj.get("disassemble_missing");
        if (disassemble != null && (kind != Kind.CREATE || !disassemble.isJsonPrimitive()
                || !disassemble.getAsJsonPrimitive().isBoolean())) {
            throw new Refusal("invalid_request", "disassemble_missing must be a boolean on a create operation",
                index, entryText);
        }
        Operation op = new Operation(index, kind, entryText, entry, name, expectedName, expected, replacement,
            disassemble != null && disassemble.getAsBoolean());
        if (kind != Kind.CREATE && name != null) {
            throw op.refuse("invalid_request",
                "name is only accepted when creating a function; existing functions keep their name"
                    + " (use expected_name to protect identity)");
        }
        if (kind == Kind.CREATE && expectedName != null) {
            throw op.refuse("invalid_request", "expected_name needs expected_ranges of an existing function");
        }
        if (kind != Kind.DELETE && !replacement.contains(entry)) {
            throw op.refuse("invalid_range", "ranges must contain the entry address");
        }
        if (kind != Kind.CREATE && !expected.contains(entry)) {
            throw op.refuse("invalid_range", "expected_ranges must contain the entry address");
        }
        return op;
    }

    private static String requiredString(JsonObject obj, String key, int index, String entry) {
        String value = optionalString(obj, key, index, entry);
        if (value == null) {
            throw new Refusal("invalid_request", "Operation " + index + ": " + key + " is required", index, entry);
        }
        return value;
    }

    private static String optionalString(JsonObject obj, String key, int index, String entry) {
        if (!obj.has(key)) return null;
        JsonElement value = obj.get(key);
        if (!value.isJsonPrimitive() || !value.getAsJsonPrimitive().isString()
                || value.getAsString().isBlank()) {
            throw new Refusal("invalid_request",
                "Operation " + index + ": " + key + " must be a non-empty string", index, entry);
        }
        return value.getAsString();
    }

    private static AddressSet ranges(Program program, JsonObject obj, String key, int index, String entry) {
        if (!obj.has(key)) {
            throw new Refusal("invalid_request",
                "Operation " + index + ": " + key + " is required (use [] to say there is none)", index, entry);
        }
        JsonElement value = obj.get(key);
        if (!value.isJsonArray()) {
            throw new Refusal("invalid_request",
                "Operation " + index + ": " + key + " must be an array of {start,end}", index, entry);
        }
        JsonArray array = value.getAsJsonArray();
        if (array.size() > MAX_RANGES_PER_OPERATION) {
            throw new Refusal("invalid_request", "Operation " + index + ": " + key + " holds "
                + array.size() + " ranges; the limit is " + MAX_RANGES_PER_OPERATION, index, entry);
        }
        AddressSet set = new AddressSet();
        for (int r = 0; r < array.size(); r++) {
            String where = "Operation " + index + ": " + key + "[" + r + "]";
            JsonElement item = array.get(r);
            if (!item.isJsonObject() || item.getAsJsonObject().size() != 2
                    || !item.getAsJsonObject().has("start") || !item.getAsJsonObject().has("end")) {
                throw new Refusal("invalid_request", where + " must be exactly {\"start\",\"end\"}", index, entry);
            }
            JsonObject range = item.getAsJsonObject();
            String startText = requiredString(range, "start", index, entry);
            String endText = requiredString(range, "end", index, entry);
            Address start = ServiceUtils.parseAddress(program, startText);
            if (start == null) {
                throw new Refusal("invalid_range",
                    where + ".start: " + ServiceUtils.getLastParseError(), index, entry);
            }
            Address end = ServiceUtils.parseAddress(program, endText);
            if (end == null) {
                throw new Refusal("invalid_range", where + ".end: " + ServiceUtils.getLastParseError(), index, entry);
            }
            if (!start.getAddressSpace().equals(end.getAddressSpace())) {
                throw new Refusal("invalid_range", where + " spans address spaces", index, entry);
            }
            if (end.compareTo(start) < 0) {
                throw new Refusal("invalid_range", where + " has end before start (both are inclusive)", index, entry);
            }
            AddressSet one = new AddressSet(start, end);
            if (set.intersects(one)) {
                throw new Refusal("invalid_range", where + " overlaps an earlier range of the same list", index, entry);
            }
            set.add(one);
        }
        if (!set.isEmpty() && !set.getMinAddress().getAddressSpace().equals(set.getMaxAddress().getAddressSpace())) {
            throw new Refusal("invalid_range", "Operation " + index + ": " + key + " spans address spaces",
                index, entry);
        }
        return set;
    }

    // ------------------------------------------------------------------
    // Apply (inside one write transaction)
    // ------------------------------------------------------------------

    /** What a function is, apart from its body; unchanged by a boundary repair. */
    private static List<Object> identity(Function f) {
        List<Object> id = new ArrayList<>();
        id.add(f.getName(true));
        id.add(f.getSymbol().getSource());
        id.add(f.getComment());
        id.add(f.getRepeatableComment());
        id.add(f.hasNoReturn());
        id.add(f.getCallingConventionName());
        id.add(f.getSignature().getPrototypeString());
        id.add(f.isThunk());
        id.add(f.isInline());
        id.add(f.getAllVariables().length);
        for (Variable v : f.getAllVariables()) {
            id.add(v.getName());
            id.add(v.getDataType().getName());
            id.add(v.getVariableStorage().toString());
        }
        return id;
    }

    static Map<String, Object> apply(Program program, List<Operation> ops) {
        FunctionManager fm = program.getFunctionManager();
        Listing listing = program.getListing();

        // ---- Verify everything against the live program; nothing is modified here.
        Map<Address, Function> existing = new HashMap<>();
        Map<Address, List<Object>> identityBefore = new HashMap<>();
        Map<Address, String> previousNames = new HashMap<>();
        Set<Address> entries = new HashSet<>();
        for (Operation op : ops) {
            entries.add(op.entry);
            Function f = fm.getFunctionAt(op.entry);
            if (op.kind == Kind.CREATE) {
                if (f != null) {
                    throw op.refuse("expected_mismatch",
                        "a function already exists at the entry: " + f.getName());
                }
                continue;
            }
            if (f == null) {
                throw op.refuse("expected_mismatch", "no function has this entry address");
            }
            if (f.isExternal()) {
                throw op.refuse("expected_mismatch", "external functions have no body to repair");
            }
            if (op.expectedName != null && !op.expectedName.equals(f.getName())) {
                throw op.refuse("expected_mismatch",
                    "function is named '" + f.getName() + "', expected '" + op.expectedName + "'");
            }
            if (!f.getBody().hasSameAddresses(op.expected)) {
                throw op.refuse("expected_mismatch", "function body is " + describe(f.getBody())
                    + ", expected " + describe(op.expected));
            }
            existing.put(op.entry, f);
            identityBefore.put(op.entry, identity(f));
            previousNames.put(op.entry, f.getName());
        }

        AddressSet claimed = new AddressSet();
        for (Operation op : ops) {
            if (op.kind == Kind.DELETE) continue;
            if (!program.getMemory().contains(op.replacement)) {
                throw op.refuse("invalid_range", "ranges " + describe(op.replacement)
                    + " are not entirely inside program memory");
            }
            if (claimed.intersects(op.replacement)) {
                throw op.refuse("overlap", "ranges overlap the ranges of another operation");
            }
            claimed.add(op.replacement);
            java.util.Iterator<Function> overlapping = fm.getFunctionsOverlapping(op.replacement);
            while (overlapping.hasNext()) {
                Function other = overlapping.next();
                if (!entries.contains(other.getEntryPoint())) {
                    throw op.refuse("overlap", "ranges overlap function " + other.getName() + " at "
                        + other.getEntryPoint() + ", which this request does not repair");
                }
            }
            boolean unchanged = op.kind == Kind.CHANGE && op.expected.hasSameAddresses(op.replacement);
            if (!unchanged && !op.disassembleMissing) requireWholeInstructions(listing, op);
        }

        for (Operation op : ops) {
            if (op.disassembleMissing) prepareInstructionBody(program, listing, op);
        }

        // ---- Mutate. Any failure from here on is thrown as a Refusal for the caller to roll back.
        long instructionsBefore = listing.getNumInstructions();
        int functionsBefore = fm.getFunctionCount();
        int created = 0, deleted = 0, changed = 0;
        try {
            // 1. Deletions free address space other repairs may grow into.
            for (Operation op : ops) {
                if (op.kind != Kind.DELETE) continue;
                if (!fm.removeFunction(op.entry)) {
                    throw op.refuse("operation_failed", "Ghidra refused to remove the function");
                }
                deleted++;
            }
            // 2. Survivors shrink to what they keep before anything grows into the vacated space.
            for (Operation op : ops) {
                if (op.kind != Kind.CHANGE) continue;
                AddressSet kept = intersect(existing.get(op.entry).getBody(), op.replacement);
                if (!kept.hasSameAddresses(existing.get(op.entry).getBody())) {
                    existing.get(op.entry).setBody(kept);
                }
            }
            // 3. Grow survivors to the requested bodies and create the new functions.
            for (Operation op : ops) {
                if (op.kind == Kind.CHANGE) {
                    Function f = existing.get(op.entry);
                    if (!f.getBody().hasSameAddresses(op.replacement)) {
                        f.setBody(op.replacement);
                        changed++;
                    } else if (!op.expected.hasSameAddresses(op.replacement)) {
                        changed++;
                    }
                } else if (op.kind == Kind.CREATE) {
                    boolean named = op.name != null;
                    Function f = fm.createFunction(named ? op.name : null, op.entry, op.replacement,
                        named ? SourceType.USER_DEFINED : SourceType.DEFAULT);
                    if (f == null) {
                        throw op.refuse("operation_failed", "Ghidra did not create the function");
                    }
                    created++;
                }
            }
        } catch (Refusal r) {
            throw r;
        } catch (Exception e) {
            throw new Refusal("operation_failed", "Function boundary repair failed and was rolled back: "
                + e.getClass().getSimpleName() + ": " + e.getMessage(), null, null);
        }

        // ---- Verify the outcome; a mismatch is refused (and so rolled back), never reported.
        List<Map<String, Object>> results = new ArrayList<>();
        try {
            for (Operation op : ops) {
                Function f = fm.getFunctionAt(op.entry);
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("entry", op.entryText);
                item.put("entry_address", format(program, op.entry));
                switch (op.kind) {
                    case DELETE -> {
                        if (f != null) throw op.refuse("operation_failed", "function still exists after deletion");
                        item.put("action", "delete");
                        item.put("previous_name", previousNames.get(op.entry));
                    }
                    case CREATE -> {
                        if (f == null || !f.getBody().hasSameAddresses(op.replacement)) {
                            throw op.refuse("operation_failed", "created function does not have the requested body");
                        }
                        if (op.name != null && !op.name.equals(f.getName())) {
                            throw op.refuse("operation_failed", "created function was named '" + f.getName() + "'");
                        }
                        item.put("action", "create");
                        item.put("name", f.getName());
                    }
                    case CHANGE -> {
                        if (f == null || !f.getBody().hasSameAddresses(op.replacement)) {
                            throw op.refuse("operation_failed", "function does not have the requested body");
                        }
                        if (!identity(f).equals(identityBefore.get(op.entry))) {
                            throw op.refuse("operation_failed",
                                "repair altered the function's name, signature, comments or variables");
                        }
                        item.put("action", op.expected.hasSameAddresses(op.replacement) ? "unchanged" : "change");
                        item.put("name", f.getName());
                    }
                }
                if (op.kind != Kind.DELETE) item.put("ranges", rangesJson(program, op.replacement));
                if (op.kind != Kind.CREATE) item.put("previous_ranges", rangesJson(program, op.expected));
                results.add(item);
            }
            if (listing.getNumInstructions() != instructionsBefore) {
                throw new Refusal("operation_failed",
                    "repair changed the number of instructions; rolled back", null, null);
            }
            if (fm.getFunctionCount() != functionsBefore + created - deleted) {
                throw new Refusal("operation_failed",
                    "function count does not match the requested creations and deletions; rolled back", null, null);
            }
        } catch (Refusal r) {
            throw r;
        } catch (RuntimeException e) {
            throw new Refusal("operation_failed", "Function boundary repair could not be verified and was rolled back: "
                + e.getClass().getSimpleName() + ": " + e.getMessage(), null, null);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("success", true);
        out.put("mutation_applied", created + deleted + changed > 0);
        out.put("created", created);
        out.put("deleted", deleted);
        out.put("changed", changed);
        out.put("operations", results);
        return out;
    }

    private static AddressSet intersect(AddressSetView a, AddressSetView b) {
        return new AddressSet(a.intersect(b));
    }

    private static void prepareInstructionBody(Program program, Listing listing, Operation op) {
        try {
            var undefined = listing.getUndefinedRanges(op.replacement, false, TaskMonitor.DUMMY);
            if (!undefined.isEmpty()) {
                if (!program.getMemory().getExecuteSet().contains(undefined)
                        || !program.getMemory().getLoadedAndInitializedAddressSet().contains(undefined)) {
                    throw op.refuse("missing_instructions", "undefined bytes are not in initialized executable memory");
                }
                // Only undefined bytes can change. The restricted set prevents following
                // branches outside it; seeding every undefined range also reaches uncalled code.
                DisassembleCommand disassembly = new DisassembleCommand(undefined, undefined, true);
                disassembly.enableCodeAnalysis(false);
                if (!disassembly.applyTo(program, TaskMonitor.DUMMY)
                        || !undefined.contains(disassembly.getDisassembledAddressSet())) {
                    throw op.refuse("missing_instructions", "bounded disassembly could not define the selected bytes");
                }
            }
        } catch (CancelledException e) {
            throw op.refuse("missing_instructions", "bounded disassembly was cancelled");
        }
        requireWholeInstructions(listing, op);
    }

    /** Every range starts at an instruction, is covered by contiguous instructions and ends with one. */
    private static void requireWholeInstructions(Listing listing, Operation op) {
        for (AddressRange range : op.replacement) {
            Address min = range.getMinAddress();
            Address max = range.getMaxAddress();
            if (listing.getInstructionAt(min) == null) {
                throw op.refuse("missing_instructions", "no instruction starts at " + min
                    + " (start of range " + min + ".." + max + ")");
            }
            Address next = min;
            InstructionIterator it = listing.getInstructions(new AddressSet(range), true);
            while (it.hasNext()) {
                Instruction instruction = it.next();
                if (!instruction.getMinAddress().equals(next)) {
                    throw op.refuse("missing_instructions", "no instruction covers " + next
                        + " inside range " + min + ".." + max);
                }
                int cmp = instruction.getMaxAddress().compareTo(max);
                if (cmp > 0) {
                    throw op.refuse("missing_instructions", "range " + min + ".." + max
                        + " ends inside the instruction at " + instruction.getMinAddress());
                }
                if (cmp == 0) {
                    next = null;
                    break;
                }
                next = instruction.getMaxAddress().next();
            }
            if (next != null) {
                throw op.refuse("missing_instructions", "no instruction covers " + next
                    + " inside range " + min + ".." + max);
            }
        }
    }

    private static String describe(AddressSetView set) {
        StringBuilder sb = new StringBuilder("[");
        for (AddressRange r : set) {
            if (sb.length() > 1) sb.append(", ");
            sb.append(r.getMinAddress()).append("..").append(r.getMaxAddress());
        }
        return sb.append("]").toString();
    }

    private static String format(Program program, Address address) {
        boolean qualified = address.getAddressSpace().isOverlaySpace()
            || address.getAddressSpace().getType() == ghidra.program.model.address.AddressSpace.TYPE_EXTERNAL
            || ServiceUtils.getPhysicalSpaceCount(program) > 1;
        return qualified ? address.toString() : address.toString(false);
    }

    private static List<Map<String, Object>> rangesJson(Program program, AddressSetView set) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (AddressRange r : set) {
            out.add(JsonHelper.mapOf("start", format(program, r.getMinAddress()),
                "end", format(program, r.getMaxAddress())));
        }
        return out;
    }
}
