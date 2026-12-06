package com.xebyte.core;

import java.lang.annotation.Annotation;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Parameter;
import java.util.*;
import java.util.logging.Level;
import java.util.logging.Logger;

import ghidra.program.model.listing.Program;

/**
 * Discovers {@link McpTool}-annotated methods on service instances via reflection
 * and generates {@link EndpointDef} records for HTTP registration plus JSON schemas
 * for dynamic MCP tool discovery.
 *
 * <h3>Usage</h3>
 * <pre>{@code
 * AnnotationScanner scanner = new AnnotationScanner(
 *     listingService, functionService, commentService, ...);
 *
 * // Register discovered endpoints
 * for (EndpointDef ep : scanner.getEndpoints()) {
 *     server.createContext(ep.path(), ...);
 * }
 *
 * // Generate JSON schema for /mcp/schema
 * String schema = scanner.generateSchema();
 * }</pre>
 *
 * @since 4.3.0
 */
public class AnnotationScanner {

    private static final Logger LOG = Logger.getLogger(AnnotationScanner.class.getName());
    private static final String NO_DEFAULT = Param.NO_DEFAULT;

    private final List<EndpointDef> endpoints = new ArrayList<>();
    private final List<ToolDescriptor> descriptors = new ArrayList<>();
    private final ProgramProvider programProvider;
    private final Map<String, Map<String, ParamLookup>> paramLookups = new HashMap<>();
    private final Set<String> postPaths = new HashSet<>();

    /** Where a tool reads one declared parameter from, with the names its binding accepts. */
    public record ParamLookup(List<String> names, ParamSource source) {
        /**
         * The value the tool's own binding sees: canonical name first, then aliases,
         * from the query string or the JSON body exactly as {@link AnnotationScanner} binds it.
         * Null when the request does not supply the parameter.
         */
        public String valueFrom(Map<String, String> query, Map<String, Object> body) {
            for (String name : names) {
                if (source == ParamSource.QUERY) {
                    String value = query.get(name);
                    if (value != null) return value;
                } else {
                    Object value = body.get(name);
                    if (value != null) return String.valueOf(value);
                }
            }
            return null;
        }
    }

    /** One parameter sent where the route does not read it. */
    public record MisplacedParam(String name, String sentIn, String expectedIn, String value) {}

    /**
     * A request that supplies a parameter in the query string or JSON body that the route reads
     * from the other place. Binding would ignore the value silently, and a Program selector would
     * then fall back to the current Program, so the request must be refused before it runs.
     */
    public record Misplacement(String route, List<MisplacedParam> params) {
        /** HTTP status of the refusal. */
        public int status() {
            return 400;
        }

        public String message() {
            StringBuilder sb = new StringBuilder("Request refused before any change: route ").append(route);
            for (MisplacedParam p : params) {
                sb.append(" reads '").append(p.name()).append("' from the ").append(p.expectedIn())
                    .append(", but it was sent in the ").append(p.sentIn())
                    .append(" (value '").append(p.value()).append("')")
                    .append(" and would be ignored")
                    .append(SELECTOR_NAMES.contains(p.name())
                        ? " (the route would act on the current Program instead of '" + p.value() + "')" : "")
                    .append(';');
            }
            sb.setLength(sb.length() - 1);
            return sb.append(". Nothing was executed. Send each parameter where the route's schema source says.")
                .toString();
        }

        /** The HTTP response body. */
        public Map<String, Object> toResult() {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("success", false);
            out.put("code", "param_in_wrong_source");
            out.put("mutation_applied", false);
            out.put("error", message());
            out.put("route", route);
            for (MisplacedParam p : params) {
                if (SELECTOR_NAMES.contains(p.name())) {
                    out.put("requested_program", p.value());
                    break;
                }
            }
            List<Map<String, Object>> list = new ArrayList<>();
            for (MisplacedParam p : params) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("name", p.name());
                m.put("sent_in", p.sentIn());
                m.put("expected_in", p.expectedIn());
                m.put("value", p.value());
                list.add(m);
            }
            out.put("misplaced_parameters", list);
            return out;
        }
    }

    /** Parameters that select the Program an edit lands on. */
    private static final Set<String> SELECTOR_NAMES = Set.of("program", "target", "source");

    /**
     * Scan the given service instances for {@link McpTool}-annotated methods.
     *
     * @param services service objects to scan (e.g., ListingService, FunctionService, ...)
     */
    public AnnotationScanner(Object... services) {
        this(null, services);
    }

    /**
     * Scan the given service instances for {@link McpTool}-annotated methods.
     *
     * @param programProvider provider for resolving programs (enables dry-run support)
     * @param services        service objects to scan
     */
    public AnnotationScanner(ProgramProvider programProvider, Object... services) {
        this.programProvider = programProvider;
        for (Object service : services) {
            scanService(service);
        }
        // Sort by path for deterministic ordering
        endpoints.sort(Comparator.comparing(EndpointDef::path));
        descriptors.sort(Comparator.comparing(ToolDescriptor::path));
    }

    /** Returns all discovered endpoints. */
    public List<EndpointDef> getEndpoints() {
        return Collections.unmodifiableList(endpoints);
    }

    /** The declared parameter {@code name} of the tool registered at {@code path}, or null. */
    public ParamLookup findParam(String path, String name) {
        Map<String, ParamLookup> params = paramLookups.get(path);
        return params == null ? null : params.get(name);
    }

    /**
     * Parameters of the tool registered at {@code path} that the request supplies in the wrong
     * place: a JSON body key for a parameter the tool reads from the query (this includes
     * {@code program}), a query key for a parameter it reads from the body, and a body
     * {@code dry_run} for a POST tool that has no declared {@code dry_run}. A value that is also
     * supplied identically where the tool reads it is harmless and not reported; null and blank
     * values count as absent.
     *
     * @return null when every supplied parameter is where the tool reads it
     */
    public Misplacement findMisplaced(String path, Map<String, String> query, Map<String, Object> body) {
        Map<String, ParamLookup> lookups = paramLookups.get(path);
        if (lookups == null) return null;
        List<MisplacedParam> found = new ArrayList<>();
        for (String declared : new TreeSet<>(lookups.keySet())) {
            ParamLookup lookup = lookups.get(declared);
            for (String name : lookup.names()) {
                if (lookup.source() == ParamSource.QUERY) {
                    String sent = present(body.get(name));
                    if (sent != null && !sent.equals(query.get(name))) {
                        found.add(new MisplacedParam(name, "JSON body", "query string", sent));
                    }
                } else {
                    String sent = present(query.get(name));
                    if (sent != null && !sent.equals(present(body.get(name)))) {
                        found.add(new MisplacedParam(name, "query string", "JSON body", sent));
                    }
                }
            }
        }
        if (postPaths.contains(path) && !lookups.containsKey("dry_run")
                && "true".equalsIgnoreCase(present(body.get("dry_run")))
                && !"true".equalsIgnoreCase(query.get("dry_run"))) {
            found.add(new MisplacedParam("dry_run", "JSON body", "query string", "true"));
        }
        return found.isEmpty() ? null : new Misplacement(path, found);
    }

    private static String present(Object value) {
        if (value == null) return null;
        String text = String.valueOf(value);
        return text.trim().isEmpty() ? null : text;
    }

    /** Returns all tool descriptors (for schema generation). */
    public List<ToolDescriptor> getDescriptors() {
        return Collections.unmodifiableList(descriptors);
    }

    /** Generate a JSON schema string describing all discovered tools. */
    public String generateSchema() {
        StringBuilder sb = new StringBuilder();
        sb.append("{\"tools\": [");
        for (int i = 0; i < descriptors.size(); i++) {
            if (i > 0) sb.append(", ");
            sb.append(descriptors.get(i).toJson());
        }
        sb.append("], \"count\": ").append(descriptors.size()).append("}");
        return sb.toString();
    }

    // ==================================================================
    // Scanning
    // ==================================================================

    private void scanService(Object service) {
        // Read @McpToolGroup for class-level category and description
        McpToolGroup groupAnn = service.getClass().getAnnotation(McpToolGroup.class);
        String groupCategory = groupAnn != null ? groupAnn.value()
            : service.getClass().getSimpleName().toLowerCase().replaceAll("service$", "");
        String groupDescription = groupAnn != null ? groupAnn.description() : "";

        for (Method method : service.getClass().getDeclaredMethods()) {
            McpTool tool = method.getAnnotation(McpTool.class);
            if (tool == null) continue;

            try {
                method.setAccessible(true);
                ParamBinding[] bindings = buildBindings(method);
                EndpointDef.EndpointHandler handler = createHandler(service, method, tool, bindings);
                endpoints.add(new EndpointDef(tool.path(), tool.method(), handler));
                Map<String, ParamLookup> lookups = new HashMap<>();
                for (ParamBinding binding : bindings) {
                    if (binding == null) continue;
                    List<String> names = new ArrayList<>();
                    names.add(binding.param.value());
                    names.addAll(Arrays.asList(binding.aliases));
                    lookups.put(binding.param.value(), new ParamLookup(names, binding.param.source()));
                }
                paramLookups.put(tool.path(), lookups);
                if ("POST".equalsIgnoreCase(tool.method())) postPaths.add(tool.path());
                // Use @McpTool.category if set, otherwise fall back to @McpToolGroup or class name
                String category = (tool.category() != null && !tool.category().isEmpty())
                    ? tool.category() : groupCategory;
                descriptors.add(buildDescriptor(tool, method, bindings, category, groupDescription));
                LOG.fine("Registered annotated endpoint: " + tool.method() + " " + tool.path());
            } catch (Exception e) {
                LOG.log(Level.WARNING, "Failed to register " + tool.path() + ": " + e.getMessage(), e);
            }
        }
    }

    private ParamBinding[] buildBindings(Method method) {
        Parameter[] params = method.getParameters();
        Annotation[][] paramAnnotations = method.getParameterAnnotations();
        ParamBinding[] bindings = new ParamBinding[params.length];

        for (int i = 0; i < params.length; i++) {
            Param param = findParamAnnotation(paramAnnotations[i]);
            if (param != null) {
                bindings[i] = new ParamBinding(param, params[i].getType());
            }
        }
        return bindings;
    }

    private static Param findParamAnnotation(Annotation[] annotations) {
        for (Annotation ann : annotations) {
            if (ann instanceof Param p) return p;
        }
        return null;
    }

    // ==================================================================
    // Handler creation
    // ==================================================================

    private EndpointDef.EndpointHandler createHandler(Object service, Method method,
            McpTool tool, ParamBinding[] bindings) {
        boolean isWrite = "POST".equalsIgnoreCase(tool.method());
        return (query, body) -> {
            try {
                // Backstop for front-ends that do not refuse earlier: a parameter sent where this
                // tool does not read it is never silently dropped (a Program selector would fall
                // back to the current Program).
                Misplacement misplaced = findMisplaced(tool.path(), query, body);
                if (misplaced != null) return Response.err(misplaced.message());

                Object[] args = new Object[bindings.length];
                for (int i = 0; i < bindings.length; i++) {
                    if (bindings[i] != null) {
                        args[i] = resolveParam(bindings[i], query, body);
                    }
                }

                // Dry-run support: wrap POST endpoints in a transaction that always rolls back
                if (isWrite && "true".equalsIgnoreCase(query.get("dry_run")) && programProvider != null) {
                    String requested = requestedProgram(tool.path(), query, body);
                    Program program;
                    if (requested != null) {
                        program = programProvider.getProgram(requested);
                        if (program == null) {
                            // Never run the tool for real because the dry-run Program is missing.
                            return Response.err("Program not found: " + requested
                                + ". Dry run refused; nothing was executed.");
                        }
                    } else {
                        program = programProvider.getCurrentProgram();
                    }
                    if (program != null) {
                        int tx = program.startTransaction("[DRY RUN] " + tool.path());
                        try {
                            Response result = (Response) method.invoke(service, args);
                            return wrapDryRunResponse(result);
                        } finally {
                            program.endTransaction(tx, false); // Always rollback
                        }
                    }
                }

                return (Response) method.invoke(service, args);
            } catch (InvocationTargetException e) {
                Throwable cause = e.getCause();
                String msg = cause != null ? cause.getMessage() : e.getMessage();
                LOG.log(Level.WARNING, "Error in " + tool.path() + ": " + msg, cause != null ? cause : e);
                String error = "Error in " + tool.path() + ": " + msg;
                return Response.causedByStaleObject(cause)
                    ? Response.readFailure(error, cause) : Response.err(error);
            } catch (Exception e) {
                LOG.log(Level.WARNING, "Invocation error for " + tool.path() + ": " + e.getMessage(), e);
                return Response.err("Error invoking " + tool.path() + ": " + e.getMessage());
            }
        };
    }

    /**
     * The non-blank value the tool's own {@code program} binding reads (its source and aliases),
     * or null when the tool declares no such parameter or the request leaves it empty.
     */
    public String requestedProgram(String path, Map<String, String> query, Map<String, Object> body) {
        ParamLookup lookup = findParam(path, "program");
        return lookup == null ? null : present(lookup.valueFrom(query, body));
    }

    /**
     * Wrap a response to indicate it was a dry-run (no changes were committed).
     */
    private static Response wrapDryRunResponse(Response response) {
        String json = response.toJson();
        if (json.startsWith("{")) {
            // Inject dry_run flag into the JSON object
            return Response.text("{\"dry_run\":true," + json.substring(1));
        }
        return Response.text("{\"dry_run\":true,\"result\":" + json + "}");
    }

    // ==================================================================
    // Parameter resolution
    // ==================================================================

    private static Object resolveParam(ParamBinding binding, Map<String, String> query,
            Map<String, Object> body) {
        if (binding.param.source() == ParamSource.QUERY) {
            return resolveQueryParam(binding, query);
        } else {
            return resolveBodyParam(binding, body);
        }
    }

    private static Object resolveQueryParam(ParamBinding binding, Map<String, String> query) {
        // Try canonical name first, then aliases
        String value = query.get(binding.param.value());
        if (value == null && binding.aliases != null) {
            for (String alias : binding.aliases) {
                value = query.get(alias);
                if (value != null) break;
            }
        }
        Class<?> type = binding.javaType;
        String def = binding.param.defaultValue();
        boolean hasDef = !NO_DEFAULT.equals(def);

        if (type == String.class) {
            if (value != null) return value;
            return hasDef ? (def.isEmpty() ? null : def) : null;

        } else if (type == int.class) {
            int defaultVal = hasDef ? parseIntSafe(def, 0) : 0;
            if (value == null || value.isEmpty()) return defaultVal;
            return parseIntSafe(value, defaultVal);

        } else if (type == Integer.class) {
            if (value == null || value.isEmpty()) {
                if (hasDef) {
                    try { return Integer.valueOf(def); }
                    catch (NumberFormatException e) { return null; }
                }
                return null;
            }
            try { return Integer.parseInt(value); } catch (NumberFormatException e) { return null; }

        } else if (type == boolean.class) {
            boolean defaultVal = hasDef && Boolean.parseBoolean(def);
            if (value == null || value.isEmpty()) return defaultVal;
            return "true".equalsIgnoreCase(value);

        } else if (type == Boolean.class) {
            if (value == null || value.isEmpty()) {
                return hasDef ? Boolean.valueOf(def) : null;
            }
            return Boolean.parseBoolean(value);

        } else if (type == double.class) {
            double defaultVal = hasDef ? parseDoubleSafe(def, 0.0) : 0.0;
            if (value == null || value.isEmpty()) return defaultVal;
            return parseDoubleSafe(value, defaultVal);

        } else if (type == long.class) {
            long defaultVal = hasDef ? parseLongSafe(def, 0L) : 0L;
            if (value == null || value.isEmpty()) return defaultVal;
            return parseLongSafe(value, defaultVal);
        }
        return value;
    }

    @SuppressWarnings("unchecked")
    private static Object resolveBodyParam(ParamBinding binding, Map<String, Object> body) {
        // Try canonical name first, then aliases
        Object raw = body.get(binding.param.value());
        if (raw == null && binding.aliases != null) {
            for (String alias : binding.aliases) {
                raw = body.get(alias);
                if (raw != null) break;
            }
        }
        Class<?> type = binding.javaType;
        String def = binding.param.defaultValue();
        boolean hasDef = !NO_DEFAULT.equals(def);

        // Special: fieldsJson conversion (serialize complex objects to JSON string)
        if (binding.param.fieldsJson()) {
            return convertFieldsJson(raw);
        }

        if (type == String.class) {
            if (raw != null) return String.valueOf(raw);
            return hasDef ? (def.isEmpty() ? null : def) : null;

        } else if (type == int.class) {
            int defaultVal = hasDef ? parseIntSafe(def, 0) : 0;
            return JsonHelper.getInt(raw, defaultVal);

        } else if (type == Integer.class) {
            if (raw == null) {
                if (hasDef) {
                    try { return Integer.valueOf(def); }
                    catch (NumberFormatException e) { return null; }
                }
                return null;
            }
            return JsonHelper.getInt(raw, 0);

        } else if (type == long.class) {
            long defaultVal = hasDef ? parseLongSafe(def, 0L) : 0L;
            if (raw == null) return defaultVal;
            if (raw instanceof Number n) return n.longValue();
            try { return Long.parseLong(String.valueOf(raw)); }
            catch (NumberFormatException e) { return defaultVal; }

        } else if (type == boolean.class) {
            boolean defaultVal = hasDef && Boolean.parseBoolean(def);
            if (raw == null) return defaultVal;
            if (raw instanceof Boolean b) return b;
            return "true".equalsIgnoreCase(String.valueOf(raw));

        } else if (type == Boolean.class) {
            if (raw == null) {
                return hasDef ? Boolean.valueOf(def) : null;
            }
            if (raw instanceof Boolean b) return b;
            return Boolean.parseBoolean(String.valueOf(raw));

        } else if (type == double.class) {
            double defaultVal = hasDef ? parseDoubleSafe(def, 0.0) : 0.0;
            if (raw == null) return defaultVal;
            if (raw instanceof Number n) return n.doubleValue();
            return parseDoubleSafe(String.valueOf(raw), defaultVal);

        } else if (type == Map.class) {
            return convertStringMap(body, binding.param.value());

        } else if (type == List.class) {
            return ServiceUtils.convertToMapList(raw);

        } else if (type == Object.class) {
            return raw;
        }
        return raw;
    }

    // ==================================================================
    // Type conversion helpers
    // ==================================================================

    private static String convertFieldsJson(Object obj) {
        if (obj == null) return null;
        if (obj instanceof String s) return s;
        if (obj instanceof List<?> list) return ServiceUtils.serializeListToJson(list);
        if (obj instanceof Map<?, ?>) return ServiceUtils.serializeMapToJson((Map<?, ?>) obj);
        return obj.toString();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, String> convertStringMap(Map<String, Object> body, String key) {
        Object obj = body.get(key);
        if (obj instanceof Map) return (Map<String, String>) obj;
        if (obj instanceof String s) {
            Map<String, String> result = new HashMap<>();
            Map<String, Object> parsed = JsonHelper.parseJson(s);
            parsed.forEach((k, v) -> result.put(k, v != null ? String.valueOf(v) : null));
            return result;
        }
        return new HashMap<>();
    }

    private static int parseIntSafe(String s, int def) {
        try { return Integer.parseInt(s); } catch (NumberFormatException e) { return def; }
    }

    private static long parseLongSafe(String s, long def) {
        try { return Long.parseLong(s); } catch (NumberFormatException e) { return def; }
    }

    private static double parseDoubleSafe(String s, double def) {
        try { return Double.parseDouble(s); } catch (NumberFormatException e) { return def; }
    }

    // ==================================================================
    // Schema generation
    // ==================================================================

    private ToolDescriptor buildDescriptor(McpTool tool, Method method, ParamBinding[] bindings,
            String category, String categoryDescription) {
        List<ParamDescriptor> params = new ArrayList<>();
        for (ParamBinding binding : bindings) {
            if (binding == null) continue;
            params.add(new ParamDescriptor(
                binding.param.value(),
                jsonType(binding.javaType, binding.param.fieldsJson()),
                binding.param.source().name().toLowerCase(),
                !NO_DEFAULT.equals(binding.param.defaultValue()),
                NO_DEFAULT.equals(binding.param.defaultValue()) ? null : binding.param.defaultValue(),
                binding.param.description(),
                binding.param.paramType()    // NEW
            ));
        }
        return new ToolDescriptor(tool.path(), tool.method(), tool.description(),
            category, categoryDescription, params);
    }

    private static String jsonType(Class<?> type, boolean fieldsJson) {
        if (type == String.class) return fieldsJson ? "json" : "string";
        if (type == int.class || type == Integer.class) return "integer";
        if (type == long.class || type == Long.class) return "integer";
        if (type == boolean.class || type == Boolean.class) return "boolean";
        if (type == double.class || type == Double.class) return "number";
        if (type == Map.class) return "object";
        if (type == List.class) return "array";
        if (type == Object.class) return "any";
        return "string";
    }

    // ==================================================================
    // Descriptor records
    // ==================================================================

    /** Describes an MCP tool for schema generation. */
    public record ToolDescriptor(String path, String method, String description,
            String category, String categoryDescription, List<ParamDescriptor> params) {

        /** Serialize to JSON. */
        public String toJson() {
            StringBuilder sb = new StringBuilder();
            sb.append("{\"path\": ").append(jsonStr(path));
            sb.append(", \"method\": ").append(jsonStr(method));
            if (description != null && !description.isEmpty()) {
                sb.append(", \"description\": ").append(jsonStr(description));
            }
            if (category != null && !category.isEmpty()) {
                sb.append(", \"category\": ").append(jsonStr(category));
            }
            if (categoryDescription != null && !categoryDescription.isEmpty()) {
                sb.append(", \"category_description\": ").append(jsonStr(categoryDescription));
            }
            sb.append(", \"params\": [");
            for (int i = 0; i < params.size(); i++) {
                if (i > 0) sb.append(", ");
                sb.append(params.get(i).toJson());
            }
            sb.append("]}");
            return sb.toString();
        }
    }

    /** Describes a tool parameter for schema generation. */
    public record ParamDescriptor(String name, String type, String source,
            boolean optional, String defaultValue, String description, String paramType) {

        /** Serialize to JSON. */
        public String toJson() {
            StringBuilder sb = new StringBuilder();
            sb.append("{\"name\": ").append(jsonStr(name));
            sb.append(", \"type\": ").append(jsonStr(type));
            sb.append(", \"source\": ").append(jsonStr(source));
            sb.append(", \"required\": ").append(!optional);
            if (defaultValue != null) {
                sb.append(", \"default\": ").append(jsonStr(defaultValue));
            }
            if (description != null && !description.isEmpty()) {
                sb.append(", \"description\": ").append(jsonStr(description));
            }
            if (paramType != null && !paramType.isEmpty()) {
                sb.append(", \"param_type\": ").append(jsonStr(paramType));
            }
            sb.append("}");
            return sb.toString();
        }
    }

    private static String jsonStr(String s) {
        if (s == null) return "null";
        return "\"" + ServiceUtils.escapeJson(s) + "\"";
    }

    // ==================================================================
    // Internal binding record
    // ==================================================================

    private record ParamBinding(Param param, Class<?> javaType, String[] aliases) {
        ParamBinding(Param param, Class<?> javaType) {
            this(param, javaType, param.aliases());
        }
    }
}
