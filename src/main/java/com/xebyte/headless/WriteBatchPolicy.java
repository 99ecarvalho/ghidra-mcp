package com.xebyte.headless;

import java.util.Map;
import java.util.Set;

/** Reviewed registered routes, never the caller's HTTP method or URI suffix. */
public final class WriteBatchPolicy {
    private WriteBatchPolicy() {}

    private static final Set<String> CONTROLS = Set.of(
        "/begin_write_batch", "/renew_write_batch", "/end_write_batch", "/get_write_batch_status");

    // These routes may release the last consumer of a dirty domain object.
    private static final Set<String> CHECKPOINT_BEFORE_LIFECYCLE = Set.of(
        "/close_program", "/close_project", "/open_project", "/create_project",
        "/open_program", "/load_program", "/load_program_from_project",
        "/import_file", "/import_program");

    // Explicit inventory: adding a new GET does not silently make it read-only.
    // In particular save_program, save_all_programs, switch_program and open_program
    // are legacy GET mutations and deliberately absent.
    private static final Set<String> READ_ONLY = Set.of(
        "/analysis_status", "/analyze_api_call_chains", "/analyze_call_graph",
        "/analyze_control_flow", "/analyze_dataflow", "/analyze_for_documentation",
        "/analyze_function_complete", "/analyze_function_completeness", "/analyze_global_completeness",
        "/audit_global", "/audit_globals_in_function", "/batch_decompile",
        "/batch_string_anchor_report", "/bulk_fuzzy_match", "/can_rename_at_address",
        "/check_connection", "/compare_programs_documentation", "/convert_number",
        "/decompile_function", "/detect_crypto_constants", "/detect_malware_behaviors",
        "/diff_functions", "/disassemble_function", "/extract_iocs_with_context",
        "/debugger/dynamic_to_static", "/debugger/launch_offers", "/debugger/list_breakpoints",
        "/debugger/modules", "/debugger/read_memory", "/debugger/registers", "/debugger/stack_trace",
        "/debugger/static_to_dynamic", "/debugger/status", "/debugger/traces",
        "/find_anti_analysis_techniques", "/find_code_gaps", "/find_dead_code",
        "/find_next_undefined_function", "/find_similar_functions", "/find_similar_functions_fuzzy",
        "/find_undocumented_by_string", "/force_decompile", "/get_address_spaces",
        "/get_bulk_function_hashes", "/get_comment", "/get_current_address",
        "/get_current_function", "/get_current_program_info", "/get_current_selection",
        "/get_data_type_size", "/get_entry_points", "/get_enum_values",
        "/get_external_location", "/get_full_call_graph", "/get_function_by_address",
        "/get_function_call_graph", "/get_function_callees", "/get_function_callers",
        "/get_function_count", "/get_function_documentation", "/get_function_hash",
        "/get_function_jump_targets", "/get_function_labels", "/get_function_pcode",
        "/get_function_signature", "/get_function_tags", "/get_function_variables",
        "/get_function_xrefs", "/get_language_metadata", "/get_metadata",
        "/get_plate_comment", "/get_program_options", "/get_program_version_control_status",
        "/get_project_info", "/get_property", "/get_struct_layout", "/get_type_size",
        "/get_valid_data_types", "/get_version", "/get_xrefs_from", "/get_xrefs_to",
        "/health", "/inspect_memory_content", "/list_analyzers", "/list_bookmarks",
        "/list_calling_conventions", "/list_class_members", "/list_classes",
        "/list_data_items", "/list_data_items_by_xrefs", "/list_data_type_categories",
        "/list_data_types", "/list_exports", "/list_external_locations", "/list_function_tags",
        "/list_functions", "/list_functions_enhanced", "/list_globals", "/list_imports",
        "/list_methods", "/list_namespaces", "/list_open_programs", "/list_option_groups",
        "/list_project_files", "/list_projects", "/list_properties", "/list_property_maps",
        "/list_scripts", "/list_segments", "/list_strings", "/mcp/health", "/mcp/schema",
        "/project/info", "/read_memory", "/search_byte_patterns", "/search_data_types",
        "/search_functions", "/search_functions_by_tag", "/search_functions_enhanced",
        "/search_instructions", "/search_strings", "/server/admin/users", "/server/checkouts",
        "/server/repositories", "/server/repository/file", "/server/repository/files",
        "/server/status", "/server/version_history", "/tool/running_tools",
        "/validate_data_type", "/validate_data_type_exists", "/validate_function_prototype",
        // Reviewed POSTs: inspect existing data or isolated emulator memory only.
        // disassemble_bytes is NOT here: it creates program instructions.
        "/analyze_data_region", "/analyze_struct_field_usage", "/batch_analyze_completeness",
        "/detect_array_bounds", "/get_assembly_context", "/get_bulk_xrefs",
        "/get_field_access_context", "/suggest_field_names", "/emulate_function", "/emulate_hash_batch");

    // Leased routes that never edit an existing Program's contents: lease and checkpoint controls,
    // lifecycle, import/export, version control itself (checkout must be reachable without one),
    // project/server administration and debugger control. A leased route NOT listed here is assumed
    // to edit the Program it selects (or the current one) and needs an owned exclusive checkout when
    // that Program is versioned in a server-bound project. New routes therefore fail closed.
    private static final Set<String> CHECKOUT_EXEMPT = Set.of(
        "/checkpoint_write_batch",
        "/close_program", "/close_project", "/open_project", "/create_project",
        "/open_program", "/load_program", "/load_program_from_project",
        "/import_file", "/import_program", "/export_program", "/switch_program",
        "/save_program", "/save_all_programs", "/archive_project", "/restore_project",
        "/archive_ingest_function", "/archive_ingest_program",
        "/server/version_control/add", "/server/version_control/checkin",
        "/server/version_control/checkout", "/server/version_control/undo_checkout",
        "/server/version_control/release_orphaned_checkout",
        "/checkin_program", "/update_program",
        "/create_folder", "/delete_file", "/delete_project", "/move_file", "/move_folder",
        "/exit_ghidra", "/prompt_policy",
        "/server/connect", "/server/disconnect", "/server/authenticate", "/server/repository/create",
        "/server/admin/set_permissions", "/server/admin/terminate_checkout",
        "/server/admin/terminate_all_checkouts",
        "/debugger/launch", "/debugger/interrupt", "/debugger/resume", "/debugger/step_into",
        "/debugger/step_over", "/debugger/step_out", "/debugger/set_breakpoint",
        "/debugger/remove_breakpoint");

    // Arbitrary scripts can open and edit any project file, so no single target can be checked.
    private static final Set<String> GENERIC_SCRIPTS = Set.of("/run_ghidra_script", "/run_script_inline");

    // Routes whose edited Program is not named by "program".
    private static final Map<String, String> TARGET_PARAMETER = Map.of(
        "/merge_program_documentation", "target");

    public static boolean requiresLease(String registeredPath) {
        return !CONTROLS.contains(registeredPath) && !READ_ONLY.contains(registeredPath);
    }

    /** Leased routes that edit Program contents: an owned exclusive checkout is needed first. */
    public static boolean requiresProgramCheckout(String registeredPath) {
        return requiresLease(registeredPath) && !CHECKOUT_EXEMPT.contains(registeredPath);
    }

    public static boolean isGenericScript(String registeredPath) {
        return GENERIC_SCRIPTS.contains(registeredPath);
    }

    /** Name of the parameter that selects the edited Program. */
    public static String targetParameter(String registeredPath) {
        return TARGET_PARAMETER.getOrDefault(registeredPath, "program");
    }

    /** Whether an absent target selects the current Program (every route except the explicit-target ones). */
    public static boolean fallsBackToCurrentProgram(String registeredPath) {
        return !TARGET_PARAMETER.containsKey(registeredPath);
    }

    public static boolean requiresLifecycleCheckpoint(String registeredPath) {
        return CHECKPOINT_BEFORE_LIFECYCLE.contains(registeredPath);
    }
}
