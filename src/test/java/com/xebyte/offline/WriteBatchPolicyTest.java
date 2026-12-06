package com.xebyte.offline;

import com.xebyte.headless.WriteBatchPolicy;
import junit.framework.TestCase;

/** Deliberate exceptions must not turn future or legacy routes into write bypasses. */
public class WriteBatchPolicyTest extends TestCase {
    public void testLegacyGetMutationsRequireLease() {
        for (String path : new String[] {
                "/save_program", "/save_all_programs", "/switch_program", "/open_program" }) {
            assertTrue(path, WriteBatchPolicy.requiresLease(path));
        }
    }

    public void testAllMutationContextsRequireLease() {
        for (String path : new String[] {
                "/rename_function", "/set_global", "/create_project", "/open_project",
                "/close_project", "/delete_project", "/close_program", "/load_program",
                "/import_file", "/import_program", "/export_program", "/archive_project",
                "/restore_project", "/run_ghidra_script", "/run_script_inline", "/exit_ghidra",
                "/server/connect", "/server/disconnect", "/server/authenticate",
                "/server/repository/create", "/server/admin/set_permissions",
                "/server/admin/terminate_checkout", "/server/admin/terminate_all_checkouts",
                "/server/version_control/checkout", "/server/version_control/checkin",
                "/server/version_control/undo_checkout", "/server/version_control/add",
                "/server/version_control/release_orphaned_checkout",
                "/move_file", "/move_folder", "/configure_analyzer", "/batch_set_variable_types",
                "/disassemble_bytes", "/run_analysis", "/reanalyze", "/archive_ingest_program",
                "/checkpoint_write_batch" }) {
            assertTrue(path, WriteBatchPolicy.requiresLease(path));
        }
    }

    public void testKnownReadsStayAvailableWithoutLease() {
        for (String path : new String[] {
                "/health", "/mcp/schema", "/check_connection", "/decompile_function",
                "/list_functions", "/get_project_info", "/get_program_version_control_status",
                "/read_memory", "/server/checkouts", "/server/repository/files",
                "/server/status", "/list_projects", "/audit_global" }) {
            assertFalse(path, WriteBatchPolicy.requiresLease(path));
        }
    }

    public void testReviewedPurePostReadsStayAvailableWithoutLease() {
        for (String path : new String[] {
                "/analyze_data_region", "/analyze_struct_field_usage", "/batch_analyze_completeness",
                "/detect_array_bounds", "/get_assembly_context", "/get_bulk_xrefs",
                "/get_field_access_context", "/suggest_field_names", "/emulate_function",
                "/emulate_hash_batch" }) {
            assertFalse(path, WriteBatchPolicy.requiresLease(path));
        }
    }

    public void testUnknownPathsFailClosedRegardlessOfReadLikeNameOrSuffix() {
        for (String path : new String[] {
                "/get_new_mutating_tool", "/new_tool", "/server/new_admin_tool",
                "/rename_function/get_write_batch_status", "/health/rename_function",
                "/save_program/get_version", "/begin_write_batch/other" }) {
            assertTrue(path, WriteBatchPolicy.requiresLease(path));
        }
    }

    public void testOnlyExactLeaseControlsBypassHeaderAdmission() {
        for (String path : new String[] {
                "/begin_write_batch", "/renew_write_batch", "/end_write_batch", "/get_write_batch_status" }) {
            assertFalse(path, WriteBatchPolicy.requiresLease(path));
        }
        assertTrue(WriteBatchPolicy.requiresLease("/begin_write_batch/"));
        assertTrue(WriteBatchPolicy.requiresLease("/renew_write_batch?write_token=anything"));
        assertTrue(WriteBatchPolicy.requiresLease("/end_write_batch_alias"));
    }

    public void testEditsToProgramContentNeedAnOwnedCheckout() {
        for (String path : new String[] {
                "/set_plate_comment", "/rename_function", "/create_struct", "/run_analysis", "/reanalyze",
                "/disassemble_bytes", "/configure_analyzer", "/batch_set_variable_types",
                "/set_program_option", "/set_image_base", "/create_memory_block",
                "/merge_program_documentation", "/apply_function_documentation",
                "/run_ghidra_script", "/run_script_inline",
                "/create_function", "/delete_function", "/repair_function_boundaries",
                // Unlisted and future routes fail closed.
                "/new_mutating_tool", "/server/new_admin_tool" }) {
            assertTrue(path, WriteBatchPolicy.requiresProgramCheckout(path));
        }
    }

    public void testCheckoutLeaseLifecycleAndPublicationRoutesStayReachable() {
        for (String path : new String[] {
                "/server/version_control/checkout", "/server/version_control/checkin",
                "/server/version_control/undo_checkout", "/server/version_control/add",
                "/server/version_control/release_orphaned_checkout",
                "/checkin_program", "/update_program", "/checkpoint_write_batch",
                "/save_program", "/save_all_programs", "/close_program", "/load_program",
                "/load_program_from_project", "/open_program", "/switch_program", "/import_file",
                "/import_program", "/export_program", "/archive_project", "/restore_project",
                "/open_project", "/create_project", "/close_project", "/server/connect" }) {
            assertFalse(path, WriteBatchPolicy.requiresProgramCheckout(path));
        }
    }

    public void testReadsAndLeaseControlsAreNeverCheckoutGuarded() {
        for (String path : new String[] {
                "/begin_write_batch", "/renew_write_batch", "/end_write_batch",
                "/get_write_batch_status", "/decompile_function", "/list_functions",
                "/get_plate_comment", "/get_xrefs_to", "/get_program_version_control_status" }) {
            assertFalse(path, WriteBatchPolicy.requiresProgramCheckout(path));
        }
    }

    public void testEveryCheckoutExemptionIsLeasedSoItStaysAuditable() {
        // An exemption only exists for routes that already need a lease.
        for (String path : new String[] {"/server/version_control/checkout", "/checkpoint_write_batch",
                "/server/version_control/release_orphaned_checkout"}) {
            assertTrue(path, WriteBatchPolicy.requiresLease(path));
        }
    }

    public void testMergeNamesItsTargetAndHasNoCurrentProgramFallback() {
        assertEquals("target", WriteBatchPolicy.targetParameter("/merge_program_documentation"));
        assertFalse(WriteBatchPolicy.fallsBackToCurrentProgram("/merge_program_documentation"));
        assertEquals("program", WriteBatchPolicy.targetParameter("/rename_function"));
        assertTrue(WriteBatchPolicy.fallsBackToCurrentProgram("/rename_function"));
    }
}
