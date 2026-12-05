"""Pinned, non-retrying backend calls for finite write-plan executions."""

import json

from . import dispatch, state, transport, write_context
from .config import AUTH_TOKEN
from .write_plan_store import PlanError

# Explicitly reviewed annotation/name/type writes only. No project lifecycle,
# filesystem, scripts, emulation, arbitrary property maps or cross-program copy.
ALLOWED_OPERATIONS = frozenset("""
rename_function rename_function_by_address rename_data rename_global_variable
rename_label rename_or_label rename_variable rename_variables set_variables
set_comment set_plate_comment set_decompiler_comment set_disassembly_comment
batch_set_comments clear_function_comments set_function_prototype
set_function_this_type set_parameter_type set_local_variable_type
set_decompiler_variable_type set_global create_label batch_create_labels
create_struct create_enum create_union create_typedef clone_data_type
create_array_type create_pointer_type create_function_signature apply_data_type
modify_struct_field modify_struct_field_type embed_struct_field resize_struct
set_struct_alignment
create_function delete_function repair_function_boundaries
recreate_struct resolve_duplicate_type add_struct_field remove_struct_field
rename_data_type create_data_type_category move_data_type_to_category
""".split())


class BackendError(PlanError):
    def __init__(self, message, response=None):
        super().__init__(message)
        self.response = response or {}


class StepRejected(BackendError):
    """The backend positively reported that the operation changed nothing."""


_STRICT_MODES = frozenset({"enforce", "warn", "off"})
_UNCERTAIN_FLAGS = ("mutation_may_have_applied", "mutation_uncertain", "mutation_possible")


def known_no_write(response):
    """True only for an explicit top-level ``mutation_applied: false`` refusal.

    A generic error, lost response, nested entry flag or any residual
    possibility of a write is NOT a known no-write and stays uncertain.
    """
    return (isinstance(response, dict)
            and response.get("mutation_applied") is False
            and response.get("success") is not True
            and not any(response.get(flag) for flag in _UNCERTAIN_FLAGS)
            and response.get("code") != "mutation_applied_checkpoint_failed")


def safe_result(value):
    """Persist useful outcomes, stripping capabilities even from nested errors."""
    if isinstance(value, dict):
        return {key: safe_result(item) for key, item in value.items() if not any(
            word in key.lower() for word in ("token", "password", "authorization", "credential", "secret")
        )}
    if isinstance(value, list):
        return [safe_result(item) for item in value]
    if isinstance(value, str):
        for secret in (write_context.current_token(), AUTH_TOKEN):
            if secret:
                value = value.replace(secret, "[REDACTED]")
    return value


class PinnedBackend:
    def __init__(self):
        with state._ghidra_lock:
            mode = state._transport_mode
            target = state._active_socket if mode == "uds" else state._active_tcp
        if mode not in ("uds", "tcp") or not target:
            raise PlanError("Connect to a headless backend before applying a plan")
        self.target = [mode, target]
        # Do not consult mutable registry/transport capability caches thereafter.
        schema = self.request("GET", "/mcp/schema")
        self.tools = {tool["path"]: tool for tool in schema.get("tools", [])}
        required = {"/begin_write_batch", "/checkpoint_write_batch", "/get_program_version_control_status", "/checkin_program"}
        if not required.issubset(self.tools):
            raise PlanError("Backend lacks durable write-plan/lease capabilities")

    def request(self, method, endpoint, arguments=None, query=None):
        mode, target = self.target
        send = transport.uds_request if mode == "uds" else transport.tcp_request
        try:
            text, status = send(target, method, endpoint, params=query,
                                json_data=arguments if method == "POST" else None,
                                timeout=dispatch.get_timeout(endpoint, arguments))
            result = json.loads(text)
        except Exception as exc:
            raise BackendError("Backend response is uncertain: " + str(safe_result(str(exc)))) from exc
        if not isinstance(result, dict):
            raise BackendError("Backend returned a non-object response; write outcome is uncertain")
        if status >= 400 or result.get("success") is False or result.get("error"):
            raise BackendError("Backend refused or could not confirm " + endpoint, result)
        return result

    def validate_operation(self, op, path):
        endpoint = "/" + op["endpoint"].lstrip("/")
        if endpoint[1:] not in ALLOWED_OPERATIONS or endpoint not in self.tools:
            raise PlanError("Operation is not an allowed same-program annotation/type/name write: " + endpoint)
        tool = self.tools[endpoint]
        if tool.get("method", "GET").upper() != "POST":
            raise PlanError("Allowed operations must be schema-declared POST writes")
        params = {param["name"]: param for param in tool.get("params", [])}
        if "program" not in params:
            raise PlanError("Operation cannot explicitly select the exact target program")
        args = dict(op["arguments"])
        if args.get("program") not in (None, "", path):
            raise PlanError(
                "Operation program selector " + json.dumps(args["program"]) + " does not match the plan's exact "
                "program_path " + json.dumps(path) + "; omit 'program' (it is derived from program_path) "
                "or pass exactly " + json.dumps(path) + ". Cross-program and bare-name selectors are rejected")
        if "strict_mode" in args and args["strict_mode"] not in _STRICT_MODES:
            raise PlanError("strict_mode is a per-step naming override: use 'enforce', 'warn' or 'off'")
        args["program"] = path
        if set(args) - params.keys():
            raise PlanError("Unknown operation arguments for " + endpoint)
        for name, param in params.items():
            if param.get("required") and name not in args and param.get("default") is None:
                raise PlanError("Missing required argument: " + name)
            if str(param.get("source", "query")).lower() not in ("query", "body"):
                raise PlanError("Unsupported schema parameter routing")
        body, query = {}, {}
        for name, value in args.items():
            param = params[name]
            if str(param.get("source", "query")).lower() == "body":
                body[name] = value
            else:
                # JSON-valued query arguments follow the bridge registry routing.
                query[name] = json.dumps(value) if isinstance(value, (dict, list)) else value
        return endpoint, dispatch._normalize_post_payload(endpoint, body), query

    def operation(self, prepared):
        endpoint, body, query = prepared
        try:
            result = self.request("POST", endpoint, body, query)
        except BackendError as exc:
            if known_no_write(exc.response):
                raise StepRejected("Operation was refused without any write: " + endpoint, exc.response) from exc
            raise
        if _partial_failure(result):
            raise BackendError("Operation contains failed/partial entries; review before publication", result)
        if result.get("success") is not True and result.get("status") != "success":
            raise BackendError("Operation did not confirm success; write outcome is uncertain", result)
        return result

    def status(self, path):
        return self.request("GET", "/get_program_version_control_status", query={"path": path})

    def checkpoint(self):
        result = self.request("POST", "/checkpoint_write_batch", {})
        if result.get("deferred") or not isinstance(result.get("latest_by_program"), dict):
            raise BackendError("Checkpoint is not yet durable", result)
        return result


def _partial_failure(value):
    if isinstance(value, list):
        return any(_partial_failure(item) for item in value)
    if not isinstance(value, dict):
        return False
    if value.get("success") is False or value.get("error"):
        return True
    if str(value.get("status", "")).lower() in ("failed", "error", "partial", "failure"):
        return True
    if any(value.get(key) for key in ("errors", "failed", "failed_count", "error_count",
                                      "variables_failed", "labels_failed")):
        return True
    return any(_partial_failure(item) for item in value.values())
