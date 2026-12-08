"""Static MCP tools that are always available, plus startup auto-connect."""

import asyncio
import json
import os

from . import discovery
from . import dispatch
from . import registry
from . import state
from . import transport
from . import write_context
from . import write_plans
from .config import DEFAULT_TCP_URL, STATIC_TOOL_NAMES, logger
from .server import Context, mcp
from .validation import validate_server_url
from .write_plan_store import PlanError, exact_project_path


def _plan_result(call, *args) -> str:
    try:
        return json.dumps(call(*args))
    except Exception as exc:
        return json.dumps({"success": False, "error": write_context.safe_error(exc)})


@mcp.tool()
def save_write_plan(plan: dict) -> str:
    """Durably save research, evidence and coherent annotation groups without a lease.

    Supply owner, exact program_path, authoritative file_id, analyzed base_version,
    notes/evidence and batches [{id,operations:[{id,endpoint,arguments}]}].
    Updates require plan_id and expected_revision. No backend calls are made.
    """
    return _plan_result(write_plans.save_write_plan, plan)


@mcp.tool()
def get_write_plan(plan_id: str) -> str:
    """Read a durable proposal and its execution journal without a lease/backend."""
    return _plan_result(write_plans.get_write_plan, plan_id)


@mcp.tool()
async def apply_write_plan(plan_id: str, recover: bool = False) -> str:
    """Apply finite coherent groups, checkpoint each write, check in and release.

    Lease contention is retried briefly. On waiting_for_lease, retry the same
    plan ID later; no uncertain write needs review. Cancellation while waiting
    stops promptly, and a started group stops at a safe boundary.
    Uncertain writes never replay.
    recover=true explicitly continues reviewed, identified retained native work.
    """
    try:
        return json.dumps(await write_plans.apply_write_plan(plan_id, recover))
    except Exception as exc:
        return json.dumps({"success": False, "error": write_context.safe_error(exc)})


@mcp.tool()
def resolve_write_plan_step(
    plan_id: str, batch_id: str, step_id: str, disposition: str,
    evidence: dict, expected_revision: int,
) -> str:
    """Resolve uncertain native state only with explicit reviewed evidence.

    Steps: applied/not_applied. $checkout: acquired/not_acquired.
    $commit: committed/not_committed. $lease: released after an uncertain release.
    Evidence requires review and checkpoint_id; acquired needs checkout_id,
    committed needs version. No backend mutation.
    """
    return _plan_result(write_plans.resolve_write_plan_step, plan_id, batch_id,
                        step_id, disposition, evidence, expected_revision)


@mcp.tool()
def revise_write_plan_step(
    plan_id: str, batch_id: str, step_id: str, arguments: dict,
    evidence: dict, expected_revision: int,
) -> str:
    """Replace the arguments of the first step refused without any write.

    Only a step with state "rejected" (the backend positively reported
    mutation_applied=false), or one explicitly reviewed as not_applied, that is the
    first unfinished step of a retained group and has not been revised, qualifies. Endpoint, ids,
    program_path, file_id and base_version never change; the previous arguments,
    disposition and evidence stay in the step's "revisions" audit. Evidence needs review,
    checkpoint_id, checkout_id and version matching the journal. No lease and no write;
    continue with apply_write_plan(recover=true), which re-verifies checkout, version and checkpoint.
    """
    return _plan_result(write_plans.revise_write_plan_step, plan_id, batch_id,
                        step_id, arguments, evidence, expected_revision)


@mcp.tool()
def close_write_plan_batch(
    plan_id: str, batch_id: str, evidence: dict, expected_revision: int,
) -> str:
    """Close a retained group whose checkout the server no longer holds, with recorded evidence.

    For a group still listed "checked_out" after its checkout was undone or released elsewhere:
    resolve_write_plan_step refuses it (no uncertain checkout operation). The bridge re-reads the
    server now and closes only when the file identity matches, no server checkout has the group's
    checkout id and the file has no native work, recovery or busy state. Evidence needs review
    and the group's checkout_id. Read-only toward the backend: no lease, checkout, undo or write,
    and nothing is replayed. The group becomes "closed" (observed state and the unpublished steps
    kept under "closure") and the plan is never applied again; save a new plan for any remaining work.
    """
    return _plan_result(write_plans.close_write_plan_batch, plan_id, batch_id,
                        evidence, expected_revision)


@mcp.tool()
def checkout_program(path: str, write_token: str) -> str:
    """Take an exclusive native checkout of one exact project file under an active write batch.

    Wraps /server/version_control/checkout. Edits never check out implicitly: call this
    first with the write_token returned by begin_write_batch, then load the program and
    edit. Returns the native response plus checkout {path, file_id, checkout_id,
    local_version, server_version} when an exclusive checkout is confirmed.

    Refuses with code "orphaned_server_checkout" when the repository already holds a checkout of
    this file by this user and project that the local project does not record; release it with
    release_orphaned_checkout. A "repository_unreachable" reply means the outcome is unknown: refresh
    admission (SPA: ./tke ghidra-mcp access) and inspect get_program_version_control_status first;
    a checkout is never retried automatically.

    Args:
        path: Exact absolute project file path, e.g. "/Main/Delta".
        write_token: The active write-batch capability (never stored or echoed).
    """
    try:
        exact_project_path(path)
        # The native route reads a flat JSON body and splits it on commas.
        if any(char in path for char in ',"\\') or not isinstance(write_token, str) or not write_token:
            raise PlanError("path may not contain commas, quotes or backslashes, and write_token is required")
    except PlanError as exc:
        return json.dumps({"success": False, "error": str(exc)})
    with write_context.use_token(write_token):
        text = dispatch.dispatch_post("/server/version_control/checkout", {"path": path}, retries=1)
    text = text.replace(write_token, "[REDACTED]")
    try:
        data = json.loads(text)
    except (TypeError, ValueError):
        return text
    if isinstance(data, dict) and data.get("success") is True:
        identity = {"path": path, **{key: data.get(key) for key in (
            "file_id", "checkout_id", "local_version", "server_version")}}
        if (data.get("checked_out_exclusive") is not True or identity["file_id"] is None
                or identity["checkout_id"] is None):
            data.update(success=False, error="Checkout response did not confirm an exclusive, identified checkout",
                        checkout_identity_unconfirmed=True)
        else:
            data["checkout"] = identity
        return json.dumps(data)
    return text


@mcp.tool()
def release_orphaned_checkout(path: str, checkout_id: int, write_token: str) -> str:
    """Terminate a server checkout of this user and project that the local project does not record.

    Use it only after get_program_version_control_status (or a refused checkout_program) reported
    code "orphaned_server_checkout" with orphaned_checkout {checkout_id, version, project}: an
    interrupted checkout whose response never arrived, or a lost local checkout record. The file has
    no local checkout, so no local edit can be discarded. Wraps
    /server/version_control/release_orphaned_checkout under an active write batch. The server side
    refuses a checkout of another user or another project, a file that has a local checkout (use
    undo_checkout), and an unknown id; it verifies that the checkout is gone before reporting success.
    A "repository_unreachable" reply means the outcome is unknown: refresh admission to the server
    (SPA: ./tke ghidra-mcp access) and inspect the status before trying again; it is never retried here.

    Args:
        path: Exact absolute project file path, e.g. "/Main/Delta".
        checkout_id: The orphaned checkout's id, copied from the status reply.
        write_token: The active write-batch capability (never stored or echoed).
    """
    try:
        exact_project_path(path)
        if any(char in path for char in ',"\\') or not isinstance(write_token, str) or not write_token:
            raise PlanError("path may not contain commas, quotes or backslashes, and write_token is required")
        if isinstance(checkout_id, bool) or not isinstance(checkout_id, int) or checkout_id <= 0:
            raise PlanError("checkout_id must be the positive numeric id reported by the status")
    except PlanError as exc:
        return json.dumps({"success": False, "error": str(exc)})
    with write_context.use_token(write_token):
        text = dispatch.dispatch_post("/server/version_control/release_orphaned_checkout",
                                      {"path": path, "checkout_id": checkout_id}, retries=1)
    text = text.replace(write_token, "[REDACTED]")
    try:
        data = json.loads(text)
    except (TypeError, ValueError):
        return text
    if isinstance(data, dict) and data.get("success") is True:
        if data.get("released_checkout_id") != checkout_id:
            data.update(success=False, error="Release response did not confirm the requested checkout id",
                        release_unconfirmed=True)
        return json.dumps(data)
    return text


@mcp.tool()
def list_instances() -> str:
    """
    List known Ghidra instances from UDS discovery and the active TCP fallback.

    Returns JSON with each instance's project name, PID, open programs, and
    socket path or TCP URL. Also shows which instance is currently connected.
    """
    instances = discovery.discover_instances()
    tcp_instance = discovery.discover_active_tcp_instance()
    if tcp_instance:
        instances.append(tcp_instance)

    if not instances:
        return json.dumps(
            {"instances": [], "note": "No running Ghidra instances found."}
        )

    for inst in instances:
        if inst.get("transport") == "tcp":
            inst["connected"] = (
                state._transport_mode == "tcp" and inst.get("url") == state._active_tcp
            )
        else:
            # UDS-discovered instances may carry a TCP url too (Windows
            # enrichment) — either transport counts as connected.
            inst["connected"] = inst["socket"] == state._active_socket or (
                state._transport_mode == "tcp"
                and bool(inst.get("url"))
                and inst.get("url") == state._active_tcp
            )

    return json.dumps(
        {"instances": [_summarize_instance(i) for i in instances]}, indent=2
    )


# A project can hold hundreds of programs; only the open ones are actionable.
MAX_OPEN_PROGRAMS_LISTED = 25


def _summarize_instance(inst: dict) -> dict:
    """Drop an instance's full program roster, keeping a count and the open ones.

    /mcp/instance_info returns EVERY program in the project. Against a real
    project (626 programs, measured 2026-07-24) that made list_instances
    return ~90KB and blow past MCP result limits — the tool failed precisely
    when it was connected to something worth listing. Nothing downstream reads
    the roster: connect_instance matches on project name.

    Entries are dicts ({name, path, open}) from /mcp/instance_info, or bare
    strings from /list_open_programs — where being listed *is* being open.
    """
    programs = inst.get("programs")
    if not isinstance(programs, list):
        return inst

    summary = {k: v for k, v in inst.items() if k != "programs"}
    open_names = [
        (p.get("path") or p.get("name")) if isinstance(p, dict) else p
        for p in programs
        if not isinstance(p, dict) or p.get("open")
    ]
    summary["program_count"] = len(programs)
    summary["open_programs"] = open_names[:MAX_OPEN_PROGRAMS_LISTED]
    if len(open_names) > MAX_OPEN_PROGRAMS_LISTED:
        summary["open_programs_truncated"] = len(open_names) - MAX_OPEN_PROGRAMS_LISTED
    return summary


@mcp.tool()
async def connect_instance(project: str, ctx: Context | None = None) -> str:
    """
    Switch the MCP bridge to a different Ghidra instance by project name.

    IMPORTANT: Before calling this function only the static bridge tools are
    exposed (list_instances, connect_instance, tool-group management,
    debugger proxy). After a successful connect the bridge fetches the
    instance's /mcp/schema and registers Ghidra analysis tools dynamically.
    By default all tool groups are loaded on connect. When started with
    --lazy, only the default groups are loaded initially and clients may need
    to call load_tool_group() for additional categories. Clients that cache
    the initial tools/list and don't honor tools/list_changed must re-list
    tools after this call.

    Use list_instances() first to see available instances.

    Args:
        project: Project name (or substring) to connect to
    """
    instances = discovery.discover_instances()

    # Try UDS instances first
    match = None
    matched_tcp_url = None
    if instances:
        for inst in instances:
            if inst.get("project", "") == project:
                match = inst
                break
        if not match:
            for inst in instances:
                if project.lower() in inst.get("project", "").lower():
                    match = inst
                    break
        if match and not transport.uds_supported():
            # Windows CPython can't dial the socket it just matched; the
            # discovery enrichment recorded the instance's TCP url — route
            # the connection there instead of failing the UDS handshake.
            matched_tcp_url = match.get("url")
        elif match:
            transport.select_backend("uds", match["socket"])
            state._connected_project = match.get("project")

            try:
                count = registry._fetch_and_register_schema()
                total = len(state._full_schema)
                note = (
                    f"Loaded {count}/{total} tools (default groups). Use load_tool_group() for more."
                    if state._lazy_mode
                    else f"Loaded all {count} tools on connect."
                )
                await registry._notify_tools_changed(ctx)
                return json.dumps(
                    {
                        "connected": True,
                        "transport": "uds",
                        "project": state._connected_project,
                        "socket": match["socket"],
                        "pid": match.get("pid"),
                        "tools_registered": count,
                        "tools_total": total,
                        "loaded_groups": sorted(state._loaded_groups),
                        "note": note,
                    }
                )
            except Exception as e:
                return json.dumps(
                    {"error": f"Schema fetch failed: {e}", "socket": state._active_socket}
                )

    # Try TCP fallback. The behavior depends on what UDS discovery returned:
    #
    #   * If GHIDRA_MCP_URL is set, it always wins (explicit user override).
    #   * If a UDS instance matched but Python can't dial UDS (Windows), use
    #     the TCP url discovery recorded for that exact instance.
    #   * If UDS found one or more instances with project metadata and none
    #     matched the project, refuse to fall back to TCP -- that's how we
    #     previously silently connected to the wrong instance (Copilot #196
    #     review item).
    #   * If UDS found no usable project metadata, scan the TCP port range
    #     looking for a /mcp/instance_info that matches the project. Handles
    #     TCP-only and native Windows cases where AF_UNIX is unavailable.
    #   * If no scan match either, try the default port as a last resort.
    env_tcp = os.getenv("GHIDRA_MCP_URL")
    if env_tcp:
        tcp_url = env_tcp
    elif matched_tcp_url:
        tcp_url = matched_tcp_url
    elif match is None and instances and any(inst.get("project") for inst in instances):
        # UDS found instances but none matched the requested project. Don't
        # randomly pick another instance's tcp_port — that connects to the
        # wrong project. Return the "no match" error directly.
        available = [inst.get("project", "unknown") for inst in instances]
        return json.dumps(
            {
                "error": (
                    f"No instance matching '{project}' (UDS: {len(instances)} found, "
                    f"none matched). Refusing to use any instance's tcp_port — would "
                    f"connect to the wrong project. Use list_instances() to see what's "
                    f"available."
                ),
                "available": available,
            }
        )
    else:
        # No usable UDS project metadata. Scan the TCP port range to find one
        # matching the project. _scan_tcp_for_project returns the URL of the
        # first matching instance, or None if nothing matched.
        scanned = discovery._scan_tcp_for_project(project)
        tcp_url = scanned if scanned else DEFAULT_TCP_URL
    if not validate_server_url(tcp_url):
        return json.dumps(
            {
                "error": f"Refusing to connect to invalid TCP URL: {tcp_url}. Expected http://<127.0.0.1|localhost|::1>:<port> (http scheme and an explicit port are required)."
            }
        )
    try:
        transport.select_backend("tcp", tcp_url)
        state._connected_project = match.get("project") if match else None
        count = registry._fetch_and_register_schema()
        total = len(state._full_schema)
        note = (
            f"Loaded {count}/{total} tools (default groups). Use load_tool_group() for more."
            if state._lazy_mode
            else f"Loaded all {count} tools on connect."
        )
        await registry._notify_tools_changed(ctx)
        return json.dumps(
            {
                "connected": True,
                "transport": "tcp",
                "url": tcp_url,
                "tools_registered": count,
                "tools_total": total,
                "loaded_groups": sorted(state._loaded_groups),
                "note": note,
            }
        )
    except Exception as e:
        transport.select_backend("none")
        available = [inst.get("project", "unknown") for inst in instances]
        return json.dumps(
            {
                "error": f"No instance matching '{project}' (UDS: {len(instances)} found, TCP {tcp_url}: {e})",
                "available": available,
            }
        )


@mcp.tool()
def list_tool_groups() -> str:
    """
    List all available tool groups with their tool counts and loaded status.

    Returns each category with: tool count, loaded status, and tool names.
    Use load_tool_group(group) to load a group's tools.
    """
    if not state._full_schema:
        return json.dumps(
            {"error": "No instance connected. Use connect_instance() first."}
        )
    groups = registry._get_group_info()
    return json.dumps({"groups": groups, "total_tools": len(state._full_schema)}, indent=2)


@mcp.tool()
async def load_tool_group(group: str, ctx: Context | None = None) -> str:
    """
    Load all tools in a category. Accepts a category name or "all" to load everything.

    Use list_tool_groups() to see available categories.

    Args:
        group: Category name (e.g. "function", "datatype") or "all"
    """
    if not state._full_schema:
        return json.dumps(
            {"error": "No instance connected. Use connect_instance() first."}
        )

    if group == "all":
        # Load all unloaded groups
        all_groups = {td.get("category", "unknown") for td in state._full_schema}
        all_loaded: list[str] = []
        for g in sorted(all_groups):
            all_loaded.extend(registry._load_group(g))
        if all_loaded:
            await registry._notify_tools_changed(ctx)
        return json.dumps(
            {
                "loaded": "all",
                "new_tools": len(all_loaded),
                "new_tool_names": sorted(all_loaded),
                "total_loaded": len(state._dynamic_tool_names),
            }
        )

    loaded_names = registry._load_group(group)
    if not loaded_names:
        available = sorted({td.get("category", "unknown") for td in state._full_schema})
        if group in state._loaded_groups:
            # Already loaded — return the tool names so the agent knows what's callable
            already = sorted(
                td["name"] for td in state._full_schema if td.get("category") == group
            )
            return json.dumps(
                {
                    "message": f"Group '{group}' is already loaded.",
                    "tools": already,
                    "loaded_groups": sorted(state._loaded_groups),
                }
            )
        return json.dumps(
            {
                "error": f"No tools found for group '{group}'",
                "available_groups": available,
            }
        )

    await registry._notify_tools_changed(ctx)
    return json.dumps(
        {
            "loaded": group,
            "new_tools": len(loaded_names),
            "tools": sorted(loaded_names),
            "total_loaded": len(state._dynamic_tool_names),
            "loaded_groups": sorted(state._loaded_groups),
        }
    )


@mcp.tool()
async def unload_tool_group(group: str, ctx: Context | None = None) -> str:
    """
    Unload all tools in a category. Default groups are protected from unloading.

    Args:
        group: Category name to unload
    """
    if group in state._default_groups:
        return json.dumps(
            {
                "error": f"Cannot unload default group '{group}'",
                "default_groups": sorted(state._default_groups),
            }
        )

    removed = registry._unload_group(group)
    if removed == 0:
        return json.dumps(
            {"message": f"Group '{group}' is not loaded or has no tools."}
        )

    await registry._notify_tools_changed(ctx)
    return json.dumps(
        {
            "unloaded": group,
            "removed_tools": removed,
            "total_loaded": len(state._dynamic_tool_names),
            "loaded_groups": sorted(state._loaded_groups),
        }
    )


@mcp.tool()
async def check_tools(tools: str) -> str:
    """
    Check if specific tools are callable right now. Returns status for each tool:
    "callable", "not_loaded" (exists but group not loaded), or "not_found" (doesn't exist).

    Args:
        tools: Comma-separated tool names, e.g. "rename_or_label,batch_set_comments,analyze_function_completeness"
    """
    tool_names = [t.strip() for t in tools.split(",") if t.strip()]
    if not tool_names:
        return json.dumps({"error": "Provide comma-separated tool names"})

    # Build lookup of all known tools -> their group
    all_known: dict[str, str] = {}
    for td in state._full_schema:
        all_known[td["name"]] = td.get("category", "unknown")

    # With no schema fetched there is nothing to check a name against, and
    # every Ghidra tool would be reported "not_found" — indistinguishable from
    # a tool that genuinely doesn't exist. Say "unknown" and name the fix.
    schema_available = bool(all_known)

    # Check each tool
    results: dict[str, dict] = {}
    for name in tool_names:
        if name in STATIC_TOOL_NAMES:
            results[name] = {"status": "callable", "type": "static"}
        elif not schema_available:
            results[name] = {
                "status": "unknown",
                "reason": "no instance connected — tool schema not loaded",
                "fix": "connect_instance(project)",
            }
        elif name in state._dynamic_tool_names:
            results[name] = {
                "status": "callable",
                "group": all_known.get(name, "unknown"),
            }
        elif name in all_known:
            group = all_known[name]
            results[name] = {
                "status": "not_loaded",
                "group": group,
                "fix": f'load_tool_group("{group}")',
            }
        else:
            results[name] = {"status": "not_found"}

    callable_count = sum(1 for r in results.values() if r["status"] == "callable")
    return json.dumps(
        {
            "results": results,
            "summary": f"{callable_count}/{len(tool_names)} callable",
        }
    )


@mcp.tool()
async def search_tools(query: str, limit: int = 15) -> str:
    """
    Search the full Ghidra tool catalog by keyword — including tools whose group
    is not currently loaded. Use this to discover the right tool without paying
    the context cost of loading all groups (run the bridge with --lazy and search
    on demand). Matches against tool name, description, and category.

    Each result reports whether the tool is callable right now; if not, it
    includes the exact load_tool_group(...) call needed to make it callable.

    Args:
        query: Space-separated keywords, e.g. "rename function" or "xref struct".
        limit: Maximum number of results to return (default 15).
    """
    terms = [t.lower() for t in query.split() if t.strip()]
    if not terms:
        return json.dumps({"error": "Provide one or more search keywords"})

    scored: list[tuple[int, dict]] = []
    for td in state._full_schema:
        name = td.get("name", "")
        category = td.get("category", "unknown")
        desc = td.get("description", "") or ""
        haystack = f"{name} {category} {desc}".lower()
        score = 0
        for term in terms:
            if term in name.lower():
                score += 3  # name hits rank highest
            elif term in haystack:
                score += 1
        if score == 0:
            continue
        loaded = name in state._dynamic_tool_names or name in STATIC_TOOL_NAMES
        result = {
            "name": name,
            "group": category,
            "status": "callable" if loaded else "not_loaded",
            "description": desc[:160],
        }
        if not loaded:
            result["fix"] = f'load_tool_group("{category}")'
        scored.append((score, result))

    scored.sort(key=lambda x: x[0], reverse=True)
    matches = [r for _, r in scored[: max(1, limit)]]
    return json.dumps(
        {
            "query": query,
            "match_count": len(scored),
            "returned": len(matches),
            "matches": matches,
        }
    )


@mcp.tool()
async def import_file(
    file_path: str,
    project_folder: str = "/",
    language: str | None = None,
    compiler_spec: str | None = None,
    auto_analyze: bool = True,
    ctx: Context | None = None,
    write_token: str | None = None,
) -> str:
    """
    Import a binary file from disk into the current Ghidra project.

    Imports the file, opens it in the CodeBrowser, and optionally starts auto-analysis.
    When analysis is enabled, sends a log notification when analysis completes.

    For raw firmware binaries, specify language (e.g. "ARM:LE:32:Cortex") and
    optionally compiler_spec (e.g. "default"). Without language, Ghidra auto-detects
    the format (works for ELF, PE, Mach-O, etc.).

    Args:
        file_path: Absolute path to the binary file on disk
        project_folder: Destination folder in the Ghidra project (default: "/")
        language: Language ID for raw binaries (e.g. "ARM:LE:32:Cortex", "x86:LE:64:default")
        compiler_spec: Compiler spec ID (e.g. "default", "gcc"). Uses language default if omitted.
        auto_analyze: Start auto-analysis after import (default: true)
        write_token: Explicit write-batch capability for a lease-capable headless backend.
    """
    payload: dict = {
        "file_path": file_path,
        "project_folder": project_folder,
        "auto_analyze": auto_analyze,
    }
    if language:
        payload["language"] = language
    if compiler_spec:
        payload["compiler_spec"] = compiler_spec

    with write_context.use_token(write_token):
        result = dispatch.dispatch_post("/import_file", payload)

    # Parse result to check if analysis was started
    try:
        data = json.loads(result)
    except (json.JSONDecodeError, TypeError):
        return result

    if data.get("data", {}).get("analyzing") and ctx is not None:
        program_name = data["data"].get("name", "unknown")
        # Capture the session before the tool call returns
        session = ctx.request_context.session

        async def _poll_analysis():
            """Poll analysis_status until analysis completes, then send log notification."""
            await asyncio.sleep(5)  # Initial delay
            for _ in range(360):  # Up to 30 minutes
                try:
                    status_text = dispatch.dispatch_get(
                        "/analysis_status", {"program": program_name}
                    )
                    status = json.loads(status_text)
                    status_data = status.get("data", status)
                    if not status_data.get("analyzing", True):
                        fn_count = status_data.get("function_count", "?")
                        await session.send_log_message(
                            level="info",
                            data=f"Analysis complete for {program_name}: {fn_count} functions found",
                        )
                        return
                except Exception as e:
                    logger.debug(f"Analysis poll error for {program_name}: {e}")
                await asyncio.sleep(5)

        asyncio.create_task(_poll_analysis())

    return result


def _auto_connect():
    """Try to auto-connect to a single running instance on startup."""
    # Try UDS first
    instances = discovery.discover_instances()
    if len(instances) == 1:
        inst = instances[0]
        if transport.uds_supported():
            transport.select_backend("uds", inst["socket"])
            state._connected_project = inst.get("project")
            logger.info(f"Auto-connecting via UDS to {state._connected_project or 'unknown'}")
            try:
                count = registry._fetch_and_register_schema()
                logger.info(
                    f"Auto-registered {count} tools from {state._connected_project or 'unknown'}"
                )
                return
            except Exception as e:
                logger.warning(f"UDS auto-connect schema fetch failed: {e}")
                transport.select_backend("none")
        elif inst.get("url") and validate_server_url(inst["url"]):
            # Windows CPython can't dial the discovered socket; discovery
            # enriched it with the instance's TCP url — connect there.
            transport.select_backend("tcp", inst["url"])
            state._connected_project = inst.get("project")
            logger.info(
                f"Auto-connecting via TCP ({inst['url']}) to "
                f"{state._connected_project or 'unknown'} (UDS unavailable on this Python)"
            )
            try:
                count = registry._fetch_and_register_schema()
                logger.info(
                    f"Auto-registered {count} tools from {state._connected_project or 'unknown'}"
                )
                return
            except Exception as e:
                logger.warning(f"TCP auto-connect schema fetch failed: {e}")
                transport.select_backend("none")
    elif len(instances) > 1:
        names = ", ".join(
            i.get("project") or i.get("socket") or "?" for i in instances
        )
        logger.info(
            f"Multiple UDS instances found ({len(instances)}: {names}). "
            "Use connect_instance() to choose."
        )
        # Do NOT fall through to the TCP fallback — that would silently
        # connect to whichever Ghidra happened to bind 8089 (possibly a
        # third instance entirely) right after telling the user to choose.
        # Stay unconnected until connect_instance() is called explicitly,
        # matching connect_instance's own multi-instance refusal logic.
        return

    # Try TCP fallback
    tcp_url = os.getenv("GHIDRA_MCP_URL", DEFAULT_TCP_URL)
    if not validate_server_url(tcp_url):
        logger.warning(f"Refusing to auto-connect to non-local URL: {tcp_url}")
        return
    try:
        transport.select_backend("tcp", tcp_url)
        count = registry._fetch_and_register_schema()
        logger.info(f"Auto-connected via TCP to {tcp_url}, registered {count} tools")
    except Exception:
        transport.select_backend("none")
        if not instances:
            logger.info(
                "No Ghidra instances found. Tools will be registered on connect_instance()."
            )
