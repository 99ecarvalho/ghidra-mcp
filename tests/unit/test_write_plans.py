"""Durable research and finite write lifecycles against deterministic HTTP fakes."""

import asyncio
import copy
import json
import os
from pathlib import Path
import sqlite3
import threading

import pytest

from bridge_mcp_ghidra import state, static_tools, transport, write_context, write_plans
from bridge_mcp_ghidra.write_plan_store import PlanError, PlanStore


TARGET = "http://127.0.0.1:48123"


def proposal(groups=1):
    return {
        "owner": "reviewed-analysis", "program_path": "/Delta", "file_id": "file-delta",
        "base_version": 7, "notes": "Preserve the research across process restarts",
        "evidence": {"address": "00401000", "reason": "Observed caller semantics"},
        "batches": [{"id": "group-" + str(group), "operations": [
            {"id": "step-" + str(step), "endpoint": "/rename_function_by_address",
             "arguments": {"address": "0040100" + str(step), "new_name": "ReadPacket" + str(step)}}
            for step in range(2)]} for group in range(groups)],
    }


class FakeHTTP:
    """Models lease ownership, native checkouts, automatic saves and publication."""

    def __init__(self):
        self.calls = []
        self.version = 7
        self.file_id = "file-delta"
        self.checkout = None
        self.modified = False
        self.dirty = False
        self.active = False
        self.token = "ephemeral-do-not-persist"
        self.checkpoint_id = None
        self.writes = 0
        self.commits = 0
        self.on_write = None
        self.on_checkout = None
        self.fail_operation_response = False
        self.fail_checkpoint = False
        self.fail_commit_response = False
        self.partial_response = False
        self.yield_requested = False
        self.clock = 0
        self.on_begin = None
        self.reject_names = set()
        self.write_bodies = []
        self.foreign_checkout = None

    def status(self):
        return {"success": True, "file_id": self.file_id, "local_version": self.version,
                "server_version": self.version, "checked_out": self.checkout is not None,
                "checked_out_exclusive": self.checkout is not None, "checkout_id": self.checkout,
                "dirty": self.dirty, "modified_since_checkout": self.modified,
                "busy": False, "recovery_available": False,
                "checkouts": [{"checkout_id": self.checkout, "owner": "reviewer", "local": True}]
                if self.checkout is not None else [] if self.foreign_checkout is None else
                [{"checkout_id": self.foreign_checkout, "owner": "someone-else", "local": False}]}

    def schema(self):
        tools = [{"path": path, "method": "POST", "params": []} for path in (
            "/begin_write_batch", "/checkpoint_write_batch", "/checkin_program")]
        tools += [{"path": "/get_program_version_control_status", "method": "GET", "params": []}]
        tools += [{"path": "/rename_function_by_address", "method": "POST", "params": [
            {"name": "program", "source": "query", "type": "string"},
            {"name": "address", "source": "body", "required": True},
            {"name": "new_name", "source": "body", "required": True},
            {"name": "strict_mode", "source": "body", "type": "string"}]}]
        tools += [{"path": "/repair_function_boundaries", "method": "POST", "params": [
            {"name": "program", "source": "query", "type": "string"},
            {"name": "changes", "source": "body", "type": "string", "required": True}]}]
        return {"tools": tools}

    def __call__(self, target, method, endpoint, params=None, json_data=None, timeout=30):
        assert target == TARGET, "An in-flight plan followed mutable connect_instance state"
        self.calls.append((method, endpoint, copy.deepcopy(params), copy.deepcopy(json_data), write_context.current_token()))
        if endpoint == "/mcp/schema":
            result = self.schema()
        elif endpoint == "/get_program_version_control_status":
            assert params == {"path": "/Delta"}
            result = self.status()
        elif endpoint == "/begin_write_batch":
            if self.on_begin:
                self.on_begin()
            if self.active:
                return json.dumps({"success": False, "code": "write_batch_busy"}), 423
            assert write_context.current_token() is None
            self.active = True
            result = {"success": True, "write_token": self.token}
        else:
            if not self.active or write_context.current_token() != self.token:
                return json.dumps({"success": False, "code": "write_batch_invalid"}), 423
            if endpoint == "/server/version_control/checkout":
                assert self.checkout is None
                self.checkout = 123
                if self.on_checkout:
                    self.on_checkout()
                result = self.status()
            elif endpoint == "/server/version_control/undo_checkout":
                assert not self.modified and not self.dirty
                assert json_data == {"path": "/Delta", "keep": False}
                self.checkout = None
                result = self.status()
            elif endpoint == "/load_program_from_project":
                assert json_data == {"path": "/Delta"}
                result = {"success": True, "program": "Delta"}
            elif endpoint in ("/rename_function_by_address", "/repair_function_boundaries"):
                assert params == {"program": "Delta"}
                assert "program" not in json_data
                assert self.checkout == 123
                self.write_bodies.append(copy.deepcopy(json_data))
                if (endpoint == "/rename_function_by_address" and json_data["new_name"] in self.reject_names
                        and json_data.get("strict_mode") != "warn"):
                    return json.dumps({"success": False, "mutation_applied": False,
                                       "error": "Naming convention rejected " + json_data["new_name"]}), 400
                self.writes += 1
                self.modified = True
                # A protected mutation saves automatically before its response.
                self.checkpoint_id = "cp-" + str(self.writes)
                if self.on_write:
                    self.on_write()
                if self.fail_operation_response:
                    self.fail_operation_response = False
                    raise ConnectionError("Lost response containing " + self.token)
                result = {"success": True, "address": json_data.get("address")}
                if self.partial_response:
                    result["results"] = [{"success": False, "error": "partial entry"}]
            elif endpoint == "/checkpoint_write_batch":
                if self.fail_checkpoint and self.writes:
                    self.fail_checkpoint = False
                    return json.dumps({"success": False, "code": "checkpoint_failed"}), 500
                result = {"success": True, "deferred": False, "checkpoint_id": self.checkpoint_id,
                          "latest_by_program": {"/Delta": self.checkpoint_id}, "programs": []}
            elif endpoint == "/checkin_program":
                assert json_data["keep_checked_out"] is False
                assert self.checkout == 123
                self.version += 1
                self.commits += 1
                self.checkout = None
                self.modified = False
                if self.fail_commit_response:
                    self.fail_commit_response = False
                    raise ConnectionError("Lost commit response")
                result = self.status()
            elif endpoint == "/get_write_batch_status":
                result = {"success": True, "yield_requested": self.yield_requested}
            elif endpoint == "/end_write_batch":
                assert json_data == {"write_token": self.token}
                self.active = False
                result = {"success": True, "yield_requested": self.yield_requested}
            else:
                raise AssertionError("Unexpected endpoint " + endpoint)
        return json.dumps(result), 200

    def endpoints(self):
        return [call[1] for call in self.calls]


@pytest.fixture
def environment(tmp_path, monkeypatch):
    monkeypatch.setenv("GHIDRA_MCP_WRITE_PLAN_DB", str(tmp_path / "private" / "plans.sqlite3"))
    monkeypatch.setattr(state, "_transport_mode", "tcp")
    monkeypatch.setattr(state, "_active_tcp", TARGET)
    monkeypatch.setattr(state, "_active_socket", None)
    fake = FakeHTTP()
    monkeypatch.setattr(transport, "tcp_request", fake)
    return fake


def apply(plan_id, recover=False):
    return write_plans._apply(plan_id, recover, threading.Event())


def save(groups=1):
    return write_plans.save_write_plan(proposal(groups))["plan_id"]


def test_research_survives_restart_without_any_backend_or_lease(environment):
    plan_id = save()
    assert environment.calls == []
    loaded = PlanStore().get(plan_id)
    assert loaded["plan"]["notes"] == proposal()["notes"]
    assert loaded["plan"]["evidence"] == proposal()["evidence"]
    assert json.loads(static_tools.get_write_plan(plan_id))["success"]
    assert environment.calls == []
    path = Path(os.environ["GHIDRA_MCP_WRITE_PLAN_DB"])
    if os.name != "nt":
        assert path.stat().st_mode & 0o777 == 0o600
        assert path.parent.stat().st_mode & 0o777 == 0o700
    with sqlite3.connect(path) as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    with PlanStore().connection() as conn:
        assert conn.execute("PRAGMA synchronous").fetchone()[0] == 2


def test_save_revision_conflict_preserves_notes(environment):
    doc = write_plans.save_write_plan(proposal())
    update = {**proposal(), "plan_id": doc["plan_id"], "expected_revision": doc["revision"], "notes": "Reviewed again"}
    saved = write_plans.save_write_plan(update)
    assert saved["revision"] == 2
    with pytest.raises(PlanError, match="Revision conflict"):
        write_plans.save_write_plan(update)
    assert PlanStore().get(doc["plan_id"])["plan"]["notes"] == "Reviewed again"
    assert not environment.calls


def test_coherent_group_checkpoints_and_commits_once_idempotently(environment):
    plan_id = save()
    result = apply(plan_id)
    assert result["success"]
    assert environment.writes == 2 and environment.commits == 1
    assert environment.checkout is None and not environment.active
    assert result["journal"]["expected_version"] == 8
    assert all(s["state"] == "checkpointed" for s in result["journal"]["batches"]["group-0"]["steps"].values())
    assert environment.token not in json.dumps(result)
    assert write_context.current_token() is None
    count = len(environment.calls)
    assert apply(plan_id)["success"]
    assert len(environment.calls) == count
    assert "/renew_write_batch" not in environment.endpoints()


def test_unchanged_groups_release_checkout_without_creating_versions(environment):
    environment.on_write = lambda: setattr(environment, "modified", False)
    plan_id = save(2)
    result = apply(plan_id)
    assert result["success"], result
    assert environment.version == 7 and environment.commits == 0
    assert environment.checkout is None and not environment.active
    assert all(batch["commit_outcome"]["status"] == "unchanged"
               for batch in result["journal"]["batches"].values())
    assert apply(plan_id)["code"] == "completed"


@pytest.mark.parametrize("field,value", [("version", 8), ("file_id", "other-file")])
def test_stale_identity_or_version_refuses_before_lease(environment, field, value):
    plan_id = save()
    setattr(environment, field, value)
    result = apply(plan_id)
    assert not result["success"]
    assert environment.writes == 0
    assert "/begin_write_batch" not in environment.endpoints()
    assert result["plan"]["notes"] == proposal()["notes"]


def test_conflict_after_checkout_releases_only_new_clean_checkout(environment):
    plan_id = save()
    environment.on_checkout = lambda: setattr(environment, "version", 8)
    assert not apply(plan_id)["success"]
    assert environment.writes == 0 and environment.checkout is None
    assert "/server/version_control/undo_checkout" in environment.endpoints()
    assert not environment.active


def test_existing_native_work_is_neither_published_nor_discarded(environment):
    environment.checkout = 999
    environment.modified = True
    result = apply(save(), recover=True)
    assert not result["success"] and environment.checkout == 999
    assert environment.commits == 0 and environment.writes == 0
    assert not environment.active


@pytest.mark.parametrize("change", ["endpoint", "program", "unknown"])
def test_unsafe_operation_is_rejected_before_lease(environment, change):
    plan = proposal()
    op = plan["batches"][0]["operations"][0]
    if change == "endpoint":
        op["endpoint"] = "/run_script_inline"
    elif change == "program":
        op["arguments"]["program"] = "/Other"
    else:
        op["arguments"]["arbitrary"] = "unrouted"
    result = apply(write_plans.save_write_plan(plan)["plan_id"])
    assert not result["success"] and environment.writes == 0
    assert "/begin_write_batch" not in environment.endpoints()


def test_connect_instance_cannot_redirect_captured_target(environment, monkeypatch):
    environment.on_write = lambda: monkeypatch.setattr(state, "_active_tcp", "http://127.0.0.1:48124")
    assert apply(save())["success"]
    assert environment.commits == 1


def test_actual_long_progress_has_no_absolute_cutoff_or_idle_renewer(environment):
    def work():
        environment.clock += 1900
        assert environment.active
    environment.on_write = work
    assert apply(save())["success"]
    assert environment.clock == 3800
    assert "/renew_write_batch" not in environment.endpoints()
    assert not environment.active


def test_uncertain_response_never_replays_across_restart_then_explicit_resolution(environment):
    plan_id = save()
    environment.fail_operation_response = True
    result = apply(plan_id)
    assert not result["success"] and environment.writes == 1
    assert result["journal"]["batches"]["group-0"]["steps"]["step-0"]["state"] == "started"
    assert environment.token not in json.dumps(result)
    assert not environment.active and environment.checkout == 123
    assert not apply(plan_id, recover=True)["success"]
    assert environment.writes == 1 and environment.commits == 0
    doc = PlanStore().get(plan_id)
    write_plans.resolve_write_plan_step(plan_id, "group-0", "step-0", "applied", {
        "review": "Observed renamed function and the durable automatic checkpoint",
        "checkpoint_id": environment.checkpoint_id}, doc["revision"])
    assert apply(plan_id, recover=True)["success"]
    assert environment.writes == 2 and environment.commits == 1


def test_checkpoint_failure_is_not_replayed_or_published(environment):
    plan_id = save()
    environment.fail_checkpoint = True
    result = apply(plan_id)
    step = result["journal"]["batches"]["group-0"]["steps"]["step-0"]
    assert step["state"] == "applied"
    assert environment.commits == 0 and environment.writes == 1
    assert not apply(plan_id, recover=True)["success"]
    assert environment.writes == 1
    doc = PlanStore().get(plan_id)
    write_plans.resolve_write_plan_step(plan_id, "group-0", "step-0", "applied", {
        "review": "Reviewed saved work after checkpoint response failure",
        "checkpoint_id": environment.checkpoint_id}, doc["revision"])
    assert apply(plan_id, recover=True)["success"]
    assert environment.writes == 2


def test_intervening_unpublished_checkpoint_requires_review(environment):
    plan_id = save(2)
    environment.yield_requested = True
    first = apply(plan_id)
    assert first["code"] == "yielded"
    environment.yield_requested = False
    environment.checkpoint_id = "someone-elses-unpublished-work"
    second = apply(plan_id)
    assert not second["success"] and environment.writes == 2
    assert environment.commits == 1 and environment.checkout is None


def test_yield_releases_group_and_does_not_reacquire_ahead_of_waiter(environment):
    plan_id = save(2)
    environment.yield_requested = True
    result = apply(plan_id)
    assert result["code"] == "yielded"
    assert environment.writes == 2 and environment.commits == 1
    assert environment.endpoints().count("/begin_write_batch") == 1
    assert environment.checkout is None and not environment.active
    environment.yield_requested = False
    assert apply(plan_id)["success"]
    assert environment.writes == 4 and environment.commits == 2


def test_lost_checkin_response_requires_review_and_never_republishes(environment):
    plan_id = save()
    environment.fail_commit_response = True
    result = apply(plan_id)
    assert not result["success"] and environment.commits == 1
    assert result["journal"]["batches"]["group-0"]["state"] == "commit_started"
    assert not apply(plan_id, recover=True)["success"]
    assert environment.commits == 1
    doc = PlanStore().get(plan_id)
    write_plans.resolve_write_plan_step(plan_id, "group-0", "$commit", "committed", {
        "review": "Verified central repository version and released native checkout",
        "version": 8, "checkpoint_id": environment.checkpoint_id}, doc["revision"])
    assert apply(plan_id)["success"]
    assert environment.commits == 1


def test_partial_operation_outcome_is_never_published(environment):
    environment.partial_response = True
    assert not apply(save())["success"]
    assert environment.writes == 1 and environment.commits == 0
    assert environment.checkout == 123 and not environment.active


def test_valid_json_without_result_marker_is_not_replayed(environment, monkeypatch):
    def no_ack(target, method, endpoint, **kwargs):
        text, status = environment(target, method, endpoint, **kwargs)
        return ('{"message":"success"}', status) if endpoint == "/rename_function_by_address" else (text, status)

    monkeypatch.setattr(transport, "tcp_request", no_ack)
    plan_id = save()
    for recover in (False, True):
        result = apply(plan_id, recover=recover)
        assert result["code"] == "needs_review", result
        assert result["journal"]["batches"]["group-0"]["steps"]["step-0"]["state"] == "started"
    assert environment.writes == 1 and environment.commits == 0
    assert environment.checkout == 123 and not environment.active


def test_old_backend_capability_fails_closed_without_mid_group_reacquire(environment):
    def restart():
        environment.token = "replacement-process-token"
    environment.on_write = restart
    assert not apply(save())["success"]
    assert environment.endpoints().count("/begin_write_batch") == 1
    assert environment.writes == 1 and environment.commits == 0


def test_cancelled_mcp_call_joins_current_atomic_group_and_stops(environment):
    entered, finish = threading.Event(), threading.Event()
    first = True
    def block():
        nonlocal first
        if first:
            first = False
            entered.set()
            assert finish.wait(5)
    environment.on_write = block
    plan_id = save(2)
    async def scenario():
        task = asyncio.create_task(write_plans.apply_write_plan(plan_id))
        assert await asyncio.to_thread(entered.wait, 5)
        task.cancel()
        await asyncio.sleep(0)
        assert not task.done()
        finish.set()
        with pytest.raises(asyncio.CancelledError):
            await task
    asyncio.run(scenario())
    assert environment.writes == 2 and environment.commits == 1
    assert environment.checkout is None and not environment.active
    assert PlanStore().get(plan_id)["journal"]["state"] == "cancelled"


def test_restarted_bridge_skips_confirmed_checkpointed_step(environment):
    plan_id = save()
    store = PlanStore()
    doc = store.get(plan_id)
    doc["journal"] = {"state": "applying", "target": ["tcp", TARGET],
        "checkpoint_observed": True, "checkpoint_id": "cp-1", "batches": {
            "group-0": {"state": "checked_out", "checkout_id": 123,
                        "steps": {"step-0": {"state": "checkpointed", "checkpoint_id": "cp-1"},
                                  "step-1": {"state": "pending"}}}}}
    store.record(doc)
    environment.checkout = 123
    environment.modified = True
    environment.writes = 1
    environment.checkpoint_id = "cp-1"
    assert apply(plan_id, recover=True)["success"]
    assert environment.writes == 2 and environment.commits == 1


def test_same_plan_concurrent_apply_is_rejected_without_backend(environment):
    plan_id = save()
    store = PlanStore()
    with store.execution(plan_id):
        with pytest.raises(PlanError, match="another caller"):
            apply(plan_id)
    assert not environment.calls


def test_revision_and_explicit_review_are_required_to_resolve(environment):
    plan_id = save()
    environment.fail_operation_response = True
    doc = apply(plan_id)
    with pytest.raises(PlanError, match="reviewed evidence"):
        write_plans.resolve_write_plan_step(plan_id, "group-0", "step-0", "applied", {}, doc["revision"])
    with pytest.raises(PlanError, match="Revision conflict"):
        write_plans.resolve_write_plan_step(plan_id, "group-0", "step-0", "applied", {
            "review": "Reviewed", "checkpoint_id": environment.checkpoint_id}, 0)
    with pytest.raises(PlanError, match="checkpoint_id"):
        write_plans.resolve_write_plan_step(plan_id, "group-0", "step-0", "applied", {
            "review": "Reviewed"}, doc["revision"])
    assert PlanStore().get(plan_id)["journal"]["batches"]["group-0"]["steps"]["step-0"]["state"] == "started"


def test_credentials_are_rejected_before_storage(environment):
    plan = proposal()
    plan["batches"][0]["operations"][0]["arguments"]["write_token"] = environment.token
    with pytest.raises(PlanError, match="Credentials"):
        write_plans.save_write_plan(plan)
    assert not environment.calls


def test_default_database_is_outside_project(monkeypatch, tmp_path):
    from bridge_mcp_ghidra.write_plan_store import database_path
    monkeypatch.delenv("GHIDRA_MCP_WRITE_PLAN_DB", raising=False)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    assert database_path() == tmp_path / "state" / "ghidra-mcp" / "write-plans.sqlite3"


def test_contended_plan_returns_waiting_and_resumes_same_plan(environment, monkeypatch):
    monkeypatch.setattr(write_plans, "_LEASE_RETRY_SECONDS", 0)
    environment.active = True
    plan_id = save()
    result = apply(plan_id)
    assert result["code"] == "waiting_for_lease"
    assert result["journal"]["lease_code"] == "write_batch_busy"
    assert result["journal"]["batches"]["group-0"]["state"] == "pending"
    assert environment.writes == 0 and environment.commits == 0
    assert environment.endpoints().count("/begin_write_batch") == 8
    assert "/end_write_batch" not in environment.endpoints()
    environment.active = False
    result = apply(plan_id)
    assert result["code"] == "completed" and "lease_code" not in result["journal"]
    assert environment.writes == 2 and environment.commits == 1


def test_short_contention_retries_even_while_another_plan_has_a_checkout(environment, monkeypatch):
    monkeypatch.setattr(write_plans, "_LEASE_RETRY_SECONDS", 0)
    environment.active = True
    environment.checkout = 999
    environment.modified = True

    def finish_other_plan():
        if environment.endpoints().count("/begin_write_batch") == 3:
            environment.active = environment.modified = False
            environment.checkout = None

    environment.on_begin = finish_other_plan
    assert apply(save())["code"] == "completed"
    assert environment.endpoints().count("/begin_write_batch") == 3
    assert environment.commits == 1


def test_contended_plan_rechecks_version_after_acquiring_lease(environment, monkeypatch):
    monkeypatch.setattr(write_plans, "_LEASE_RETRY_SECONDS", 0)
    environment.active = True

    def publish_other_plan():
        if environment.endpoints().count("/begin_write_batch") == 2:
            environment.version += 1
            environment.active = False

    environment.on_begin = publish_other_plan
    result = apply(save())
    assert result["code"] == "needs_review" and "version conflict" in result["journal"]["error"]
    assert "/server/version_control/checkout" not in environment.endpoints()
    assert not environment.active


def test_uncertain_admission_is_not_retried(environment):
    def lose_reply():
        environment.active = True
        raise ConnectionError("Lost lease response")

    environment.on_begin = lose_reply
    assert apply(save())["code"] == "needs_review"
    assert environment.endpoints().count("/begin_write_batch") == 1
    assert "/server/version_control/checkout" not in environment.endpoints()


@pytest.mark.parametrize("granted", [False, True])
def test_cancelled_admission_never_starts_group(environment, granted):
    cancelled = threading.Event()
    environment.active = not granted
    environment.on_begin = cancelled.set
    result = write_plans._apply(save(), False, cancelled)
    assert result["code"] == "cancelled"
    assert environment.endpoints().count("/begin_write_batch") == 1
    assert "/server/version_control/checkout" not in environment.endpoints()
    assert ("/end_write_batch" in environment.endpoints()) == granted
    assert environment.active is not granted


def test_cancel_before_first_group_acquires_nothing(environment):
    plan_id = save()
    cancelled = threading.Event()
    cancelled.set()
    result = write_plans._apply(plan_id, False, cancelled)
    assert result["code"] == "cancelled" and not environment.calls


def test_resumed_plan_refuses_changed_backend_target(environment, monkeypatch):
    plan_id = save(2)
    environment.yield_requested = True
    assert apply(plan_id)["code"] == "yielded"
    before = len(environment.calls)
    replacement = "http://127.0.0.1:48124"
    monkeypatch.setattr(state, "_active_tcp", replacement)
    def different_backend(target, method, endpoint, **kwargs):
        assert target == replacement
        assert endpoint == "/mcp/schema"
        assert write_context.current_token() is None
        return json.dumps(environment.schema()), 200
    monkeypatch.setattr(transport, "tcp_request", different_backend)
    result = apply(plan_id)
    assert not result["success"] and "target changed" in result["journal"]["error"]
    assert len(environment.calls) == before and environment.writes == 2


def test_explicit_not_applied_requires_reviewed_rollback_before_retry(environment):
    plan_id = save()
    environment.fail_operation_response = True
    result = apply(plan_id)
    # Model an operator-reviewed rollback of the uncertain write, not a guess by
    # the controller. The caller also supplies the resulting durable checkpoint.
    environment.writes = 0
    environment.modified = False
    environment.checkpoint_id = "reviewed-rollback"
    write_plans.resolve_write_plan_step(plan_id, "group-0", "step-0", "not_applied", {
        "review": "Verified rollback and original function name",
        "checkpoint_id": environment.checkpoint_id}, result["revision"])
    assert apply(plan_id, recover=True)["success"]
    assert environment.writes == 2 and environment.commits == 1


@pytest.mark.parametrize("diagnostic", [
    {"mutation_applied": True, "code": "mutation_applied_checkpoint_failed"},
    {"code": "mutation_applied_checkpoint_failed"},
])
def test_auto_checkpoint_failure_confirms_applied_without_replay(environment, monkeypatch, diagnostic):
    original = environment.__call__
    def checkpoint_failure(target, method, endpoint, **kwargs):
        response = original(target, method, endpoint, **kwargs)
        if endpoint == "/rename_function_by_address":
            return json.dumps({"success": False, **diagnostic}), 500
        return response
    monkeypatch.setattr(transport, "tcp_request", checkpoint_failure)
    result = apply(save())
    step = result["journal"]["batches"]["group-0"]["steps"]["step-0"]
    assert step["state"] == "applied"
    assert environment.writes == 1 and environment.commits == 0
    assert not environment.active


def test_failed_operation_with_possible_mutation_stays_uncertain(environment, monkeypatch):
    original = environment.__call__
    def partial_failure(target, method, endpoint, **kwargs):
        response = original(target, method, endpoint, **kwargs)
        if endpoint == "/rename_function_by_address":
            return json.dumps({"success": False, "mutation_applied": False,
                               "mutation_may_have_applied": True}), 500
        return response
    monkeypatch.setattr(transport, "tcp_request", partial_failure)
    result = apply(save())
    step = result["journal"]["batches"]["group-0"]["steps"]["step-0"]
    assert step["state"] == "started" and environment.commits == 0


def test_uncertain_lease_release_cannot_silently_start_next_group(environment, monkeypatch):
    original = environment.__call__
    def lose_release(target, method, endpoint, **kwargs):
        response = original(target, method, endpoint, **kwargs)
        if endpoint == "/end_write_batch":
            raise ConnectionError("Release response lost")
        return response
    monkeypatch.setattr(transport, "tcp_request", lose_release)
    plan_id = save(2)
    result = apply(plan_id)
    assert not result["success"] and environment.commits == 1
    assert environment.endpoints().count("/begin_write_batch") == 1
    assert not apply(plan_id)["success"]
    assert environment.endpoints().count("/begin_write_batch") == 1
    doc = PlanStore().get(plan_id)
    write_plans.resolve_write_plan_step(plan_id, "group-0", "$lease", "released", {
        "review": "Verified idle lease after lost release response",
        "checkpoint_id": environment.checkpoint_id}, doc["revision"])
    monkeypatch.setattr(transport, "tcp_request", environment)
    assert apply(plan_id)["success"]
    assert environment.commits == 2


def test_research_notes_can_update_without_rewriting_started_execution(environment):
    plan_id = save()
    assert apply(plan_id)["success"]
    doc = PlanStore().get(plan_id)
    update = {**doc["plan"], "plan_id": plan_id, "expected_revision": doc["revision"],
              "notes": "Additional reviewed evidence after publication"}
    revised = write_plans.save_write_plan(update)
    assert revised["journal"] == doc["journal"]
    update["expected_revision"] = revised["revision"]
    update["batches"][0]["operations"][0]["arguments"]["new_name"] = "DifferentIntent"
    with pytest.raises(PlanError, match="immutable"):
        write_plans.save_write_plan(update)


def rejected_plan(**kwargs):
    plan = proposal()
    plan["batches"][0]["operations"][1]["arguments"]["new_name"] = "bad_name"
    return write_plans.save_write_plan(plan)["plan_id"]


def reject_second_step(environment):
    environment.reject_names = {"bad_name"}
    plan_id = rejected_plan()
    result = apply(plan_id)
    return plan_id, result


def review(environment, doc, **overrides):
    evidence = {"review": "Reviewed the naming refusal and the retained native state",
                "checkpoint_id": environment.checkpoint_id, "checkout_id": environment.checkout,
                "version": environment.version}
    return {**evidence, **overrides}


def revise(plan_id, doc, arguments, evidence, step="step-1"):
    return write_plans.revise_write_plan_step(plan_id, "group-0", step, arguments, evidence, doc["revision"])


def test_new_function_boundary_writes_are_allowlisted_and_routed_by_canonical_path(environment):
    from bridge_mcp_ghidra.write_plan_backend import ALLOWED_OPERATIONS
    assert {"create_function", "delete_function", "repair_function_boundaries"} <= ALLOWED_OPERATIONS
    plan = proposal()
    changes = [{"entry": "00401000", "expected_ranges": [], "ranges": [{"start": "00401000", "end": "0040100f"}],
                "name": "Created"}]
    plan["batches"][0]["operations"] = [
        {"id": "repair", "endpoint": "/repair_function_boundaries", "arguments": {"changes": changes}}]
    assert apply(write_plans.save_write_plan(plan)["plan_id"])["success"]
    assert environment.write_bodies == [{"changes": changes}]


@pytest.mark.parametrize("selector,ok", [(None, True), ("", True), ("/Delta", True),
                                         ("/Other", False), ("Delta", False)])
def test_program_selector_is_canonical_path_or_diagnosed(environment, selector, ok):
    plan = proposal()
    if selector is not None:
        plan["batches"][0]["operations"][0]["arguments"]["program"] = selector
    result = apply(write_plans.save_write_plan(plan)["plan_id"])
    assert result["success"] is ok
    if not ok:
        error = result["journal"]["error"]
        assert '"/Delta"' in error and "omit 'program'" in error
        assert "/begin_write_batch" not in environment.endpoints() and environment.writes == 0


def test_strict_mode_is_per_step_and_only_known_values(environment):
    plan = proposal()
    plan["batches"][0]["operations"][0]["arguments"]["strict_mode"] = "warn"
    assert apply(write_plans.save_write_plan(plan)["plan_id"])["success"]
    assert [body.get("strict_mode") for body in environment.write_bodies] == ["warn", None]
    plan["batches"][0]["operations"][1]["arguments"]["strict_mode"] = "loose"
    result = apply(write_plans.save_write_plan(plan)["plan_id"])
    assert "strict_mode" in result["journal"]["error"] and len(environment.write_bodies) == 2


def test_known_no_write_refusal_is_recorded_once_and_prefix_is_retained(environment):
    plan_id, result = reject_second_step(environment)
    assert result["code"] == "step_rejected" and not result["success"]
    steps = result["journal"]["batches"]["group-0"]["steps"]
    assert steps["step-0"]["state"] == "checkpointed" and steps["step-1"]["state"] == "rejected"
    assert steps["step-1"]["outcome"]["mutation_applied"] is False
    assert result["journal"]["rejected_step"] == {"batch_id": "group-0", "step_id": "step-1"}
    assert environment.writes == 1 and environment.commits == 0
    assert environment.checkout == 123 and not environment.active
    assert len(environment.write_bodies) == 2
    for recover in (False, True):
        again = apply(plan_id, recover=recover)
        assert again["code"] == "step_rejected"
    assert len(environment.write_bodies) == 2 and environment.commits == 0
    assert environment.token not in json.dumps(result)


@pytest.mark.parametrize("response", [
    {"success": False, "error": "generic failure"},
    {"success": False, "mutation_applied": False, "mutation_may_have_applied": True},
    {"success": False, "mutation_applied": None, "error": "unknown"},
    {"success": False, "results": [{"mutation_applied": False}]},
])
def test_only_positive_mutation_applied_false_is_a_rejection(environment, monkeypatch, response):
    original = environment.__call__
    def refuse(target, method, endpoint, **kwargs):
        text, status = original(target, method, endpoint, **kwargs)
        return (json.dumps(response), 500) if endpoint == "/rename_function_by_address" else (text, status)
    monkeypatch.setattr(transport, "tcp_request", refuse)
    plan_id = save()
    result = apply(plan_id)
    assert result["code"] == "needs_review"
    assert result["journal"]["batches"]["group-0"]["steps"]["step-0"]["state"] == "started"
    doc = PlanStore().get(plan_id)
    monkeypatch.setattr(transport, "tcp_request", original)
    with pytest.raises(PlanError, match="rejected, or reviewed not_applied"):
        revise(plan_id, doc, {"address": "00401000", "new_name": "Other"}, review(environment, doc), step="step-0")


def test_rejected_step_is_revised_exactly_once_and_continues_without_replay(environment):
    plan_id, result = reject_second_step(environment)
    doc = PlanStore().get(plan_id)
    arguments = {"address": "00401001", "new_name": "bad_name", "strict_mode": "warn"}
    revised = revise(plan_id, doc, arguments, review(environment, doc))
    step = revised["journal"]["batches"]["group-0"]["steps"]["step-1"]
    assert revised["revision"] == doc["revision"] + 1 and step["state"] == "pending"
    assert step["revisions"] == [{
        "sequence": 1, "previous_arguments": {"address": "00401001", "new_name": "bad_name"},
        "disposition": "rejected", "evidence": review(environment, doc),
        "previous_outcome": result["journal"]["batches"]["group-0"]["steps"]["step-1"]["outcome"],
        "plan_revision": doc["revision"]}]
    assert revised["plan"]["batches"][0]["operations"][1]["arguments"] == arguments
    assert revised["plan"]["batches"][0]["operations"][1]["endpoint"] == "/rename_function_by_address"
    # The revision grants no permission by itself: a new apply needs explicit recovery.
    assert apply(plan_id)["code"] == "needs_review" and environment.writes == 1
    final = apply(plan_id, recover=True)
    assert final["success"], final
    assert environment.writes == 2 and environment.commits == 1
    assert [b["new_name"] for b in environment.write_bodies] == ["ReadPacket0", "bad_name", "bad_name"]
    with pytest.raises(PlanError, match="rejected, or reviewed not_applied"):
        revise(plan_id, PlanStore().get(plan_id), arguments, review(environment, doc))


def test_revision_is_a_cas_and_requires_exact_reviewed_state(environment):
    plan_id, _ = reject_second_step(environment)
    doc = PlanStore().get(plan_id)
    good = {"address": "00401001", "new_name": "Fixed"}
    with pytest.raises(PlanError, match="Revision conflict"):
        write_plans.revise_write_plan_step(plan_id, "group-0", "step-1", good, review(environment, doc), doc["revision"] - 1)
    for overrides, message in [({"checkout_id": 999}, "checkout_id"), ({"version": 8}, "version"),
                               ({"checkpoint_id": "someone-else"}, "checkpoint_id"), ({"review": " "}, "reviewed evidence")]:
        with pytest.raises(PlanError, match=message):
            revise(plan_id, doc, good, review(environment, doc, **overrides))
    evidence = review(environment, doc)
    del evidence["checkout_id"]
    with pytest.raises(PlanError, match="checkout_id"):
        revise(plan_id, doc, good, evidence)
    with pytest.raises(PlanError, match="Credentials"):
        revise(plan_id, doc, {**good, "write_token": "x"}, review(environment, doc))
    with pytest.raises(PlanError, match="Unknown operation arguments"):
        revise(plan_id, doc, {**good, "surprise": 1}, review(environment, doc))
    with pytest.raises(PlanError, match="rejected, or reviewed not_applied"):
        revise(plan_id, doc, good, review(environment, doc), step="step-0")
    assert PlanStore().get(plan_id) == doc


def test_revised_plan_refuses_changed_checkout_version_or_intervening_checkpoint(environment):
    for change in ("checkout", "version", "checkpoint"):
        environment.__init__()
        plan_id, _ = reject_second_step(environment)
        doc = PlanStore().get(plan_id)
        revise(plan_id, doc, {"address": "00401001", "new_name": "Fixed"}, review(environment, doc))
        writes = environment.writes
        if change == "checkout":
            environment.checkout = 777
        elif change == "version":
            environment.version = 8
        else:
            environment.checkpoint_id = "someone-elses-unpublished-work"
        result = apply(plan_id, recover=True)
        assert result["code"] == "needs_review", change
        assert environment.writes == writes and environment.commits == 0 and not environment.active
        assert result["journal"]["batches"]["group-0"]["steps"]["step-1"]["state"] == "pending"


def test_reviewed_not_applied_step_can_be_revised_once_but_never_earlier_steps(environment):
    plan_id = save()
    environment.fail_operation_response = True
    result = apply(plan_id)
    environment.writes, environment.modified = 0, False
    environment.checkpoint_id = "reviewed-rollback"
    resolved = write_plans.resolve_write_plan_step(plan_id, "group-0", "step-0", "not_applied", {
        "review": "Verified rollback", "checkpoint_id": "reviewed-rollback"}, result["revision"])
    arguments = {"address": "00401000", "new_name": "Reviewed"}
    with pytest.raises(PlanError, match="rejected, or reviewed not_applied"):
        revise(plan_id, resolved, arguments, review(environment, resolved), step="step-1")
    revised = revise(plan_id, resolved, arguments, review(environment, resolved), step="step-0")
    assert revised["journal"]["batches"]["group-0"]["steps"]["step-0"]["revisions"][0]["disposition"] == "not_applied"
    assert apply(plan_id, recover=True)["success"]
    assert [b["new_name"] for b in environment.write_bodies] == ["ReadPacket0", "Reviewed", "ReadPacket1"]
    with pytest.raises(PlanError, match="rejected, or reviewed not_applied"):
        revise(plan_id, PlanStore().get(plan_id), arguments, review(environment, resolved), step="step-0")


def test_checkpointed_or_applied_steps_are_never_revisable(environment):
    environment.fail_checkpoint = True
    plan_id = save()
    result = apply(plan_id)
    assert result["journal"]["batches"]["group-0"]["steps"]["step-0"]["state"] == "applied"
    with pytest.raises(PlanError, match="rejected, or reviewed not_applied"):
        revise(plan_id, result, {"address": "00401000", "new_name": "Replay"},
               review(environment, result), step="step-0")


def test_checkout_program_requires_an_explicit_token_and_exact_path(environment):
    for path, token in [("/Delta", ""), ("Delta", "tok"), ("/a,b", "tok"), ('/a"b', "tok")]:
        reply = json.loads(static_tools.checkout_program(path, token))
        assert reply["success"] is False and not environment.calls


def test_checkout_program_sends_token_header_over_real_http_and_returns_identity(monkeypatch):
    import http.server
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            reply = json.dumps({"tools": [{"path": "/begin_write_batch", "method": "POST"}]}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            seen.append((self.path, json.loads(body), self.headers.get("X-Ghidra-Write-Token")))
            reply = json.dumps({"success": True, "status": "checked_out", "file_id": "file-delta",
                                "checkout_id": 55, "checked_out_exclusive": True,
                                "local_version": 7, "server_version": 7, "echo": "lease-secret"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr(state, "_transport_mode", "tcp")
    monkeypatch.setattr(state, "_active_tcp", "http://127.0.0.1:%d" % server.server_port)
    monkeypatch.setattr(state, "_active_socket", None)
    monkeypatch.setattr(transport, "_schema_target", None)
    monkeypatch.setattr(transport, "_write_batches_supported", False)
    try:
        assert transport.do_request("GET", "/mcp/schema")[1] == 200  # as after connect_instance
        reply = json.loads(static_tools.checkout_program("/Main/Delta", "lease-secret"))
    finally:
        server.shutdown()
        server.server_close()
    assert seen == [("/server/version_control/checkout", {"path": "/Main/Delta"}, "lease-secret")]
    assert reply["checkout"] == {"path": "/Main/Delta", "file_id": "file-delta", "checkout_id": 55,
                                 "local_version": 7, "server_version": 7}
    assert "lease-secret" not in json.dumps(reply) and write_context.current_token() is None


def test_checkout_program_flags_an_unidentified_checkout(monkeypatch):
    monkeypatch.setattr(static_tools.dispatch, "dispatch_post", lambda *a, **k: json.dumps({"success": True}))
    reply = json.loads(static_tools.checkout_program("/Main/Delta", "tok"))
    assert reply["success"] is False and reply["checkout_identity_unconfirmed"] and "checkout" not in reply


def test_release_orphaned_checkout_validates_before_any_request(environment):
    for path, checkout_id, token in [("/Delta", 0, "tok"), ("/Delta", -3, "tok"), ("/Delta", True, "tok"),
                                     ("/Delta", "7", "tok"), ("Delta", 7, "tok"), ("/Delta", 7, ""),
                                     ("/a,b", 7, "tok")]:
        reply = json.loads(static_tools.release_orphaned_checkout(path, checkout_id, token))
        assert reply["success"] is False and not environment.calls, (path, checkout_id, token)


def test_release_orphaned_checkout_posts_the_id_under_the_lease_and_confirms_it(monkeypatch):
    seen = []

    def post(endpoint, data, **kwargs):
        seen.append((endpoint, data, write_context.current_token()))
        return json.dumps({"success": True, "released_checkout_id": data["checkout_id"], "echo": "lease-secret"})

    monkeypatch.setattr(static_tools.dispatch, "dispatch_post", post)
    reply = json.loads(static_tools.release_orphaned_checkout("/Main/Delta", 7, "lease-secret"))
    assert seen == [("/server/version_control/release_orphaned_checkout",
                     {"path": "/Main/Delta", "checkout_id": 7}, "lease-secret")]
    assert reply["success"] is True and "lease-secret" not in json.dumps(reply)
    assert write_context.current_token() is None


def test_release_orphaned_checkout_never_claims_an_unconfirmed_release(monkeypatch):
    monkeypatch.setattr(static_tools.dispatch, "dispatch_post",
                        lambda *a, **k: json.dumps({"success": True, "released_checkout_id": 8}))
    reply = json.loads(static_tools.release_orphaned_checkout("/Main/Delta", 7, "tok"))
    assert reply["success"] is False and reply["release_unconfirmed"] is True


def test_release_orphaned_checkout_passes_a_refusal_through_unchanged(monkeypatch):
    refusal = json.dumps({"success": False, "code": "checkout_owner_mismatch", "mutation_applied": False})
    monkeypatch.setattr(static_tools.dispatch, "dispatch_post", lambda *a, **k: refusal)
    assert static_tools.release_orphaned_checkout("/Main/Delta", 7, "tok") == refusal



# ---------------------------------------------------------------- close_write_plan_batch

def retained_group_whose_checkout_was_undone_elsewhere(environment):
    """The plan-b8d4c5f9 shape: a reviewed group still "checked_out", its checkout long gone."""
    plan_id = save()
    environment.fail_operation_response = True
    assert not apply(plan_id)["success"] and environment.checkout == 123
    doc = PlanStore().get(plan_id)
    write_plans.resolve_write_plan_step(plan_id, "group-0", "step-0", "not_applied", {
        "review": "The rename never reached the program",
        "checkpoint_id": environment.checkpoint_id}, doc["revision"])
    # Someone undid the checkout outside the plan, then the server was restarted.
    environment.checkout, environment.modified, environment.dirty = None, False, False
    return plan_id


def close_evidence(**extra):
    return {"review": "Checkout 123 was undone long ago; the server shows none", "checkout_id": 123, **extra}


def test_group_whose_checkout_is_gone_cannot_be_resolved_but_can_be_closed(environment):
    plan_id = retained_group_whose_checkout_was_undone_elsewhere(environment)
    doc = PlanStore().get(plan_id)
    batch = doc["journal"]["batches"]["group-0"]
    assert batch["state"] == "checked_out" and batch["checkout_id"] == 123
    with pytest.raises(PlanError, match="No uncertain checkout operation.*close_write_plan_batch"):
        write_plans.resolve_write_plan_step(plan_id, "group-0", "$checkout", "not_acquired", {
            "review": "checkout was undone", "checkpoint_id": environment.checkpoint_id}, doc["revision"])
    assert not apply(plan_id, recover=True)["success"]  # nothing to continue; never replays
    writes, commits = environment.writes, environment.commits
    doc = PlanStore().get(plan_id)
    before = len(environment.calls)

    closed = write_plans.close_write_plan_batch(plan_id, "group-0", close_evidence(), doc["revision"])

    assert closed["success"] and closed["revision"] == doc["revision"] + 1
    batch = closed["journal"]["batches"]["group-0"]
    assert batch["state"] == "closed" and closed["journal"]["state"] == "closed"
    closure = batch["closure"]
    assert closure["reason"] == "checkout_not_held" and closure["checkout_id"] == 123
    assert closure["previous"]["state"] == "checked_out"
    assert closure["observed"]["server_checkout_ids"] == [] and closure["observed"]["server_version"] == 7
    assert closure["unpublished_steps"] == ["step-0", "step-1"]
    assert closure["evidence"]["review"].startswith("Checkout 123")
    assert batch["resolutions"][-1]["disposition"] == "closed"
    # only the schema and the status were read: no lease, checkout, undo, write or checkpoint
    assert environment.calls[before:] == [call for call in environment.calls[before:]
                                          if call[1] in ("/mcp/schema", "/get_program_version_control_status")]
    assert environment.writes == writes and environment.commits == commits and not environment.active
    assert PlanStore().get(plan_id)["journal"]["batches"]["group-0"]["state"] == "closed"

    calls = len(environment.calls)
    again = apply(plan_id, recover=True)
    assert not again["success"] and again["code"] == "closed"
    assert len(environment.calls) == calls
    with pytest.raises(PlanError, match="closed"):
        write_plans.close_write_plan_batch(plan_id, "group-0", close_evidence(), closed["revision"])
    with pytest.raises(PlanError, match="closed"):
        write_plans.resolve_write_plan_step(plan_id, "group-0", "step-0", "applied", {
            "review": "x", "checkpoint_id": None}, closed["revision"])


def test_close_names_the_other_groups_it_leaves_unexecuted(environment):
    plan_id = save(2)
    environment.fail_operation_response = True
    assert not apply(plan_id)["success"]
    environment.checkout, environment.modified = None, False
    doc = PlanStore().get(plan_id)
    closed = write_plans.close_write_plan_batch(plan_id, "group-0", close_evidence(), doc["revision"])
    assert closed["journal"]["batches"]["group-0"]["closure"]["unexecuted_groups"] == ["group-1"]
    assert closed["journal"]["batches"]["group-1"]["state"] == "pending"


def test_close_refuses_while_the_server_still_holds_the_checkout(environment):
    plan_id = retained_group_whose_checkout_was_undone_elsewhere(environment)
    environment.checkout = 123
    doc = PlanStore().get(plan_id)
    with pytest.raises(PlanError, match="still holds checkout 123"):
        write_plans.close_write_plan_batch(plan_id, "group-0", close_evidence(), doc["revision"])
    assert PlanStore().get(plan_id) == doc


def test_close_refuses_when_the_status_does_not_prove_the_checkout_gone(environment):
    plan_id = retained_group_whose_checkout_was_undone_elsewhere(environment)
    doc = PlanStore().get(plan_id)
    # the repository lists it although the local project does not record it (an orphaned checkout)
    original = environment.status
    environment.status = lambda: {**original(), "checkouts": [{"checkout_id": 123, "owner": "me", "local": False}]}
    with pytest.raises(PlanError, match="still holds checkout 123"):
        write_plans.close_write_plan_batch(plan_id, "group-0", close_evidence(), doc["revision"])
    # a server that does not report its checkouts proves nothing
    environment.status = lambda: {k: v for k, v in original().items() if k != "checkouts"}
    with pytest.raises(PlanError, match="did not report its checkouts"):
        write_plans.close_write_plan_batch(plan_id, "group-0", close_evidence(), doc["revision"])
    assert PlanStore().get(plan_id) == doc


@pytest.mark.parametrize("field,value,message", [
    ("dirty", True, "Native work"), ("modified", True, "Native work"),
    ("file_id", "other-file", "File identity conflict")])
def test_close_refuses_local_native_work_or_a_replaced_file(environment, field, value, message):
    plan_id = retained_group_whose_checkout_was_undone_elsewhere(environment)
    doc = PlanStore().get(plan_id)
    setattr(environment, field, value)
    with pytest.raises(PlanError, match=message):
        write_plans.close_write_plan_batch(plan_id, "group-0", close_evidence(), doc["revision"])
    assert PlanStore().get(plan_id) == doc


def test_close_records_but_never_touches_a_later_checkout_by_someone_else(environment):
    plan_id = retained_group_whose_checkout_was_undone_elsewhere(environment)
    environment.foreign_checkout = 777
    doc = PlanStore().get(plan_id)
    closed = write_plans.close_write_plan_batch(plan_id, "group-0", close_evidence(), doc["revision"])
    assert closed["journal"]["batches"]["group-0"]["closure"]["observed"]["server_checkout_ids"] == [777]
    assert "/server/version_control/undo_checkout" not in environment.endpoints()


def test_close_requires_review_the_exact_checkout_and_the_current_revision(environment):
    plan_id = retained_group_whose_checkout_was_undone_elsewhere(environment)
    doc = PlanStore().get(plan_id)
    calls = len(environment.calls)
    for evidence, message in [
            ({"checkout_id": 123}, "reviewed evidence"), ({"review": "  ", "checkout_id": 123}, "reviewed evidence"),
            ({"review": "gone"}, "checkout_id is required"),
            ({"review": "gone", "checkout_id": 9}, "does not match the checkout")]:
        with pytest.raises(PlanError, match=message):
            write_plans.close_write_plan_batch(plan_id, "group-0", evidence, doc["revision"])
    with pytest.raises(PlanError, match="Revision conflict"):
        write_plans.close_write_plan_batch(plan_id, "group-0", close_evidence(), doc["revision"] - 1)
    with pytest.raises(PlanError, match="Unknown batch_id"):
        write_plans.close_write_plan_batch(plan_id, "nope", close_evidence(), doc["revision"])
    with pytest.raises(PlanError, match="Credentials"):
        write_plans.close_write_plan_batch(plan_id, "group-0", close_evidence(write_token="abc"), doc["revision"])
    assert len(environment.calls) == calls  # all refused before any backend read
    assert PlanStore().get(plan_id) == doc


def test_close_refuses_groups_that_are_not_retained_checkouts(environment):
    plan_id = save(2)
    assert apply(plan_id)["success"]
    doc = PlanStore().get(plan_id)
    with pytest.raises(PlanError, match="was published"):
        write_plans.close_write_plan_batch(plan_id, "group-0", close_evidence(), doc["revision"])
    waiting = save(2)
    # the repository moved to version 8 with the first plan, so this one (base 7) stops before any lease
    assert not apply(waiting)["success"]
    doc = PlanStore().get(waiting)
    assert doc["journal"]["batches"]["group-1"]["state"] == "pending"
    with pytest.raises(PlanError, match="never took a checkout"):
        write_plans.close_write_plan_batch(waiting, "group-1", close_evidence(), doc["revision"])
    assert PlanStore().get(waiting) == doc


@pytest.mark.parametrize("lifecycle", ["checkout_started", "release_started", "commit_started"])
def test_close_leaves_uncertain_lifecycle_operations_to_their_own_resolution(environment, lifecycle):
    plan_id = retained_group_whose_checkout_was_undone_elsewhere(environment)
    store = PlanStore()
    doc = store.get(plan_id)
    doc["journal"]["batches"]["group-0"]["state"] = lifecycle
    store.record(doc)
    doc = store.get(plan_id)
    with pytest.raises(PlanError, match="resolve .checkout or .commit"):
        write_plans.close_write_plan_batch(plan_id, "group-0", close_evidence(), doc["revision"])
    assert store.get(plan_id) == doc


def test_close_refuses_an_uncertain_lease_release(environment):
    plan_id = retained_group_whose_checkout_was_undone_elsewhere(environment)
    store = PlanStore()
    doc = store.get(plan_id)
    batch = doc["journal"]["batches"]["group-0"]
    batch.update(lease_released=False, lease_release_error="timeout")
    store.record(doc)
    doc = store.get(plan_id)
    with pytest.raises(PlanError, match="lease release"):
        write_plans.close_write_plan_batch(plan_id, "group-0", close_evidence(), doc["revision"])


def test_close_refuses_a_changed_backend_target(environment, monkeypatch):
    plan_id = retained_group_whose_checkout_was_undone_elsewhere(environment)
    doc = PlanStore().get(plan_id)
    monkeypatch.setattr(state, "_active_tcp", "http://127.0.0.1:48124")
    monkeypatch.setattr(transport, "tcp_request", lambda *args, **kwargs: (json.dumps(environment.schema()), 200))
    with pytest.raises(PlanError, match="backend target changed"):
        write_plans.close_write_plan_batch(plan_id, "group-0", close_evidence(), doc["revision"])
    assert PlanStore().get(plan_id) == doc


def test_close_tool_is_exposed_and_reports_failures_as_json(environment):
    plan_id = retained_group_whose_checkout_was_undone_elsewhere(environment)
    doc = PlanStore().get(plan_id)
    refused = json.loads(static_tools.close_write_plan_batch(plan_id, "group-0", {"review": "x"}, doc["revision"]))
    assert refused["success"] is False and "checkout_id" in refused["error"]
    closed = json.loads(static_tools.close_write_plan_batch(plan_id, "group-0", close_evidence(), doc["revision"]))
    assert closed["success"] is True and closed["journal"]["state"] == "closed"
