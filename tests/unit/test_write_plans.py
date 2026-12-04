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

    def status(self):
        return {"success": True, "file_id": self.file_id, "local_version": self.version,
                "server_version": self.version, "checked_out": self.checkout is not None,
                "checked_out_exclusive": self.checkout is not None, "checkout_id": self.checkout,
                "dirty": self.dirty, "modified_since_checkout": self.modified,
                "busy": False, "recovery_available": False}

    def schema(self):
        tools = [{"path": path, "method": "POST", "params": []} for path in (
            "/begin_write_batch", "/checkpoint_write_batch", "/checkin_program")]
        tools += [{"path": "/get_program_version_control_status", "method": "GET", "params": []}]
        tools += [{"path": "/rename_function_by_address", "method": "POST", "params": [
            {"name": "program", "source": "query", "type": "string"},
            {"name": "address", "source": "body", "required": True},
            {"name": "new_name", "source": "body", "required": True}]}]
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
            elif endpoint == "/rename_function_by_address":
                assert params == {"program": "Delta"}
                assert "program" not in json_data
                assert self.checkout == 123
                self.writes += 1
                self.modified = True
                # A protected mutation saves automatically before its response.
                self.checkpoint_id = "cp-" + str(self.writes)
                if self.on_write:
                    self.on_write()
                if self.fail_operation_response:
                    self.fail_operation_response = False
                    raise ConnectionError("Lost response containing " + self.token)
                result = {"success": True, "address": json_data["address"]}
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
