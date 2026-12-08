"""Finite, checkpointed coherent write groups; research never owns a lease."""

import asyncio
import threading

from . import write_context
from .write_plan_backend import BackendError, PinnedBackend, StepRejected, safe_result
from .write_plan_store import PlanError, PlanStore, reject_credentials

_LEASE_ATTEMPTS = 8
_LEASE_RETRY_SECONDS = 1
_LEASE_CONTENTION_CODES = frozenset({
    "write_batch_busy", "write_batch_waiting_turn", "write_batch_operation_active",
})


class _LeaseContended(Exception):
    """An explicit refusal to issue a lease, before any group work."""


class StepRejectedError(PlanError):
    """A step the backend positively refused without writing; never retried."""

    def __init__(self, message, batch_id, step_id):
        super().__init__(message)
        self.batch_id, self.step_id = batch_id, step_id


def save_write_plan(plan):
    return {"success": True, **PlanStore().save(plan)}


def get_write_plan(plan_id):
    return {"success": True, **PlanStore().get(plan_id)}


def _record(store, doc, **changes):
    doc["journal"].update(changes)
    store.record(doc)


def _validate_revision(status, plan, version):
    if status.get("file_id") != plan["file_id"]:
        raise PlanError("File identity conflict; proposals preserved without applying")
    if status.get("local_version") != version or status.get("server_version") != version:
        raise PlanError("Repository version conflict; reanalyze and create a new proposal")


def _validate_status(status, plan, version):
    _validate_revision(status, plan, version)
    if status.get("busy") or status.get("recovery_available"):
        raise PlanError("Native work/recovery requires explicit operator review")


def _clean(status):
    return not any(status.get(key) for key in ("dirty", "modified_since_checkout", "busy", "recovery_available"))


def _checkpoint(backend, store, doc):
    result = backend.checkpoint()
    journal = doc["journal"]
    journal["checkpoint_id"] = result["latest_by_program"].get(doc["plan"]["program_path"])
    journal["checkpoint_observed"] = True
    store.record(doc)
    return result


def _check_intervening(backend, store, doc):
    journal = doc["journal"]
    result = backend.checkpoint()
    latest = result["latest_by_program"].get(doc["plan"]["program_path"])
    if journal.get("checkpoint_observed") and latest != journal.get("checkpoint_id"):
        raise PlanError("Intervening unpublished checkpoint; review and resolve before resuming")
    journal.update(checkpoint_id=latest, checkpoint_observed=True)
    store.record(doc)


def _release_clean_checkout(backend, store, doc, batch, status):
    # Only a newly acquired, identified CLEAN checkout may be undone. Never
    # discard partial work, another checkout, or a checkout predating this plan.
    if (batch.get("checkout_id") is not None
            and status.get("checkout_id") == batch["checkout_id"]
            and status.get("file_id") == batch.get("checkout_file_id")
            and status.get("checked_out") and _clean(status)):
        batch["state"] = "release_started"
        store.record(doc)
        backend.request("POST", "/server/version_control/undo_checkout", {
            "path": doc["plan"]["program_path"], "keep": False})
        batch["state"] = "pending"
        batch.pop("checkout_id", None)
        store.record(doc)


def _acquire_group_lease(backend, owner, recover, cancel):
    for attempt in range(_LEASE_ATTEMPTS):
        if cancel.is_set():
            return None
        try:
            return backend.request("POST", "/begin_write_batch", {
                "owner": owner, "ttl_seconds": 300, "recover": recover})
        except BackendError as exc:
            # A lost response may have granted a lease. Only a confirmed
            # admission refusal is safe to retry; never retry a native write.
            code = exc.response.get("code")
            if exc.response.get("success") is not False or code not in _LEASE_CONTENTION_CODES:
                raise
            if cancel.is_set():
                return None
            if attempt == _LEASE_ATTEMPTS - 1:
                raise _LeaseContended(code) from exc
            if cancel.wait(_LEASE_RETRY_SECONDS):
                return None


def _group(backend, store, doc, batch, proposal, prepared, recover, cancel):
    plan, journal = doc["plan"], doc["journal"]
    path = plan["program_path"]
    expected = journal.get("expected_version", plan["base_version"])
    _validate_revision(backend.status(path), plan, expected)
    continuing = batch["state"] == "checked_out"
    if continuing and not recover:
        raise PlanError("Partial group retained; review and pass recover=true to continue confirmed steps")
    lease = _acquire_group_lease(backend, plan["owner"], recover, cancel)
    if lease is None:
        return False
    token = lease.get("write_token")
    if not isinstance(token, str) or not token:
        raise PlanError("Backend did not grant a write capability")
    yielded = False
    with write_context.use_token(token):
        try:
            batch["lease_released"] = False
            store.record(doc)
            if cancel.is_set():
                return False
            status = backend.status(path)
            _validate_status(status, plan, expected)
            if continuing:
                if status.get("checkout_id") != batch.get("checkout_id") or not status.get("checked_out_exclusive"):
                    raise PlanError("Recovery checkout changed after lease acquisition")
            elif status.get("checked_out") or not _clean(status):
                raise PlanError("Preexisting native work is not owned by this group; it will not be published or discarded")
            _check_intervening(backend, store, doc)
            if not continuing:
                batch["state"] = "checkout_started"
                store.record(doc)
                checkout = backend.request("POST", "/server/version_control/checkout", {"path": path})
                batch["checkout_id"] = checkout.get("checkout_id")
                batch["checkout_file_id"] = checkout.get("file_id")
                batch["state"] = "checked_out"
                store.record(doc)
                status = backend.status(path)
                try:
                    _validate_status(status, plan, expected)
                    if (not status.get("checked_out_exclusive") or batch["checkout_id"] is None
                            or status.get("checkout_id") != batch["checkout_id"] or not _clean(status)):
                        raise PlanError("Exclusive checkout could not be confirmed clean and owned")
                except PlanError:
                    _release_clean_checkout(backend, store, doc, batch, status)
                    raise
                _checkpoint(backend, store, doc)
            loaded = backend.request("POST", "/load_program_from_project", {"path": path})
            program = loaded.get("program")
            if not isinstance(program, str) or not program:
                raise PlanError("Exact project load did not identify its program")
            # The native provider selects embedded names, not project pathnames.
            # Loading this exact file under our lease has already rejected collisions.
            for _, body, query in prepared.values():
                (body if "program" in body else query)["program"] = program
            for op in proposal["operations"]:
                step = batch["steps"][op["id"]]
                if step["state"] == "checkpointed":
                    continue
                if step["state"] == "pending":
                    step["state"] = "started"
                    store.record(doc)  # Durable BEFORE the first possible write.
                    try:
                        outcome = backend.operation(prepared[op["id"]])
                    except BackendError as exc:
                        step["outcome"] = safe_result(exc.response or {"error": str(exc)})
                        if isinstance(exc, StepRejected):
                            # Positively no write: distinguishable, not replayed, and the
                            # checkpointed prefix stays retained under its checkout.
                            step.update(state="rejected", revisable="rejected")
                            store.record(doc)
                            detail = step["outcome"].get("error") or step["outcome"].get("code") or "no diagnostic"
                            raise StepRejectedError(
                                "Step " + op["id"] + " of group " + proposal["id"] + " was refused without any write ("
                                + str(detail) + "); revise it with revise_write_plan_step", proposal["id"], op["id"]) from exc
                        # An explicit auto-checkpoint failure confirms the write,
                        # but does not claim durability or permission to replay it.
                        if (exc.response.get("mutation_applied") is True
                                or (exc.response.get("code") == "mutation_applied_checkpoint_failed"
                                    and exc.response.get("mutation_applied") is not False)):
                            step["state"] = "applied"
                        store.record(doc)
                        raise
                    step.update(state="applied", outcome=safe_result(outcome))
                    store.record(doc)
                _checkpoint(backend, store, doc)
                step.update(state="checkpointed", checkpoint_id=journal.get("checkpoint_id"))
                store.record(doc)
            # A complete coherent group, not an elapsed time limit, is publishable.
            status = backend.status(path)
            _validate_status(status, plan, expected)
            if status.get("checkout_id") != batch["checkout_id"] or not status.get("checked_out_exclusive"):
                raise PlanError("Checkout changed before publication")
            if status.get("modified_since_checkout") is False and _clean(status):
                _release_clean_checkout(backend, store, doc, batch, status)
                if batch["state"] != "pending":
                    raise PlanError("Unchanged group could not release its clean checkout")
                batch["commit_outcome"] = {"success": True, "status": "unchanged",
                                           "server_version": expected}
            else:
                batch["state"] = "commit_started"
                store.record(doc)
                result = backend.request("POST", "/checkin_program", {
                    "path": path, "comment": "Write plan " + doc["plan_id"] + ", group " + proposal["id"],
                    "keep_checked_out": False})
                batch["commit_outcome"] = safe_result(result)
                if (result.get("file_id") != plan["file_id"] or result.get("checked_out") is not False
                        or type(result.get("server_version")) is not int
                        or result.get("server_version") != result.get("local_version")):
                    store.record(doc)
                    raise PlanError("Check-in returned without confirming publication and checkout release; review $commit")
                journal["expected_version"] = result["server_version"]
            batch["state"] = "committed"
            store.record(doc)
            _checkpoint(backend, store, doc)
            # Poll only at a real progress boundary; no waiting/spinning ahead
            # of another owner. Capture the signal before relinquishing our lease.
            lease_status = backend.request("GET", "/get_write_batch_status")
            yielded = bool(lease_status.get("yield_requested"))
        finally:
            # An expired/restarted backend fails closed: no reacquisition occurs
            # inside a group, even to make cleanup look successful.
            try:
                ended = backend.request("POST", "/end_write_batch", {"write_token": token})
                yielded = yielded or bool(ended.get("yield_requested"))
                batch["lease_released"] = True
                batch.pop("lease_release_error", None)
                store.record(doc)
            except Exception as exc:
                batch["lease_release_error"] = str(safe_result(str(exc)))
                store.record(doc)
                raise PlanError("Lease release was not confirmed; stop before acquiring another group") from exc
    return yielded


def _apply(plan_id, recover, cancel, store=None, backend_factory=PinnedBackend):
    store = store or PlanStore()
    with store.execution(plan_id):
        doc = store.get(plan_id)
        journal = doc["journal"]
        if journal.get("state") == "completed":
            return {"success": True, "code": "completed", **doc}
        if journal.get("state") == "closed":
            return {"success": False, "code": "closed", **doc}
        try:
            if cancel.is_set():
                _record(store, doc, state="cancelled")
                return {"success": False, "code": "cancelled", **doc}
            backend = backend_factory()
            if journal.get("target") not in (None, backend.target):
                raise PlanError("Captured backend target changed; reconnect to the intended backend")
            plan = doc["plan"]
            # Validate the entire plan with the actual pinned server schema before
            # acquiring a lease or touching a native checkout.
            prepared = {batch["id"]: {op["id"]: backend.validate_operation(op, plan["program_path"])
                                     for op in batch["operations"]} for batch in plan["batches"]}
            if "batches" not in journal:
                journal["batches"] = {batch["id"]: {"state": "pending", "steps": {
                    op["id"]: {"state": "pending"} for op in batch["operations"]}}
                    for batch in plan["batches"]}
            for batch_id, batch in journal["batches"].items():
                for step_id, step in batch["steps"].items():
                    if step["state"] == "rejected":
                        raise StepRejectedError(
                            "Step " + step_id + " of group " + batch_id + " was refused without any write and is not "
                            "retried; use revise_write_plan_step (or save a new plan) before recover=true",
                            batch_id, step_id)
                if batch.get("lease_release_error") and not batch.get("lease_released"):
                    raise PlanError("Uncertain lease release; explicitly review and resolve $lease")
                if batch["state"] in ("checkout_started", "release_started", "commit_started"):
                    raise PlanError("Uncertain native lifecycle operation; explicitly resolve $checkout or $commit")
                if any(step["state"] == "started" for step in batch["steps"].values()):
                    raise PlanError("Uncertain operation will not replay; use resolve_write_plan_step after review")
            journal.pop("error", None)
            journal.pop("lease_code", None)
            _record(store, doc, state="applying", target=backend.target)
            for proposal in plan["batches"]:
                batch = journal["batches"][proposal["id"]]
                if batch["state"] == "committed":
                    continue
                if cancel.is_set():
                    break
                yielded = _group(backend, store, doc, batch, proposal, prepared[proposal["id"]], recover, cancel)
                if cancel.is_set() and batch["state"] != "committed":
                    break
                if yielded and any(item["state"] != "committed" for item in journal["batches"].values()):
                    _record(store, doc, state="yielded")
                    break
            else:
                _record(store, doc, state="completed")
            # Cancellation only stops at a safely recorded group boundary.
            if cancel.is_set() and journal["state"] != "completed":
                _record(store, doc, state="cancelled")
            return {"success": journal["state"] == "completed", "code": journal["state"], **doc}
        except _LeaseContended as exc:
            _record(store, doc, state="waiting_for_lease", lease_code=str(exc))
            return {"success": False, "code": "waiting_for_lease", **doc}
        except StepRejectedError as exc:
            _record(store, doc, state="step_rejected", error=str(safe_result(str(exc))),
                    rejected_step={"batch_id": exc.batch_id, "step_id": exc.step_id})
            return {"success": False, "code": "step_rejected", **doc}
        except Exception as exc:
            diagnostic = str(safe_result(str(exc)))
            _record(store, doc, state="needs_review", error=diagnostic)
            return {"success": False, "code": "needs_review", **doc}


async def apply_write_plan(plan_id: str, recover: bool = False):
    cancel = threading.Event()
    task = asyncio.create_task(asyncio.to_thread(_apply, plan_id, recover, cancel))
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        cancel.set()
        # Shielded worker is joined, not abandoned. Even repeated MCP cancellation
        # waits for the current native atomic group to finish/record/release.
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                cancel.set()
        task.result()
        raise


def resolve_write_plan_step(plan_id, batch_id, step_id, disposition, evidence, expected_revision):
    """Only explicit reviewed facts can clear uncertain execution markers.

    disposition: applied/not_applied for steps; acquired/not_acquired for
    $checkout; committed/not_committed for $commit; released for $lease.
    Evidence is an object with a nonempty review and authoritative checkpoint_id,
    checkout_id and version where applicable. No backend calls are made.
    """
    reject_credentials(evidence)
    if not isinstance(evidence, dict) or not isinstance(evidence.get("review"), str) or not evidence["review"].strip():
        raise PlanError("Explicit nonempty reviewed evidence is required")
    store = PlanStore()
    with store.execution(plan_id):
        doc = store.get(plan_id)
        if doc["revision"] != expected_revision:
            raise PlanError("Revision conflict; review the latest execution journal")
        journal = doc["journal"]
        batch = journal.get("batches", {}).get(batch_id)
        if batch is None:
            raise PlanError("Unknown batch_id")
        if batch["state"] == "closed":
            raise PlanError("Group " + batch_id + " was closed; its journal is final")
        if step_id == "$lease":
            if disposition != "released" or not batch.get("lease_release_error") or batch.get("lease_released"):
                raise PlanError("No uncertain lease release, or disposition is not released")
            batch["lease_released"] = True
            batch.pop("lease_release_error", None)
        elif step_id == "$checkout":
            if batch["state"] not in ("checkout_started", "release_started"):
                raise PlanError(
                    "No uncertain checkout operation"
                    + ("; the group still lists its retained checkout. If the server no longer holds it, "
                       "close the group with close_write_plan_batch" if batch["state"] == "checked_out" else ""))
            if disposition == "not_acquired":
                batch["state"] = "pending"
                batch.pop("checkout_id", None)
            elif disposition == "acquired" and evidence.get("checkout_id") is not None:
                batch.update(state="checked_out", checkout_id=evidence["checkout_id"])
            else:
                raise PlanError("Use acquired with checkout_id, or not_acquired")
        elif step_id == "$commit":
            if batch["state"] != "commit_started":
                raise PlanError("No uncertain check-in operation")
            if disposition == "not_committed":
                batch["state"] = "checked_out"
            elif disposition == "committed" and type(evidence.get("version")) is int and evidence["version"] >= doc["plan"]["base_version"]:
                batch["state"] = "committed"
                journal["expected_version"] = evidence["version"]
            else:
                raise PlanError("Use committed with the observed repository version, or not_committed")
        else:
            step = batch["steps"].get(step_id)
            if step is None or step["state"] not in ("started", "applied", "checkpointed"):
                raise PlanError("No uncertain/unpublished step requiring review")
            if batch["state"] != "checked_out":
                raise PlanError("Only unpublished retained groups can be resolved")
            if disposition not in ("applied", "not_applied"):
                raise PlanError("Use applied or not_applied after reviewing actual native state")
            step["state"] = "applied" if disposition == "applied" else "pending"
            step["resolution"] = {"disposition": disposition, "evidence": evidence}
            step.pop("revisable", None)
            if disposition == "not_applied":
                step["revisable"] = "not_applied"
        # The reviewer explicitly establishes the latest durable native state;
        # omission cannot silently accept an intervening unpublished checkpoint.
        if "checkpoint_id" not in evidence:
            raise PlanError("Reviewed checkpoint_id (possibly null) is required")
        journal.pop("rejected_step", None)
        journal.update(checkpoint_id=evidence["checkpoint_id"], checkpoint_observed=True,
                       state="reviewed")
        batch.setdefault("resolutions", []).append({"step_id": step_id, "disposition": disposition, "evidence": evidence})
        store.record(doc)
        return {"success": True, **doc}


def _revisable_kind(step):
    kind = step.get("revisable")
    if kind in ("rejected", "not_applied"):
        return kind if step["state"] == ("rejected" if kind == "rejected" else "pending") else None
    # Journals written before the marker existed: a reviewed not_applied step not yet revised.
    resolution = step.get("resolution") or {}
    if step["state"] == "pending" and resolution.get("disposition") == "not_applied" and not step.get("revisions"):
        return "not_applied"
    return None


def revise_write_plan_step(plan_id, batch_id, step_id, arguments, evidence, expected_revision,
                           backend_factory=PinnedBackend):
    """Replace the arguments of exactly the first rejected / reviewed-not-applied step.

    Revision-CAS: only the current plan revision may be revised. Endpoint, ids, program_path,
    file_id and base_version are immutable. Evidence must name the exact retained checkout,
    repository version and latest checkpoint; the next apply (recover=true) re-verifies all
    three against the backend. No lease, no write, no replay of uncertain steps.
    """
    reject_credentials(arguments)
    reject_credentials(evidence)
    if not isinstance(arguments, dict):
        raise PlanError("arguments must be an object")
    if not isinstance(evidence, dict) or not isinstance(evidence.get("review"), str) or not evidence["review"].strip():
        raise PlanError("Explicit nonempty reviewed evidence is required")
    for key in ("checkpoint_id", "checkout_id", "version"):
        if key not in evidence:
            raise PlanError("Reviewed " + key + " is required to revise a step")
    store = PlanStore()
    with store.execution(plan_id):
        doc = store.get(plan_id)
        if doc["revision"] != expected_revision:
            raise PlanError("Revision conflict; review the latest execution journal")
        plan, journal = doc["plan"], doc["journal"]
        batch = journal.get("batches", {}).get(batch_id)
        if batch is None or step_id not in batch["steps"]:
            raise PlanError("Unknown batch_id or step_id")
        step = batch["steps"][step_id]
        kind = _revisable_kind(step)
        if kind is None:
            raise PlanError("Only a rejected, or reviewed not_applied, step that has not been revised can be revised")
        if batch["state"] != "checked_out" or batch.get("lease_release_error") or not batch.get("lease_released", True):
            raise PlanError("Only a retained, lease-free, unpublished group can be revised")
        order = list(batch["steps"])
        index = order.index(step_id)
        if any(batch["steps"][other]["state"] != "checkpointed" for other in order[:index]) or any(
                batch["steps"][other]["state"] != "pending" for other in order[index + 1:]):
            raise PlanError("Only the first unfinished step of the retained group can be revised")
        expected_version = journal.get("expected_version", plan["base_version"])
        if evidence["checkout_id"] != batch.get("checkout_id") or evidence["checkout_id"] is None:
            raise PlanError("Reviewed checkout_id does not match the retained checkout")
        if type(evidence["version"]) is not int or evidence["version"] != expected_version:
            raise PlanError("Reviewed version does not match the plan's expected repository version")
        if evidence["checkpoint_id"] != journal.get("checkpoint_id"):
            raise PlanError("Reviewed checkpoint_id differs from the journal; resolve the intervening checkpoint first")
        proposal = next(item for item in plan["batches"] if item["id"] == batch_id)
        op = next(item for item in proposal["operations"] if item["id"] == step_id)
        # Same pinned-schema validation an apply would run, without any lease or write.
        backend = backend_factory()
        if journal.get("target") not in (None, backend.target):
            raise PlanError("Captured backend target changed; reconnect to the intended backend")
        backend.validate_operation({**op, "arguments": arguments}, plan["program_path"])
        step.setdefault("revisions", []).append({
            "sequence": len(step.get("revisions", [])) + 1, "previous_arguments": op["arguments"],
            "disposition": kind, "evidence": evidence, "previous_outcome": step.get("outcome"),
            "plan_revision": doc["revision"]})
        op["arguments"] = arguments
        step["state"] = "pending"
        step.pop("revisable", None)
        step.pop("outcome", None)
        journal.pop("error", None)
        journal.pop("rejected_step", None)
        journal["state"] = "reviewed"
        store.revise(doc)
        return {"success": True, **doc}


def close_write_plan_batch(plan_id, batch_id, evidence, expected_revision, backend_factory=PinnedBackend):
    """Close a retained group whose native checkout the server no longer holds.

    A group stays "checked_out" until its checkout is published or undone through the plan. When the
    checkout was undone or released elsewhere (another tool, a restart, an operator), nothing in the
    journal can say so, and resolve_write_plan_step has no uncertain operation to resolve. This closes
    the group on facts the server confirms *now*: the exact file identity, no server checkout with the
    group's checkout id, and no local native work, recovery or busy state on the file. Evidence must name
    that checkout_id and carry a nonempty review.

    Read-only toward the backend (schema and version-control status): no lease, no checkout, no
    undo, no write, and nothing is replayed. The group becomes "closed" with the observed state and
    the steps that were never published recorded under "closure"; the plan's journal becomes "closed"
    and is never applied again, so the remaining work needs a new plan saved on the current version.
    Only a retained, lease-free group qualifies; uncertain check-in or checkout operations keep
    their own $commit / $checkout resolutions.
    """
    reject_credentials(evidence)
    if not isinstance(evidence, dict) or not isinstance(evidence.get("review"), str) or not evidence["review"].strip():
        raise PlanError("Explicit nonempty reviewed evidence is required")
    if evidence.get("checkout_id") is None:
        raise PlanError("Reviewed checkout_id is required: name the checkout the group lists as retained")
    store = PlanStore()
    with store.execution(plan_id):
        doc = store.get(plan_id)
        if doc["revision"] != expected_revision:
            raise PlanError("Revision conflict; review the latest execution journal")
        plan, journal = doc["plan"], doc["journal"]
        batch = journal.get("batches", {}).get(batch_id)
        if batch is None:
            raise PlanError("Unknown batch_id")
        state_name = batch["state"]
        if state_name == "closed":
            raise PlanError("Group " + batch_id + " is already closed")
        if state_name == "committed":
            raise PlanError("Group " + batch_id + " was published; there is nothing to close")
        if state_name == "pending":
            raise PlanError("Group " + batch_id + " never took a checkout; it is not retained")
        if state_name != "checked_out" or batch.get("checkout_id") is None:
            raise PlanError("Group " + batch_id + " is in uncertain lifecycle state " + state_name
                            + "; resolve $checkout or $commit with resolve_write_plan_step instead")
        if batch.get("lease_release_error") and not batch.get("lease_released"):
            raise PlanError("Uncertain lease release; explicitly review and resolve $lease first")
        if evidence["checkout_id"] != batch["checkout_id"]:
            raise PlanError("Reviewed checkout_id does not match the checkout retained by the group")

        backend = backend_factory()
        if journal.get("target") not in (None, backend.target):
            raise PlanError("Captured backend target changed; reconnect to the intended backend")
        path = plan["program_path"]
        status = backend.status(path)
        if status.get("file_id") != plan["file_id"]:
            raise PlanError("File identity conflict; the path no longer names the planned file")
        held = status.get("checkouts")
        if not isinstance(held, list):
            raise PlanError("The server did not report its checkouts; the checkout cannot be shown to be gone")
        retained = batch["checkout_id"]
        if status.get("checkout_id") == retained or any(
                isinstance(item, dict) and item.get("checkout_id") == retained for item in held):
            raise PlanError("The server still holds checkout " + str(retained) + "; continue with "
                            "apply_write_plan(recover=true) or undo it through the plan, not close")
        if not _clean(status):
            raise PlanError("Native work, recovery or a busy state is present on the file; review and clear it "
                            "first. It is neither published nor discarded by closing a group")
        observed = {key: status.get(key) for key in (
            "file_id", "local_version", "server_version", "checked_out", "checkout_id", "open")}
        observed["server_checkout_ids"] = [item.get("checkout_id") for item in held if isinstance(item, dict)]
        previous = {"state": state_name,
                    "steps": {step_id: step["state"] for step_id, step in batch["steps"].items()}}
        batch["closure"] = {
            "reason": "checkout_not_held", "checkout_id": retained, "previous": previous,
            "observed": safe_result(observed),
            "expected_version": journal.get("expected_version", plan["base_version"]),
            "unpublished_steps": [step_id for step_id, step in batch["steps"].items()],
            "unexecuted_groups": [other for other, item in journal["batches"].items()
                                  if other != batch_id and item["state"] != "committed"],
            "evidence": evidence}
        batch["state"] = "closed"
        batch.setdefault("resolutions", []).append(
            {"step_id": "$batch", "disposition": "closed", "evidence": evidence})
        journal.pop("error", None)
        journal.pop("rejected_step", None)
        journal["state"] = "closed"
        store.record(doc)
        return {"success": True, **doc}
