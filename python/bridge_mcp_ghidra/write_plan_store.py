"""Private, crash-durable proposals and execution journals (never capabilities)."""

import json
import os
from pathlib import Path
import re
import sqlite3
from contextlib import contextmanager
from uuid import uuid4

from . import write_context
from .config import AUTH_TOKEN


class PlanError(ValueError):
    """An actionable plan conflict, not a reason to retry a write."""


def database_path() -> Path:
    override = os.getenv("GHIDRA_MCP_WRITE_PLAN_DB")
    if override:
        return Path(override).expanduser().absolute()
    root = Path(os.getenv("XDG_STATE_HOME") or Path.home() / ".local" / "state")
    return root / "ghidra-mcp" / "write-plans.sqlite3"


def reject_credentials(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if any(word in key.lower() for word in ("token", "password", "authorization", "credential", "secret")):
                raise PlanError("Credentials and protocol capabilities must not be stored in plans")
            reject_credentials(item)
    elif isinstance(value, list):
        for item in value:
            reject_credentials(item)
    elif isinstance(value, str):
        if any(secret and secret in value for secret in (AUTH_TOKEN, write_context.current_token())):
            raise PlanError("Credentials and protocol capabilities must not be stored in plans")


def exact_project_path(path, label="path"):
    if not isinstance(path, str) or not path.startswith("/") or any(p in (".", "..", "") for p in path[1:].split("/")):
        raise PlanError(label + " must be an exact absolute project file path")
    return path


def validate_plan(plan):
    if not isinstance(plan, dict):
        raise PlanError("plan must be an object")
    reject_credentials(plan)
    allowed = {"plan_id", "expected_revision", "owner", "program_path", "file_id", "base_version", "notes", "evidence", "batches"}
    if set(plan) - allowed:
        raise PlanError("Unknown plan fields")
    exact_project_path(plan.get("program_path", ""), "program_path")
    if not isinstance(plan.get("file_id"), str) or not plan["file_id"]:
        raise PlanError("An authoritative file_id is required")
    if type(plan.get("base_version")) is not int or plan["base_version"] < 1:
        raise PlanError("base_version must be the analyzed repository version")
    if "owner" not in plan:
        plan = {**plan, "owner": "write-plan"}
    if not isinstance(plan["owner"], str) or not plan["owner"].strip():
        raise PlanError("owner must be a nonempty diagnostic label")
    batches = plan.get("batches")
    if not isinstance(batches, list) or not batches:
        raise PlanError("Provide at least one coherent batch")
    seen = set()
    for batch in batches:
        if not isinstance(batch, dict) or set(batch) != {"id", "operations"}:
            raise PlanError("Each batch needs id and operations")
        _identifier(batch["id"])
        if batch["id"] in seen:
            raise PlanError("Duplicate batch id")
        seen.add(batch["id"])
        if not isinstance(batch["operations"], list) or not batch["operations"]:
            raise PlanError("Empty coherent batch")
        steps = set()
        for op in batch["operations"]:
            if not isinstance(op, dict) or set(op) != {"id", "endpoint", "arguments"}:
                raise PlanError("Each operation needs id, endpoint and arguments")
            _identifier(op["id"])
            if op["id"] in steps or op["id"].startswith("$"):
                raise PlanError("Duplicate or reserved operation id")
            steps.add(op["id"])
            if not isinstance(op["arguments"], dict) or not isinstance(op["endpoint"], str):
                raise PlanError("Invalid operation arguments or endpoint")
    return {k: v for k, v in plan.items() if k not in ("plan_id", "expected_revision")}


def _identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", value):
        raise PlanError("IDs must contain 1..128 letters, digits, underscores, dots or hyphens")


class PlanStore:
    def __init__(self, path=None):
        self.path = Path(path) if path is not None else database_path()
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name != "nt" and self.path.parent.stat().st_mode & 0o077:
            raise PlanError("Write-plan database requires a private directory (mode 0700)")
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
        os.close(fd)
        if os.name != "nt":
            directory = os.open(self.path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        os.chmod(self.path, 0o600)
        with self.connection() as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS plans (id TEXT PRIMARY KEY, revision INTEGER NOT NULL, proposal TEXT NOT NULL, journal TEXT NOT NULL)")

    @contextmanager
    def connection(self):
        conn = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    @contextmanager
    def execution(self, plan_id):
        """OS-owned lock vanishes on process death; journal markers do not."""
        _identifier(plan_id)
        lock_path = self.path.with_name(self.path.name + "." + plan_id + ".lock")
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            if os.name == "nt":
                import msvcrt
                if not os.fstat(fd).st_size:
                    os.write(fd, b"0")
                os.lseek(fd, 0, os.SEEK_SET)
                try:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                except OSError as exc:
                    raise PlanError("Plan is being applied or edited by another caller") from exc
            else:
                import fcntl
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError as exc:
                    raise PlanError("Plan is being applied or edited by another caller") from exc
            yield
        finally:
            os.close(fd)

    def get(self, plan_id):
        _identifier(plan_id)
        with self.connection() as conn:
            row = conn.execute("SELECT revision, proposal, journal FROM plans WHERE id=?", (plan_id,)).fetchone()
        if row is None:
            raise PlanError("Unknown plan_id")
        return {"plan_id": plan_id, "revision": row[0], "plan": json.loads(row[1]), "journal": json.loads(row[2])}

    def save(self, plan):
        proposal = validate_plan(plan)
        plan_id = plan.get("plan_id") or uuid4().hex
        _identifier(plan_id)
        with self.execution(plan_id), self.connection() as conn:
            row = conn.execute("SELECT revision, journal, proposal FROM plans WHERE id=?", (plan_id,)).fetchone()
            journal = {"state": "proposed"}
            if row:
                if plan.get("expected_revision") != row[0]:
                    raise PlanError("Revision conflict; fetch and review the current plan")
                previous = json.loads(row[2])
                old_journal = json.loads(row[1])
                # Research notes remain editable, but execution proposals that
                # have actually started cannot be rewritten beneath the journal.
                started = any(
                    batch["state"] != "pending" or any(step["state"] != "pending" for step in batch["steps"].values())
                    for batch in old_journal.get("batches", {}).values()
                )
                core = {"program_path", "file_id", "base_version", "batches"}
                if started:
                    if any(proposal[key] != previous[key] for key in core):
                        raise PlanError("Started execution proposals are immutable; create a new plan")
                    journal = old_journal
                revision = row[0] + 1
            else:
                if plan.get("plan_id") or plan.get("expected_revision") is not None:
                    raise PlanError("Cannot update an unknown plan")
                revision = 1
            conn.execute("INSERT OR REPLACE INTO plans VALUES (?,?,?,?)", (plan_id, revision, json.dumps(proposal), json.dumps(journal)))
        return self.get(plan_id)

    def revise(self, document):
        """Compare-and-swap an audited argument revision: proposal AND journal, one revision."""
        reject_credentials(document)
        with self.connection() as conn:
            cursor = conn.execute(
                "UPDATE plans SET proposal=?, journal=?, revision=revision+1 WHERE id=? AND revision=?",
                (json.dumps(document["plan"]), json.dumps(document["journal"]), document["plan_id"], document["revision"]))
            if cursor.rowcount != 1:
                raise PlanError("Revision conflict while recording revision")
        document["revision"] += 1

    def record(self, document):
        reject_credentials(document)
        with self.connection() as conn:
            cursor = conn.execute("UPDATE plans SET journal=?, revision=revision+1 WHERE id=? AND revision=?", (json.dumps(document["journal"]), document["plan_id"], document["revision"]))
            if cursor.rowcount != 1:
                raise PlanError("Revision conflict while recording execution")
        document["revision"] += 1
