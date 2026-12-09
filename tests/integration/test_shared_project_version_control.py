"""Opt-in shared-server regression using only synthetic programs and disposable identities.

Build test classes, then run this file with GHIDRA_HOME and
GHIDRA_SHARED_TEST_CLASSPATH (test-classes, classes and the SDK runtime jars).
Set GHIDRA_SHARED_TEST_BRIDGE_DEPS to isolated MCP dependencies when the host Python lacks them. The
harness copies them into its own temporary directory and starts every Python child with -B (bridge_deps.py);
the given directory, possibly a verified read-only release, is only read.
Before unshare, export GHIDRA_SHARED_TEST_HOST_NETNS=$(stat -Lc %i /proc/self/ns/net).
Linux: unshare -Urn sh -c 'ip link set lo up; python3 tests/integration/test_shared_project_version_control.py'
The runner refuses the host network namespace. TKE_SCRATCH optionally selects the temporary parent.
No existing server, client project, firmware or installed MCP extension is used.
"""

import concurrent.futures
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
import urllib.error
import urllib.parse
import urllib.request

sys.dont_write_bytecode = True  # the harness may run with a read-only release on its PYTHONPATH (#1272)

import bridge_deps  # noqa: E402
from stalled_route import StalledRoute  # noqa: E402


@unittest.skipUnless(os.environ.get("GHIDRA_SHARED_TEST_CLASSPATH"), "opt-in SDK integration fixture")
class TestSharedProjectVersionControl(unittest.TestCase):
    def setUp(self):
        cls = type(self)
        host_namespace = os.environ.get("GHIDRA_SHARED_TEST_HOST_NETNS")
        if not host_namespace or str(os.stat("/proc/self/ns/net").st_ino) == host_namespace:
            raise RuntimeError("Record the host network namespace before unshare; never test on the host network")
        cls.processes = {}
        cls.tokens = {}
        cls.logs = []
        cls.http_timeout = 15
        cls.route = StalledRoute()
        cls.temporary = tempfile.TemporaryDirectory(prefix="ghidra-mcp-shared-", dir=os.environ.get("TKE_SCRATCH"))
        cls.root = Path(cls.temporary.name)
        cls.control = cls.root / "server-control"
        cls.control.mkdir()
        self.addCleanup(cls.cleanup)
        self.addCleanup(cls.route.reset)
        cls.passwords = {role: secrets.token_hex(24) for role in ("admin", "a", "b", "reader")}
        password_file = cls.root / "passwords.json"
        password_file.write_text(json.dumps(cls.passwords))
        password_file.chmod(0o600)
        cls.cp = os.environ["GHIDRA_SHARED_TEST_CLASSPATH"]
        cls.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        cls.run_java("users", "com.xebyte.fixtures.SharedProjectFixture", str(cls.root), "users")
        cls.start_repository()
        cls.wait_for(lambda: all("fixture_" + r in (cls.root / "repositories/users").read_text()
                                for r in cls.passwords), "synthetic server accounts")
        cls.run_java("bootstrap", "com.xebyte.fixtures.SharedProjectFixture", str(cls.root), "bootstrap")
        for role in ("a", "b", "reader"):
            cls.start_client(role)

    @classmethod
    def start_repository(cls):
        # The stock GhidraServer, plus a control directory that makes it dispose a client's handle on request.
        cls.start("server", "com.xebyte.fixtures.DisposingGhidraServer", str(cls.control), "-a0", "-u", "-e0",
                  "-ip", "127.0.0.1", "-i", "127.0.0.1", "-p18100", str(cls.root / "repositories"))
        cls.wait_for(lambda: "Registered Ghidra Server" in (cls.root / "server.log").read_text(),
                     "repository RMI registration")

    @classmethod
    def java_command(cls, role, main, *args):
        config = cls.root / ("config-" + role)
        cache = cls.root / ("cache-" + role)
        runtime = cls.root / ("runtime-" + role)
        runtime.mkdir(exist_ok=True, mode=0o700)
        env = dict(os.environ)
        env.update(XDG_CONFIG_HOME=str(config), XDG_CACHE_HOME=str(cache), XDG_RUNTIME_DIR=str(runtime))
        env["GHIDRA_MCP_CHECKPOINT_DIR"] = str(cls.root / ("checkpoints-" + role))
        # Do not inherit production MCP authentication, script or project-root settings.
        for name in ("GHIDRA_MCP_AUTH_TOKEN", "GHIDRA_MCP_PROJECT_FOLDER", "GHIDRA_MCP_FILE_ROOT",
                     "GHIDRA_MCP_ALLOW_SCRIPTS", "GHIDRA_MCP_SOCKET_DIR"):
            env.pop(name, None)
        if role in cls.passwords:
            env.update(GHIDRA_SERVER_HOST="127.0.0.1", GHIDRA_SERVER_PORT="18100",
                       GHIDRA_SERVER_USER="fixture_" + role, GHIDRA_SERVER_PASSWORD=cls.passwords[role])
        return ["java", "-Xmx512m", "-Djava.awt.headless=true", "-Duser.home=" + str(cls.root / ("home-" + role)),
                "-Dghidra.home=" + os.environ["GHIDRA_HOME"], "-cp", cls.cp, main, *args], env

    @classmethod
    def run_java(cls, role, main, *args):
        command, env = cls.java_command(role, main, *args)
        result = subprocess.run(command, env=env, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=20)
        if result.returncode:
            raise AssertionError(result.stdout)
        return result.stdout

    @classmethod
    def start(cls, role, main, *args):
        command, env = cls.java_command(role, main, *args)
        log = (cls.root / (role + ".log")).open("w+")
        cls.logs.append(log)
        cls.processes[role] = subprocess.Popen(command, env=env, stdout=log, stderr=subprocess.STDOUT)

    @classmethod
    def start_client(cls, role, acquire=True, *, preserve_struct_field_names=False):
        port = {"a": 18201, "b": 18202, "reader": 18203}[role]
        launch_args = ["--port", str(port), "--bind", "127.0.0.1",
                       "--project", str(cls.root / "clients" / role / "client.gpr")]
        if preserve_struct_field_names:
            launch_args.append("--preserve-struct-field-names")
        cls.start(role, "com.xebyte.headless.GhidraMCPHeadlessServer", *launch_args)
        cls.wait_for(lambda: cls.call(role, "/health").get("status") == "healthy", role + " MCP health")
        info = cls.call(role, "/get_project_info")
        if not info.get("project_server_bound"):
            raise AssertionError(info)
        if acquire:
            cls.acquire_batch(role)

    @classmethod
    def acquire_batch(cls, role, owner=None, ttl=300, recover=False):
        result = cls.call(role, "/begin_write_batch", {
            "owner": owner or "fixture_actor_" + role, "ttl_seconds": ttl, "recover": recover
        }, write_token="")
        if not result.get("success") or not result.get("write_token"):
            raise AssertionError(result)
        cls.tokens[role] = result["write_token"]
        return result

    @classmethod
    def wait_for(cls, predicate, label, timeout=20):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                if predicate():
                    return
            except (OSError, urllib.error.URLError):
                pass
            failed = [role for role, process in cls.processes.items() if process.poll() is not None]
            if failed:
                raise AssertionError("Fixture process failed: " + str(failed) + "\n" + cls.log_text())
            time.sleep(0.05)
        raise AssertionError("Timed out: " + label + "\n" + cls.log_text())

    @classmethod
    def call(cls, role, endpoint, body=None, write_token=None, **query):
        return cls.call_response(role, endpoint, body, write_token, **query)[1]

    @classmethod
    def call_response(cls, role, endpoint, body=None, write_token=None, **query):
        port = {"a": 18201, "b": 18202, "reader": 18203}[role]
        url = "http://127.0.0.1:" + str(port) + endpoint
        if query:
            url += "?" + urllib.parse.urlencode(query)
        data = None if body is None else json.dumps(body).encode()
        headers = {"Content-Type": "application/json"}
        token = cls.tokens.get(role) if write_token is None else write_token
        if token:
            headers["X-Ghidra-Write-Token"] = token
        request = urllib.request.Request(url, data=data, headers=headers)
        try:
            response = cls.opener.open(request, timeout=cls.http_timeout)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            status = response.status
            text = response.read().decode()
        try:
            return status, json.loads(text)
        except json.JSONDecodeError:
            return status, {"text": text}

    @classmethod
    def log_text(cls):
        return "\n".join(p.read_text() for p in cls.root.glob("*.log"))

    @classmethod
    def cleanup(cls):
        for process in cls.processes.values():
            if process.poll() is None:
                process.terminate()
        for process in cls.processes.values():
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        for log in cls.logs:
            log.close()
        cls.temporary.cleanup()

    def ok(self, result):
        self.assertTrue(result.get("success"), result)
        self.assertNotIn("error", result)
        return result

    def denied(self, result):
        self.assertFalse(result.get("success", False), result)
        self.assertIn("error", result)
        self.assertNotEqual(result.get("status"), "checked_out", result)
        return result

    def load(self, role, path="/Alpha"):
        return self.ok(self.call(role, "/load_program_from_project", {"path": path}))

    def checkout(self, role, path="/Alpha", repo="mcp_fixture"):
        return self.call(role, "/server/version_control/checkout", {"repo": repo, "path": path})

    def name(self, role, program="Alpha"):
        return json.dumps(self.call(role, "/get_function_by_address", address="1000", program=program))

    def rename(self, role, name):
        result = self.call(role, "/rename_function_by_address",
                           {"function_address": "1000", "new_name": name}, program="Alpha")
        self.assertNotIn("error", result, result)
        self.assertIn(name, self.name(role))

    def verify_real_bridge(self):
        env = bridge_deps.environment(os.environ, bridge_deps.dependencies())
        probe = Path(__file__).with_name("shared_bridge_probe.py")
        result = subprocess.run(bridge_deps.command(probe), env=env, text=True,
                                input=json.dumps({"url": "http://127.0.0.1:18201", "token": self.tokens["a"]}),
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=20)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("GetBridgeValue", self.name("a", "Gamma"))

    def plan_probe(self, mode, **arguments):
        env = bridge_deps.environment(os.environ, bridge_deps.dependencies())
        env["GHIDRA_MCP_WRITE_PLAN_DB"] = str(self.root / "bridge-state" / "write-plans.sqlite3")
        probe = Path(__file__).with_name("write_plan_probe.py")
        result = subprocess.run(bridge_deps.command(probe), env=env, text=True,
                                input=json.dumps({"url": "http://127.0.0.1:18201", "mode": mode, **arguments}),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=35)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return json.loads(result.stdout)

    def verify_durable_write_plans(self):
        self.load("a", "/Delta")  # Prepare a read snapshot without taking a native checkout.
        self.ok(self.call("a", "/end_write_batch", {"write_token": self.tokens["a"]}))
        self.tokens["a"] = ""
        created = self.plan_probe("create")
        # Each probe is a new bridge process: proposals must survive the research task exiting.
        loaded = self.plan_probe("get", plan_id=created["plan_id"])
        self.assertEqual(loaded["plan"]["notes"], created["notes"])
        holder = self.acquire_batch("a", owner="synthetic_current_holder")["write_token"]
        refused = self.denied(self.call("a", "/begin_write_batch", {
            "owner": "synthetic_abandoned_waiter"}, write_token=""))
        self.assertEqual(refused["code"], "write_batch_busy")
        self.ok(self.call("a", "/end_write_batch", {"write_token": holder}))
        self.tokens["a"] = ""
        queued = self.call("a", "/get_write_batch_status")
        self.assertEqual(queued["state"], "idle")
        self.assertEqual(queued["waiting_owners"], ["synthetic_abandoned_waiter"])
        # The bridge must take its own lease, not take over the abandoned turn.
        applied = self.plan_probe("apply", plan_id=created["plan_id"])
        self.assertTrue(applied["success"], applied)
        self.assertEqual(applied["code"], "completed", applied)
        self.assertFalse(self.call("a", "/get_write_batch_status")["waiting_owners"])
        reread = self.plan_probe("get", plan_id=created["plan_id"])
        self.assertEqual(reread["journal"]["state"], "completed", reread)
        status = self.ok(self.call("a", "/get_program_version_control_status", path="/Delta"))
        self.assertEqual(status["server_version"], created["base_version"] + 1, status)
        self.assertFalse(status["checked_out"], status)
        self.assertEqual(self.call("a", "/get_write_batch_status")["state"], "idle")
        self.load("b", "/Delta")
        self.assertIn("GetPlannedValue", self.name("b", "Delta"))
        self.assertIn("int GetPlannedValue(int value)", self.name("b", "Delta"))

        stale = self.plan_probe("apply", plan_id=created["stale_plan_id"])
        self.assertFalse(stale["success"], stale)
        self.assertEqual(stale["code"], "needs_review", stale)
        unchanged = self.ok(self.call("a", "/get_program_version_control_status", path="/Delta"))
        self.assertEqual(unchanged["server_version"], status["server_version"], unchanged)
        self.assertFalse(unchanged["checked_out"], unchanged)
        self.assertIn("GetPlannedValue", self.name("b", "Delta"))
        self.acquire_batch("a")

    def verify_durable_response_contract(self):
        from bridge_mcp_ghidra.write_plan_backend import ALLOWED_OPERATIONS
        from durable_datatype_cases import datatype_cases
        from durable_symbol_comment_cases import symbol_comment_cases

        self.ok(self.checkout("a", "/Contract"))
        self.load("a", "/Contract")
        checked = set()

        def check(endpoint, good, bad):
            with self.subTest(endpoint=endpoint):
                status, reply = self.call_response("a", "/" + endpoint, good, program="Contract")
                self.assertIsInstance(reply, dict)
                self.assertEqual(status, 200, reply)
                self.assertTrue(reply.get("success") is True or reply.get("status") == "success", reply)
                self.assertFalse(reply.get("error") or reply.get("errors"), reply)
                _, reply = self.call_response("a", "/" + endpoint, bad, program="Contract")
                self.assertIsInstance(reply, dict)
                self.assertTrue(reply.get("success") is False or reply.get("error"), reply)
                checked.add(endpoint)

        entry = {"function_address": "1000"}
        missing = {"function_address": "9999"}
        check("rename_function",
              {"oldName": "GetInitialValue", "newName": "GetIntermediateValue"},
              {"oldName": "GetMissingFunction", "newName": "GetUnusedValue"})
        check("rename_function_by_address", {**entry, "new_name": "GetContractValue"},
              {**missing, "new_name": "GetUnusedValue"})
        check("set_function_prototype", {**entry, "prototype": "int parseOnly(int value)"},
              {**missing, "prototype": "int parseOnly(int value)"})
        self.assertIn("int GetContractValue(int value)", self.name("a", "Contract"))
        check("rename_variable", {**entry, "oldName": "value", "newName": "item"},
              {**entry, "oldName": "missing", "newName": "unused"})
        check("rename_variables", {**entry, "variable_renames": {"item": "count"}, "force_individual": True},
              {**entry, "variable_renames": {"missing": "unused"}, "force_individual": True})
        check("rename_variables", {**entry, "variable_renames": {"count": "argCount"}},
              {**entry, "variable_renames": {"missing": "unused"}})
        check("set_local_variable_type", {**entry, "variableName": "argCount", "newType": "short"},
              {**missing, "variable_name": "argCount", "new_type": "short"})
        check("set_parameter_type", {**entry, "parameter_name": "argCount", "new_type": "int"},
              {**missing, "parameter_name": "argCount", "new_type": "int"})
        check("set_decompiler_variable_type", {**entry, "variable_name": "argCount", "new_type": "uint"},
              {**missing, "variable_name": "argCount", "new_type": "uint"})
        check("set_variables", {**entry, "variables": {"argCount": {"type": "int"}}},
              {**missing, "variables": {"argCount": {"type": "int"}}})
        check("create_struct", {"name": "DurableContractClass", "fields": [{"name": "member", "type": "int"}]},
              {"name": "DurableContractClass", "fields": []})
        check("set_function_prototype",
              {**entry, "prototype": "int parseOnly(int argCount)", "calling_convention": "__thiscall"},
              {**missing, "prototype": "int parseOnly(int argCount)"})
        check("set_function_this_type", {**entry, "this_type": "DurableContractClass *"},
              {**entry, "this_type": "int *"})
        check("create_function", {"address": "1020", "name": "ContractDirectFunction"}, {"address": "9999"})
        check("delete_function", {"address": "1020"}, {"address": "9999"})
        repair = {"entry": "1021", "expected_ranges": [], "ranges": [{"start": "1021", "end": "1021"}],
                  "name": "ContractRepairedFunction"}
        check("repair_function_boundaries", {"changes": [repair]}, {"changes": [repair]})
        symbol_comment_cases(check)
        datatype_cases(check)
        self.assertEqual(checked, ALLOWED_OPERATIONS)
        self.ok(self.call("a", "/server/version_control/undo_checkout",
                          {"path": "/Contract", "keep": False}))

    def verify_write_batch_fencing(self):
        original = self.tokens["a"]
        self.denied(self.call("a", "/begin_write_batch", {"owner": "short_actor"}))
        self.denied(self.call("a", "/load_program_from_project", {"path": "/Gamma"}, write_token=""))
        self.denied(self.call("a", "/load_program_from_project", {"path": "/Gamma"}, write_token="wrong-token"))
        self.load("a", "/Gamma")
        self.denied(self.call("a", "/rename_function_by_address", {
            "function_address": "9999", "new_name": "GetInvalidValue"
        }, program="Gamma"))
        self.ok(self.checkout("a", "/Gamma"))  # A failed operation must release its admission ticket.
        self.verify_real_bridge()
        self.ok(self.call("a", "/end_write_batch", {"write_token": original}))
        self.denied(self.call("a", "/begin_write_batch", {"owner": "short_actor"}))
        short = self.acquire_batch("a", owner="short_actor", ttl=2, recover=True)["write_token"]
        renamed = self.call("a", "/rename_function_by_address", {
            "function_address": "1000", "new_name": "GetAbandonedValue"
        }, program="Gamma")
        self.assertNotIn("error", renamed)
        self.assertIn("GetAbandonedValue", self.name("a", "Gamma"))
        self.ok(self.call("a", "/renew_write_batch", {"write_token": short, "ttl_seconds": 4}))
        time.sleep(2.1)
        status = self.ok(self.call("a", "/get_write_batch_status", write_token=""))
        self.assertEqual(status["state"], "active")  # Renewal follows completed work, not wall-clock age.
        self.assertNotIn(short, json.dumps(status))
        self.call("a", "/renew_write_batch", {"write_token": short, "ttl_seconds": 4})
        self.denied(self.call("a", "/save_program", write_token="", program="Gamma"))
        self.denied(self.call("a", "/save_all_programs", write_token="wrong-token"))
        self.denied(self.call("a", "/switch_program", write_token="", name="Gamma"))
        self.denied(self.call("a", "/open_program", write_token="", name="Gamma"))
        time.sleep(2.1)
        self.denied(self.call("a", "/save_program", write_token=short, program="Gamma"))
        self.denied(self.call("a", "/renew_write_batch", {"write_token": short, "ttl_seconds": 120}))
        pending = self.denied(self.call("a", "/begin_write_batch", {"owner": "successor"}, write_token=""))
        self.assertIn("/Gamma", json.dumps(pending))
        replacement = self.acquire_batch("a", owner="successor", recover=True)["write_token"]
        self.assertNotEqual(short, replacement)
        self.denied(self.call("a", "/end_write_batch", {"write_token": short}, write_token=short))
        self.denied(self.call("a", "/rename_function_by_address", {
            "function_address": "1000", "new_name": "GetStaleValue"
        }, program="Gamma", write_token=short))
        self.assertIn("GetAbandonedValue", self.name("a", "Gamma"))
        self.load("b", "/Gamma")
        self.assertIn("GetInitialValue", self.name("b", "Gamma"))  # Expiry never publishes.
        self.denied(self.checkout("b", "/Gamma"))  # Or drops the native Ghidra checkout.
        self.call("a", "/save_program", program="Gamma")
        self.ok(self.call("a", "/server/version_control/undo_checkout", {"path": "/Gamma", "keep": False}))
        self.ok(self.call("a", "/end_write_batch", {"write_token": replacement}))
        idle = self.acquire_batch("a", owner="forgotten_idle_actor", ttl=1)["write_token"]
        time.sleep(1.1)
        self.acquire_batch("a", owner="next_actor")  # No pending work: no manual unlock needed.
        self.denied(self.call("a", "/end_write_batch", {"write_token": idle}, write_token=idle))

    def test_two_clients_publish_refresh_undo_and_recover(self):
        self.verify_durable_write_plans()
        self.verify_durable_response_contract()
        self.verify_write_batch_fencing()
        self.load("a")
        self.load("b")
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            reads = list(pool.map(self.name, ("a", "b")))
            decompilations = list(pool.map(
                lambda role: self.call(role, "/decompile_function", address="1000", program="Alpha"),
                ("a", "b")))
        for value in reads:
            self.assertIn("GetInitialValue", value)
        for value in decompilations:
            self.assertIn("GetInitialValue", json.dumps(value))
        self.denied(self.checkout("a", repo="wrong_repository"))
        self.denied(self.checkout("a", path="/missing"))
        self.denied(self.checkout("reader"))
        self.ok(self.checkout("a"))
        self.denied(self.checkout("b"))
        self.ok(self.checkout("b", "/Beta"))
        status = self.ok(self.call("b", "/get_program_version_control_status", path="/Alpha"))
        self.assertIn("fixture_a", json.dumps(status))
        self.ok(self.call("b", "/server/version_control/undo_checkout", {"repo": "mcp_fixture", "path": "/Beta"}))
        self.load("a")  # Checkout and repeated load must not leak/duplicate consumers.
        self.rename("a", "GetPublishedValue")
        self.denied(self.call("a", "/update_program", {"path": "/Alpha"}))
        published = self.ok(self.call("a", "/checkin_program", {"path": "/Alpha", "comment": "Publish synthetic edit"}))
        self.assertTrue(published["version_bumped"], published)
        self.assertFalse(published["checked_out"], published)
        self.assertIn("GetInitialValue", self.name("b"))
        self.ok(self.call("b", "/update_program", {"path": "/Alpha"}))
        self.assertIn("GetPublishedValue", self.name("b"))
        self.assertIn("GetPublishedValue", json.dumps(
            self.call("b", "/decompile_function", address="1000", program="Alpha")))
        self.ok(self.call("b", "/update_program", {"path": "/Alpha"}))

        # Saved checkout edits cannot be overwritten by update; undo keeps a private copy by default.
        self.ok(self.checkout("a"))
        self.load("a")
        self.rename("a", "GetPrivateValue")
        self.denied(self.call("a", "/update_program", {"path": "/Alpha"}))
        undone = self.ok(self.call("a", "/server/version_control/undo_checkout", {"path": "/Alpha"}))
        self.assertTrue(undone["keep_copy"], undone)
        self.assertTrue(undone["keep_path"], undone)
        # Keep copies retain the embedded program name; never replace an unrelated open file.
        self.denied(self.call("a", "/load_program_from_project", {"path": undone["keep_path"]}))
        self.assertIn("GetPublishedValue", self.name("a"))
        self.call("a", "/close_program", {"name": "Alpha"})
        kept = self.load("a", undone["keep_path"])
        self.assertIn("GetPrivateValue", self.name("a", kept["program"]))
        self.call("a", "/close_program", {"name": kept["program"]})
        self.load("a")
        self.assertIn("GetPublishedValue", self.name("a"))
        self.ok(self.checkout("b"))
        self.ok(self.call("b", "/server/version_control/undo_checkout", {"path": "/Alpha", "keep": False}))

        # Publishing while keeping checkout must retain the owner's exclusive lock.
        self.ok(self.checkout("a"))
        self.load("a")
        self.rename("a", "GetRetainedValue")
        retained = self.ok(self.call("a", "/checkin_program", {
            "path": "/Alpha", "comment": "Retain synthetic checkout", "keep_checked_out": True}))
        self.assertTrue(retained["version_bumped"], retained)
        self.assertTrue(retained["checked_out"], retained)
        self.denied(self.checkout("b"))
        self.ok(self.call("a", "/server/version_control/undo_checkout", {"path": "/Alpha", "keep": False}))

        # Automatic checkpoint before acknowledgement must preserve this edit across a crash.
        self.ok(self.checkout("a"))
        self.load("a")
        self.rename("a", "GetRecoveredValue")
        self.processes["a"].kill()
        self.processes["a"].wait()
        self.denied(self.checkout("b"))
        previous_token = self.tokens["a"]
        self.start_client("a", acquire=False)
        self.denied(self.call("a", "/load_program_from_project", {"path": "/Alpha"}, write_token=previous_token))
        pending = self.denied(self.call("a", "/begin_write_batch", {"owner": "after_restart"}, write_token=""))
        self.assertIn("/Alpha", json.dumps(pending))
        self.acquire_batch("a", owner="after_restart", recover=True)
        self.load("a")
        self.assertIn("GetRecoveredValue", self.name("a"))
        recovered = self.ok(self.call("a", "/server/version_control/checkin",
                                      {"repo": "mcp_fixture", "path": "/Alpha", "comment": "Recovered saved edit"}))
        self.assertTrue(recovered["version_bumped"], recovered)
        self.assertFalse(recovered["checked_out"], recovered)
        self.ok(self.call("b", "/update_program", {"path": "/Alpha"}))
        self.assertIn("GetRecoveredValue", self.name("b"))
        self.ok(self.checkout("b"))
        self.ok(self.call("b", "/server/version_control/undo_checkout", {"path": "/Alpha", "keep": False}))
        self.denied(self.call("a", "/update_program", {"path": "/missing"}))
        self.ok(self.call("b", "/close_project", {}))
        local = str(self.root / "clients/local/client.gpr")
        self.ok(self.call("b", "/open_project", {"path": local}))
        self.denied(self.checkout("b"))

    def test_checkin_publishes_exactly_the_saved_changes(self):
        """A checkout without a saved change publishes nothing; a changed one exactly one version."""
        def server_version(path):
            return self.ok(self.call("a", "/get_program_version_control_status", path=path))["server_version"]

        def release(path):
            self.ok(self.call("a", "/server/version_control/undo_checkout", {"path": path, "keep": False}))

        # Check-in straight after checkout.
        base = server_version("/Alpha")
        self.ok(self.checkout("a", "/Alpha"))
        refused = self.denied(self.call("a", "/checkin_program", {"path": "/Alpha", "comment": "empty"}))
        self.assertEqual(refused["code"], "no_changes_since_checkout", refused)
        self.assertIs(refused["mutation_applied"], False, refused)
        self.assertIn("undo_checkout", refused["hint"], refused)
        self.assertEqual(server_version("/Alpha"), base)
        release("/Alpha")

        # The sequence of the first shared write test (#1087): open the checked-out file, a write
        # that changes nothing, an explicit save_program, then check in. Opening the file for
        # update used to leave the Program marked changed, so save_program wrote a local version
        # and the check-in published it as a new, identical server version.
        base = server_version("/Beta")
        self.ok(self.checkout("a", "/Beta"))
        self.load("a", "/Beta")
        self.call("a", "/rename_function_by_address",
                  {"function_address": "1000", "new_name": "GetInitialValue"}, program="Beta")
        saved = self.ok(self.call("a", "/save_program", program="Beta"))
        self.assertIs(saved["saved"], False, saved)
        status = self.ok(self.call("a", "/get_program_version_control_status", path="/Beta"))
        self.assertFalse(status["modified_since_checkout"], status)
        refused = self.denied(self.call("a", "/checkin_program", {"path": "/Beta", "comment": "empty"}))
        self.assertEqual(refused["code"], "no_changes_since_checkout", refused)
        self.assertEqual(refused["version"], base, refused)
        self.assertFalse(refused["version_bumped"], refused)
        self.assertEqual(server_version("/Beta"), base)
        self.ok(self.call("a", "/save_all_programs"))
        self.denied(self.call("a", "/checkin_program", {"path": "/Beta", "comment": "empty"}))
        self.assertEqual(server_version("/Beta"), base)
        release("/Beta")

        # The same sequence with a real edit creates exactly one version.
        base = server_version("/Gamma")
        self.ok(self.checkout("a", "/Gamma"))
        self.load("a", "/Gamma")
        renamed = self.call("a", "/rename_function_by_address",
                            {"function_address": "1000", "new_name": "GetEditedValue"}, program="Gamma")
        self.assertNotIn("error", renamed, renamed)
        # The write batch checkpoints the edit itself, so the explicit save has nothing left to write.
        self.ok(self.call("a", "/save_program", program="Gamma"))
        status = self.ok(self.call("a", "/get_program_version_control_status", path="/Gamma"))
        self.assertTrue(status["modified_since_checkout"], status)
        published = self.ok(self.call("a", "/checkin_program", {"path": "/Gamma", "comment": "one version"}))
        self.assertEqual((published["version_before"], published["version"]), (base, base + 1), published)
        self.assertTrue(published["version_bumped"], published)
        self.assertEqual(server_version("/Gamma"), base + 1)

    def test_sparse_structs_and_project_field_naming(self):
        clients = self.root / "clients"
        project_a = clients / "a" / "client.gpr"
        config = project_a.with_suffix(".rep") / ".ghidra-mcp" / "conventions.json"
        config.parent.mkdir()
        config.write_text(json.dumps({"hungarian": {"auto_fix_struct_fields": False}}))
        process = self.processes["a"]
        process.terminate()
        process.wait(timeout=15)
        self.start_client("a")
        self.assertIs(self.call("a", "/health")["struct_field_auto_fix"], False)

        program_path = "/Contract"
        program = program_path[1:]

        def write(endpoint, body):
            return self.call("a", endpoint, body, program=program)

        def layout(name, role="a"):
            text = self.call(role, "/get_struct_layout", struct_name=name, program=program)["text"]
            fields = {}
            for line in text.splitlines():
                cells = [cell.strip() for cell in line.split("|")]
                if len(cells) == 4 and cells[0].isdigit() and cells[3] != "(unnamed)":
                    fields[cells[3]] = int(cells[0])
            return fields, text

        self.ok(self.checkout("a", program_path))
        self.load("a", program_path)
        sparse = [{"name": "m_pCallAPI", "type": "void *", "offset": 0},
                  {"name": "hStack", "type": "void *", "offset": 272}]
        self.ok(write("/create_struct", {"name": "SparseCreated", "fields": sparse}))
        self.assertEqual(layout("SparseCreated")[0], {"m_pCallAPI": 0, "hStack": 272})
        self.ok(write("/recreate_struct", {
            "name": "SparseRecreated", "size": 1844,
            # Coexist with the string-valued alias used by older clients.
            "fields": [*sparse, {"name": "st_gid", "type": "uint", "field_offset": "300"}],
        }))
        self.ok(write("/add_struct_field", {
            "struct_name": "SparseRecreated", "field_name": "m_bManualReset",
            "field_type": "int", "offset": 28,
        }))
        self.ok(write("/modify_struct_field", {
            "struct_name": "SparseRecreated", "field_name": "hStack", "new_name": "hMutex",
        }))
        expected = {"m_pCallAPI": 0, "m_bManualReset": 28, "hMutex": 272, "st_gid": 300}
        fields, text = layout("SparseRecreated")
        self.assertEqual(fields, expected)
        self.assertIn("Size: 1844 bytes", text)
        self.ok(write("/recreate_struct", {"name": "AlignedSparse", "size": 96,
                "fields": [{"name": "tag", "type": "int", "offset": 0},
                           {"name": "tail", "type": "int", "offset": 88}]}))
        self.ok(write("/create_struct", {"name": "AlignmentUser",
                "fields": [{"name": "ptr", "type": "AlignedSparse *", "offset": 0}]}))
        _, unaligned = layout("AlignedSparse")
        _, pointer_user = layout("AlignmentUser")
        self.assertIn("Alignment: 1", unaligned)
        alignment = {"struct_path": "/AlignedSparse", "alignment": 8}
        self.ok(write("/set_struct_alignment", alignment))
        aligned = unaligned.replace("Alignment: 1\n", "Alignment: 8\n")
        self.assertEqual(layout("AlignedSparse")[1], aligned)
        for bad, reason in [(0, "invalid_alignment"), (3, "invalid_alignment"),
                            (64, "incompatible_layout")]:
            refusal = self.denied(write("/set_struct_alignment", {**alignment, "alignment": bad}))
            self.assertEqual(refusal["error"], reason)
            self.assertEqual(layout("AlignedSparse")[1], aligned)
        for offset in (-1, 3.5, "not-an-offset", 2**31):
            with self.subTest(offset=offset):
                failure = self.denied(write("/recreate_struct", {
                    "name": "SparseRecreated", "force": True,
                    "fields": [{"name": "bad", "type": "int", "offset": offset}],
                }))
                self.assertEqual(failure["error"], "invalid_fields", failure)
                self.assertEqual(layout("SparseRecreated")[0], expected)

        self.ok(self.call("a", "/checkin_program", {
            "path": program_path, "comment": "Verify sparse structure metadata",
            "keep_checked_out": False,
        }))
        self.load("b", program_path)
        self.assertEqual(layout("SparseRecreated", role="b")[0], expected)
        self.assertEqual(layout("AlignedSparse", role="b")[1], aligned)
        self.assertEqual(layout("AlignmentUser", role="b")[1], pointer_user)
        self.ok(self.call("b", "/close_project", {}))

        # Switch the same headless process to an unconfigured project, then back.
        # Default prefixing must apply there, without changing the committed names.
        self.ok(self.call("a", "/open_project", {"path": str(clients / "b" / "client.gpr")}))
        self.assertIs(self.call("a", "/health")["struct_field_auto_fix"], True)
        self.ok(self.checkout("a", program_path))
        self.load("a", program_path)
        self.ok(write("/create_struct", {"name": "DefaultNaming",
                                        "fields": [{"name": "mode_bits", "type": "uint"}]}))
        self.assertEqual(layout("DefaultNaming")[0], {"dwMode_bits": 0})
        self.ok(self.call("a", "/server/version_control/undo_checkout",
                          {"path": program_path, "keep": False}))
        self.ok(self.call("a", "/open_project", {"path": str(project_a)}))
        self.assertIs(self.call("a", "/health")["struct_field_auto_fix"], False)
        self.ok(self.checkout("a", program_path))
        self.load("a", program_path)
        self.ok(write("/create_struct", {"name": "ReopenedNaming",
                                        "fields": [{"name": "mode_bits", "type": "uint"}]}))
        self.assertEqual(layout("ReopenedNaming")[0], {"mode_bits": 0})
        self.ok(self.call("a", "/server/version_control/undo_checkout",
                          {"path": program_path, "keep": False}))

        # The launcher override wins even when a workstation opts back into prefixing.
        config.write_text(json.dumps({"hungarian": {"auto_fix_struct_fields": True}}))
        process = self.processes["a"]
        process.terminate()
        process.wait(timeout=15)
        self.start_client("a", preserve_struct_field_names=True)
        self.assertIs(self.call("a", "/health")["struct_field_auto_fix"], False)
        self.ok(self.checkout("a", program_path))
        self.load("a", program_path)
        self.ok(write("/create_struct", {"name": "LauncherNaming", "fields": sparse}))
        self.assertEqual(layout("LauncherNaming")[0], {"m_pCallAPI": 0, "hStack": 272})
        self.ok(self.call("a", "/server/version_control/undo_checkout",
                          {"path": program_path, "keep": False}))

    def test_fields_inside_padding_keep_layout_and_identity_across_checkin(self):
        """#1239: a field placed in padding replaces only its bytes, and replacing a layout keeps the type."""
        program_path = "/Contract"
        program = program_path[1:]

        def write(endpoint, body):
            return self.call("a", endpoint, body, program=program)

        def rows(name, role="a"):
            text = self.call(role, "/get_struct_layout", struct_name=name, program=program)["text"]
            table = []
            for line in text.splitlines():
                cells = [cell.strip() for cell in line.split("|")]
                if len(cells) == 4 and cells[0].isdigit():
                    table.append((int(cells[0]), int(cells[1]), cells[2], cells[3]))
            return table

        def uses(role="a"):
            """Everything that points at Manifest: a containing struct, a function and a global."""
            holder = self.call(role, "/get_struct_layout", struct_name="Holder", program=program)["text"]
            function = json.dumps(self.call(role, "/get_function_by_address", address="1000", program=program))
            data = json.dumps(self.call(role, "/list_data_items", program=program))
            return holder, function, data

        def assert_uses_survive(role="a"):
            holder, function, data = uses(role)
            self.assertNotIn("-BAD-", holder + function + data)
            self.assertRegex(holder, r"\|\s*Manifest\s*\|\s*inner")
            self.assertRegex(holder, r"\|\s*Manifest \*\s*\|\s*pManifest")
            self.assertIn("Manifest", function)
            self.assertIn("Manifest", data)

        initial = [(0, 4, "uint", "dwMagic"), (4, 4, "uint", "dwVersion"), (8, 24, "char[24]", "aName"),
                   (32, 32, "char[32]", "aPad"), (64, 4, "uint", "dwTail")]
        in_padding = [(0, 4, "uint", "dwMagic"), (4, 4, "uint", "dwVersion"), (8, 24, "char[24]", "aName"),
                      (32, 8, "char[8]", "aPad"), (40, 16, "char[16]", "aVersionStr"),
                      (56, 8, "char[8]", "aModelStr"), (64, 4, "uint", "dwTail")]

        # 1. Build the structure with explicit padding, its users, and publish.
        self.ok(self.checkout("a", program_path))
        self.load("a", program_path)
        self.ok(write("/create_struct", {"name": "Manifest", "fields": [
            {"name": "dwMagic", "type": "uint", "offset": 0}, {"name": "dwVersion", "type": "uint", "offset": 4},
            {"name": "aName", "type": "char[24]", "offset": 8}, {"name": "aPad", "type": "char[32]", "offset": 32},
            {"name": "dwTail", "type": "uint", "offset": 64}]}))
        self.ok(write("/create_struct", {"name": "Holder", "fields": [
            {"name": "inner", "type": "Manifest", "offset": 0},
            {"name": "pManifest", "type": "Manifest *", "offset": 68}]}))
        self.ok(write("/apply_data_type", {"address": "2000", "type_name": "Manifest", "clear_existing": True}))
        self.ok(write("/set_function_prototype",
                      {"function_address": "1000", "prototype": "int GetInitialValue(Manifest * pManifest)"}))
        self.assertEqual(rows("Manifest"), initial)
        assert_uses_survive()
        self.ok(self.call("a", "/checkin_program", {"path": program_path, "comment": "Manifest with padding",
                                                     "keep_checked_out": False}))

        # 2. Place the two /fwupdater fields inside the padding array under a new checkout.
        self.ok(self.checkout("a", program_path))
        self.load("a", program_path)
        cut = self.denied(write("/add_struct_field", {
            "struct_name": "Manifest", "field_name": "wBad", "field_type": "ushort", "offset": 2}))
        self.assertEqual(cut["error"], "field_overlap", cut)
        self.assertEqual(rows("Manifest"), initial)
        first = self.ok(write("/add_struct_field", {
            "struct_name": "Manifest", "field_name": "aVersionStr", "field_type": "char[16]", "offset": 40}))
        self.assertEqual([item["field_name"] for item in first["split_arrays"]], ["aPad"], first)
        self.ok(write("/modify_struct_field", {
            "struct_name": "Manifest", "field_name": "offset:0x38", "new_type": "char[8]",
            "new_name": "aModelStr"}))
        self.assertEqual(rows("Manifest"), in_padding)
        assert_uses_survive()
        published = self.ok(self.call("a", "/checkin_program", {
            "path": program_path, "comment": "versionStr and modelStr inside padding", "keep_checked_out": False}))
        self.assertTrue(published["version_bumped"], published)

        # 3. Another client sees the exact layout, and nothing that used the type turned into -BAD-.
        self.load("b", program_path)
        self.assertEqual(rows("Manifest", "b"), in_padding)
        assert_uses_survive("b")

        # 4. Replacing the whole layout keeps the type: the users still resolve it, here and for the other client.
        self.ok(self.checkout("a", program_path))
        self.load("a", program_path)
        replaced = self.ok(write("/recreate_struct", {"name": "Manifest", "force": True, "size": 68, "fields": [
            {"name": "dwMagic", "type": "uint", "offset": 0}, {"name": "aBody", "type": "byte[32]", "offset": 8},
            {"name": "dwTail", "type": "uint", "offset": 64}]}))
        self.assertIs(replaced["identity_preserved"], True, replaced)
        self.assertEqual(rows("Manifest"), [(0, 4, "uint", "dwMagic"), (8, 32, "byte[32]", "aBody"),
                                            (64, 4, "uint", "dwTail")])
        assert_uses_survive()
        self.ok(write("/create_enum", {"name": "Mode", "values": {"A": 1}, "size": 4}))
        refused = self.denied(write("/recreate_struct", {"name": "Mode", "force": True, "fields": [
            {"name": "dwX", "type": "uint"}]}))
        self.assertEqual(refused["error"], "type_identity_would_be_lost", refused)
        self.ok(self.call("a", "/checkin_program", {"path": program_path, "comment": "Replace the layout in place",
                                                     "keep_checked_out": False}))
        self.ok(self.call("b", "/update_program", {"path": program_path}))
        self.assertEqual(rows("Manifest", "b"), [(0, 4, "uint", "dwMagic"), (8, 32, "byte[32]", "aBody"),
                                                 (64, 4, "uint", "dwTail")])
        assert_uses_survive("b")

    def test_health_reports_repository_loss_after_server_restart(self):
        original = self.ok(self.call("a", "/get_program_version_control_status", path="/Beta"))
        status, health = self.call_response("a", "/health")
        self.assertEqual((status, health["status"], health["repository_status"]),
                         (200, "healthy", "connected"))
        self.assert_server_status("a", True)
        self.load("a", "/Alpha")  # a published revision whose pages are read on demand
        self.ok(self.checkout("a", "/Beta"))
        self.load("a", "/Beta")
        result = self.call("a", "/rename_function_by_address", {
            "function_address": "1000", "new_name": "GetSavedThroughDisconnect"
        }, program="Beta")
        self.assertEqual(result.get("status"), "success", result)
        local = self.ok(self.call("a", "/get_program_version_control_status", path="/Beta"))
        self.assertTrue(local["modified_since_checkout"], local)
        self.assertFalse(local["dirty"], local)  # Auto-checkpoint saved the edit, but did not publish.
        self.assertEqual(self.call_response("a", "/health")[0], 200)

        # Keep the RMI TCP connections open but make the upstream stop replying.
        # Health should keep a fresh success briefly, then fail closed, without waiting on RMI.
        server = self.processes["server"]
        server.send_signal(signal.SIGSTOP)
        try:
            suspended = time.monotonic()
            self.assertEqual(self.call_response("a", "/health")[0], 200)
            self.wait_for(lambda: self.call_response("a", "/health")[0] == 503,
                          "health expires with a silent upstream")
            self.assertLess(time.monotonic() - suspended, 4, "stale success was retained too long")
            self.assert_server_status("a", False)
            started = time.monotonic()
            with concurrent.futures.ThreadPoolExecutor(max_workers=17) as requests:
                health_calls = [requests.submit(self.call_response, "a", "/health") for _ in range(16)]
                local_read = requests.submit(self.name, "a", "Beta")
                self.assertIn("GetSavedThroughDisconnect", local_read.result(timeout=2))
                for request in health_calls:
                    status, reply = request.result(timeout=2)
                    self.assertEqual((status, reply["repository_status"]), (503, "unavailable"))
            elapsed = time.monotonic() - started
            self.assertLess(elapsed, 0.75, "HTTP workers waited for the stalled repository")
            print(f"16 concurrent health requests and a cached read finished in {elapsed:.2f}s", flush=True)
        finally:
            server.send_signal(signal.SIGCONT)
        self.wait_for(lambda: self.call_response("a", "/health")[0] == 200,
                      "health recovers after upstream resumes")
        self.assert_server_status("a", True)

        client = self.processes["a"]
        server = self.processes.pop("server")
        try:
            server.terminate()
            server.wait(timeout=15)
        finally:
            if server.poll() is None:
                server.kill()
                server.wait()
        # Health must notice the loss before we ask for any other remote operation.
        self.wait_for(lambda: self.call_response("a", "/health")[0] == 503,
                      "health expires after repository stop")
        status, health = self.call_response("a", "/health")
        self.assertEqual((status, health["status"], health["repository_status"]),
                         (503, "unavailable", "unavailable"))
        self.assert_server_status("a", False)
        self.assertIsNone(client.poll())
        self.assertIn("GetSavedThroughDisconnect", self.name("a", "Beta"))

        self.start_repository()
        # A separate client's fresh open verifies the upstream server is ready.
        self.processes["b"].terminate()
        self.processes["b"].wait(timeout=15)
        self.start_client("b")
        # Nobody restarts this MCP: once the server answers again it rebuilds its own repository
        # connection, and health reports the connection only after that.
        self.wait_for(lambda: self.call_response("a", "/health")[0] == 200,
                      "health recovers by itself after the server is back")
        status, health = self.call_response("a", "/health")
        self.assertEqual((status, health["status"], health["repository_status"]),
                         (200, "healthy", "connected"))
        self.assert_server_status("a", True)
        self.assertIsNone(client.poll())
        self.denied(self.checkout("b", "/Beta"))
        # The published revision opened before the restart reads again: its remote handle died with the server.
        self.read_alpha("/decompile_function", address="1000")
        self.read_alpha("/get_function_callers", address="1000")
        self.assertGreaterEqual(self.call("a", "/health")["repository_session_losses"], 1)

        # The rebuilt connection does not reopen projects, revoke checkouts or discard local data.
        restored = self.ok(self.call("a", "/get_program_version_control_status", path="/Beta"))
        self.assertEqual(restored["checkout_id"], local["checkout_id"])
        self.assertEqual(restored["server_version"], original["server_version"])
        self.assertIn("GetSavedThroughDisconnect", self.name("a", "Beta"))
        self.ok(self.call("a", "/server/version_control/undo_checkout", {"path": "/Beta", "keep": False}))

        self.ok(self.call("b", "/close_project", {}))
        self.assertEqual(self.call("b", "/health")["repository_status"], "not_applicable")
        self.ok(self.call("b", "/open_project", {"path": str(self.root / "clients/local/client.gpr")}))
        status, health = self.call_response("b", "/health")
        self.assertEqual((status, health["status"], health["repository_status"]),
                         (200, "healthy", "not_applicable"))
        # No shared project: /server/status falls back to the management connection, which is closed.
        local_status = self.call("b", "/server/status")
        self.assertEqual((local_status["connected"], local_status["source"], local_status["repository_session"]),
                         (False, "management", "not_applicable"), local_status)

    # --- A repository handle that is gone: the server disposed it, or the server restarted ----------------

    def dispose_handle(self, role="a"):
        """The server disposes this client's repository handle with its own check (log: "Not listening")."""
        user = "fixture_" + role
        marker = self.control / ("disposed-" + user)
        marker.unlink(missing_ok=True)
        (self.control / ("dispose-" + user)).write_text("")
        # The fixture creates the marker and then writes the count: wait for the count, not the file.
        self.wait_for(lambda: marker.exists() and marker.read_text().strip(), "the server disposes the handle")
        self.assertGreaterEqual(int(marker.read_text()), 1)

    def health_of(self, role="a"):
        return self.call(role, "/health")

    def wait_for_stale(self, count, role="a"):
        self.wait_for(lambda: self.health_of(role)["stale_program_handles"] == count,
                      "health reports %d stale program handle(s)" % count)

    def read_alpha(self, endpoint, **query):
        return self.read_alpha_of("Alpha", endpoint, **query)

    def read_alpha_of(self, name, endpoint, **query):
        status, reply = self.call_response("a", endpoint, program=name, **query)
        self.assertEqual(status, 200, (endpoint, reply))
        text = json.dumps(reply)
        self.assertNotIn("no such object", text, (endpoint, reply))
        self.assertNotIn("stale_program_handle", text, (endpoint, reply))
        self.assertFalse(isinstance(reply, dict) and reply.get("error"), (endpoint, reply))
        return text

    def wait_for_rebuilt_session(self, role="a"):
        """The server disposed the handle; wait until this client is connected again (the rebuild itself)."""
        time.sleep(3)  # the dispatcher notices within a second; the probe then reconnects
        self.wait_for(lambda: self.health_of(role)["repository_status"] == "connected", "the session is rebuilt")

    def test_a_handle_disposed_by_the_server_is_rebuilt_and_any_read_of_a_clean_program_recovers(self):
        self.load("a", "/Alpha")  # a published revision read page by page: nothing is cached yet
        self.dispose_handle()
        self.wait_for_rebuilt_session()
        # None of these reads is among the four that were replayed before; the first answers, once, normally.
        self.assertIn("GetInitialValue", self.read_alpha("/decompile_function", address="1000"))
        self.assertIn("GetInitialValue", self.read_alpha("/get_function_by_address", address="1000"))
        self.assertIn("GetInitialValue", self.read_alpha("/search_functions", name_pattern="Initial"))
        self.read_alpha("/disassemble_function", address="1000")
        self.read_alpha("/get_function_callers", address="1000")

        # Then what health says about it: the lost session, one reopening, nothing left stale.
        after = self.health_of()
        self.assertGreaterEqual(after["repository_session_losses"], 1, after)
        self.assertEqual((after["repository_session"], after["stale_program_handles"],
                          after["stale_program_recoveries"]), ("connected", 0, 1), after)

        # Again, now with the stale program reported before any read touches it, and a different first read.
        self.dispose_handle()
        self.wait_for_stale(1)
        health = self.health_of()
        self.assertEqual([item["path"] for item in health["stale_programs"]], ["/Alpha"], health)
        self.assertIn("GetInitialValue", self.read_alpha("/search_functions", name_pattern="Initial"))
        self.assertIn("GetInitialValue", self.read_alpha("/search_functions", name_pattern="Initial"))
        self.assertEqual(self.health_of()["stale_program_recoveries"], 2)

    def test_concurrent_reads_of_a_stale_program_reopen_it_once(self):
        self.load("a", "/Alpha")
        self.dispose_handle()
        self.wait_for_rebuilt_session()
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            replies = [pool.submit(self.call_response, "a", endpoint, program="Alpha", **query)
                       for endpoint, query in (("/decompile_function", {"address": "1000"}),
                                               ("/disassemble_function", {"address": "1000"}),
                                               ("/get_function_by_address", {"address": "1000"}),
                                               ("/search_functions", {"name_pattern": "Initial"}),
                                               ("/list_functions", {}),
                                               ("/get_function_callers", {"address": "1000"}))]
            results = [reply.result(timeout=60) for reply in replies]
        for status, reply in results:
            self.assertEqual(status, 200, results)
            self.assertNotIn("stale_program_handle", json.dumps(reply), results)
            self.assertNotIn("no such object", json.dumps(reply), results)
            self.assertFalse(isinstance(reply, dict) and reply.get("error"), results)
        self.assertEqual(self.health_of()["stale_program_recoveries"], 1)

    def test_programs_recover_by_themselves_after_a_server_restart(self):
        self.load("a", "/Alpha")
        self.load("a", "/Gamma")
        server = self.processes.pop("server")
        server.terminate()
        server.wait(timeout=15)
        try:
            self.wait_for(lambda: self.call_response("a", "/health")[0] == 503, "health reports the lost server")
            time.sleep(2)
            # While the server is away the read is refused (asserted below, once the outcome is known).
            status_down, refused = self.call_response("a", "/get_function_by_address", address="1000",
                                                      program="Alpha")
        finally:
            self.start_repository()
        self.wait_for(lambda: self.call_response("a", "/health")[0] == 200, "health recovers without an MCP restart")
        # The reads that failed with a dead remote object now answer, for programs nobody reopened by hand.
        for name in ("Alpha", "Gamma"):
            self.assertIn("GetInitialValue", self.read_alpha_of(name, "/decompile_function", address="1000"))
            self.read_alpha_of(name, "/search_functions", name_pattern="Initial")
        self.assertIsNone(self.processes["a"].poll())

        # What the refusal and health said meanwhile and afterwards.
        self.assertEqual(status_down, 503, refused)
        self.assertEqual(refused["code"], "stale_program_handle", refused)
        self.assertEqual(refused.get("reason"), "repository_unreachable", refused)
        self.assertIs(refused.get("recoverable"), False, refused)
        self.assertIn("repeat the read", refused.get("recovery", ""), refused)
        after = self.health_of()
        self.assertEqual((after["stale_program_handles"], after["stale_program_recoveries"]), (0, 2), after)
        self.assertEqual((after["repository_status"], after["repository_session"]), ("connected", "connected"))
        self.assertGreaterEqual(after["repository_session_losses"], 1, after)

    def test_clean_pending_work_neither_blocks_reads_nor_needs_the_repository(self):
        """TKE #1243: transient pending work that is clean must not need a write token or the repository."""
        self.load("a", "/Alpha")
        self.load("a", "/Gamma")
        self.ok(self.call("a", "/end_write_batch", {"write_token": self.tokens["a"]}))
        self.tokens["a"] = ""
        server = self.processes.pop("server")
        server.terminate()
        server.wait(timeout=15)
        try:
            self.wait_for(lambda: self.call_response("a", "/health")[0] == 503, "health reports the lost server")
            # Two published revisions, nothing changed, nothing checked out: no work to adopt.
            status = self.ok(self.call("a", "/get_write_batch_status", write_token=""))
            self.assertEqual(status["pending_work"], [], status)
            self.assertIs(status["recovery_required"], False, status)
            # So a lease needs no recover=true, and with it the Programs open and close without the repository.
            self.acquire_batch("a")
            closed = self.call("a", "/close_program", {"name": "Gamma"})
            self.assertTrue(closed.get("success") or closed.get("status") == "success", closed)
            self.assertNotIn("checkpoint_before_lifecycle_failed", json.dumps(closed))
            self.assertEqual(self.call("a", "/get_write_batch_status")["pending_work"], [])
        finally:
            self.start_repository()
        self.wait_for(lambda: self.call_response("a", "/health")[0] == 200, "health recovers without an MCP restart")
        self.assertIn("GetInitialValue", json.dumps(self.call("a", "/get_function_by_address", address="1000",
                                                             program="Alpha")))

    def orphan(self, role, path, project_role="a"):
        """Take a server checkout as `role` for `project_role`'s project location and keep no local record."""
        output = self.run_java("orphan", "com.xebyte.fixtures.SharedProjectFixture", str(self.root), "checkout",
                               role, path, str(self.root / "clients" / project_role), "client")
        line = [text for text in output.splitlines() if text.startswith("CHECKOUT ")][-1].split()
        return int(line[1]), int(line[2])

    def release(self, role, path, checkout_id):
        return self.call(role, "/server/version_control/release_orphaned_checkout",
                         {"path": path, "checkout_id": checkout_id})

    def listed(self, role, path):
        return [item["checkout_id"] for item in
                self.ok(self.call(role, "/get_program_version_control_status", path=path))["checkouts"]]

    def test_orphaned_checkout_is_reported_refused_and_released_by_its_owner(self):
        """A server checkout of this user and project that the local project lost: seen, never doubled, released."""
        base = self.ok(self.call("a", "/get_program_version_control_status", path="/Alpha"))
        self.assertEqual(base["orphaned_checkouts"], [], base)
        self.assertNotIn("code", base)

        checkout_id, version = self.orphan("a", "/Alpha")
        status = self.ok(self.call("a", "/get_program_version_control_status", path="/Alpha"))
        self.assertEqual(status["code"], "orphaned_server_checkout", status)
        self.assertFalse(status["checked_out"], status)
        self.assertIsNone(status.get("checkout_id"), status)
        self.assertEqual(status["orphaned_checkout"]["checkout_id"], checkout_id, status)
        self.assertEqual(status["orphaned_checkout"]["version"], version, status)
        self.assertEqual(status["orphaned_checkout"]["owner"], "fixture_a", status)
        self.assertTrue(status["orphaned_checkout"]["project"].endswith(str(self.root / "clients" / "a" / "client")),
                        status)
        self.assertEqual([item["checkout_id"] for item in status["checkouts"]], [checkout_id], status)
        self.assertIn("release_orphaned_checkout", status["hint"])

        # Checkout refuses instead of asking the server for a second checkout.
        refused = self.denied(self.checkout("a", "/Alpha"))
        self.assertEqual(refused["code"], "orphaned_server_checkout", refused)
        self.assertIs(refused["mutation_applied"], False, refused)
        self.assertEqual(refused["orphaned_checkout"]["checkout_id"], checkout_id, refused)
        self.assertEqual(self.listed("a", "/Alpha"), [checkout_id])

        # Another user sees the checkout but it is not theirs to release, and is not an orphan to them.
        seen = self.ok(self.call("b", "/get_program_version_control_status", path="/Alpha"))
        self.assertEqual(seen["orphaned_checkouts"], [], seen)
        self.assertNotIn("code", seen)
        other = self.denied(self.release("b", "/Alpha", checkout_id))
        self.assertEqual(other["code"], "checkout_owner_mismatch", other)
        self.assertIs(other["mutation_applied"], False, other)

        unknown = self.denied(self.release("a", "/Alpha", checkout_id + 1000))
        self.assertEqual(unknown["code"], "checkout_not_found", unknown)
        self.assertEqual(self.listed("a", "/Alpha"), [checkout_id])

        released = self.ok(self.release("a", "/Alpha", checkout_id))
        self.assertEqual(released["released_checkout_id"], checkout_id, released)
        self.assertEqual(released["checkouts"], [], released)
        self.assertEqual(released["orphaned_checkouts"], [], released)
        self.assertNotIn("code", released)
        self.assertEqual(self.listed("a", "/Alpha"), [])
        self.assertEqual(self.listed("b", "/Alpha"), [])

        # The file is usable again: a normal checkout and undo.
        self.ok(self.checkout("a", "/Alpha"))
        self.ok(self.call("a", "/server/version_control/undo_checkout", {"path": "/Alpha", "keep": False}))
        self.assertEqual(self.listed("a", "/Alpha"), [])

    def test_release_refuses_other_projects_other_users_and_local_checkouts(self):
        # Same user, another project location (another machine or directory).
        elsewhere, _ = self.orphan("a", "/Alpha", project_role="b")
        status = self.ok(self.call("a", "/get_program_version_control_status", path="/Alpha"))
        self.assertEqual(status["orphaned_checkouts"], [], status)
        self.assertEqual([item["checkout_id"] for item in status["checkouts"]], [elsewhere], status)
        refused = self.denied(self.release("a", "/Alpha", elsewhere))
        self.assertEqual(refused["code"], "checkout_project_mismatch", refused)
        self.assertIs(refused["mutation_applied"], False, refused)
        self.assertEqual(self.listed("a", "/Alpha"), [elsewhere])

        # Another user, even from the same project location.
        theirs, _ = self.orphan("b", "/Beta", project_role="a")
        refused = self.denied(self.release("a", "/Beta", theirs))
        self.assertEqual(refused["code"], "checkout_owner_mismatch", refused)
        self.assertEqual(self.listed("a", "/Beta"), [theirs])
        self.assertEqual(self.ok(self.call("a", "/get_program_version_control_status",
                                           path="/Beta"))["orphaned_checkouts"], [])

        # A file with a local checkout: its own checkout is never an orphan, and nothing is discarded.
        self.ok(self.checkout("a", "/Gamma"))
        self.load("a", "/Gamma")
        local = self.ok(self.call("a", "/get_program_version_control_status", path="/Gamma"))
        self.assertTrue(local["checked_out"], local)
        self.assertEqual(local["orphaned_checkouts"], [], local)
        self.assertNotIn("code", local)
        refused = self.denied(self.release("a", "/Gamma", local["checkout_id"]))
        self.assertEqual(refused["code"], "local_checkout_present", refused)
        self.assertIs(refused["mutation_applied"], False, refused)
        still = self.ok(self.call("a", "/get_program_version_control_status", path="/Gamma"))
        self.assertTrue(still["checked_out"], still)
        self.assertEqual(still["checkout_id"], local["checkout_id"], still)
        self.ok(self.call("a", "/server/version_control/undo_checkout", {"path": "/Gamma", "keep": False}))

        # The foreign checkouts are still there for their owners.
        self.assertEqual(self.listed("b", "/Alpha"), [elsewhere])
        self.assertEqual(self.listed("b", "/Beta"), [theirs])

    def test_silent_repository_ends_in_a_structured_error_and_leaves_no_operation_active(self):
        # A short stall bound for this client: the server process is frozen, its sockets stay open.
        client = self.processes["a"]
        client.terminate()
        client.wait(timeout=15)
        with mock.patch.dict(os.environ, {"GHIDRA_MCP_REPOSITORY_STALL_SECONDS": "3"}):
            self.start_client("a")
        before = self.ok(self.call("a", "/get_program_version_control_status", path="/Alpha"))
        server = self.processes["server"]
        server.send_signal(signal.SIGSTOP)
        try:
            started = time.monotonic()
            stuck = self.checkout("a", "/Alpha")
            elapsed = time.monotonic() - started
            self.assertLess(elapsed, 12, "the call waited for the silent repository")
            self.assertFalse(stuck.get("success"), stuck)
            self.assertEqual(stuck["code"], "repository_unreachable", stuck)
            self.assertIs(stuck["mutation_may_have_applied"], True, stuck)
            self.assertIs(stuck["do_not_replay"], True, stuck)
            # The real RMI sockets were tracked and closed, which freed the blocked worker.
            self.assertGreaterEqual(stuck["aborted_sockets"], 1, stuck)
            self.assertIs(stuck["operation_unwound"], True, stuck)
            self.assertIn("./tke ghidra-mcp access", stuck["hint"], stuck)
            self.assertIn("get_program_version_control_status", stuck["hint"], stuck)
            self.assertNotEqual(stuck.get("status"), "checked_out", stuck)
            lease = self.call("a", "/get_write_batch_status")
            self.assertIs(lease["operation_active"], False, lease)
            self.assertIs(lease["mutation_ticket_active"], False, lease)
            self.assertEqual(lease["state"], "active", lease)

            started = time.monotonic()
            read = self.call("a", "/get_program_version_control_status", path="/Alpha")
            self.assertLess(time.monotonic() - started, 12)
            # Bounded too: the SDK dropped the connection after the aborted call, or the watchdog answers.
            self.assertFalse(read.get("success"), read)
            self.assertTrue(read.get("code") in ("repository_unreachable", "repository_operation_pending")
                            or "not connected" in read.get("error", ""), read)
        finally:
            server.send_signal(signal.SIGCONT)
        self.wait_for(lambda: self.call_response("a", "/health")[0] == 200, "health recovers after the server resumes")

        # Nothing is left blocked, nothing was half-done, and the same request now works.
        def settled():
            reply = self.call("a", "/get_program_version_control_status", path="/Alpha")
            return reply.get("success") is True
        self.wait_for(settled, "status works after the server resumes")
        after = self.ok(self.call("a", "/get_program_version_control_status", path="/Alpha"))
        self.assertEqual(after["server_version"], before["server_version"], after)
        self.assertEqual(after["checkouts"], [], after)
        self.ok(self.checkout("a", "/Alpha"))
        self.ok(self.call("a", "/server/version_control/undo_checkout", {"path": "/Alpha", "keep": False}))

    # --- A route that drops: health, lazy reads and a slow large transfer ------------------------------

    def restart_client_a(self, stall_seconds="3"):
        """Client a with a short stall bound, so that the bound itself can be tested in seconds."""
        client = self.processes["a"]
        client.terminate()
        client.wait(timeout=15)
        with mock.patch.dict(os.environ, {"GHIDRA_MCP_REPOSITORY_STALL_SECONDS": stall_seconds}):
            self.start_client("a")

    def health_status(self):
        return self.call_response("a", "/health")[0]

    def assert_server_status(self, role, connected):
        """/server/status is the repository session of the open project, as /health, not /server/connect."""
        status = self.call(role, "/server/status")
        self.assertIs(status["connected"], connected, status)
        self.assertEqual(status["source"], "project_repository", status)
        self.assertEqual(status["repository_session"], "connected" if connected else "lost", status)
        # Nobody called /server/connect: the management connection is its own, separate state.
        self.assertIs(status["management_connection"]["connected"], False, status)

    @unittest.skipUnless(StalledRoute.available(), "iptables, tc and ss are needed to break the route")
    def test_health_recovers_when_a_dropped_route_returns_without_a_restart(self):
        self.restart_client_a()
        self.assertEqual(self.health_status(), 200)
        self.route.drop()
        dropped = time.monotonic()
        self.wait_for(lambda: self.health_status() == 503, "health reports the dropped route")
        self.assertLess(time.monotonic() - dropped, 6)
        self.assert_server_status("a", False)
        time.sleep(5)  # longer than the probe's stall bound: its blocked call must have been aborted
        self.assertEqual(self.health_status(), 503)
        # The route is back for new connections; the connections that existed when it dropped stay dead,
        # as with a firewall that lost its state. A probe still waiting on one would never recover.
        self.route.restore(connections_lost=True)
        returned = time.monotonic()
        self.wait_for(lambda: self.health_status() == 200, "health recovers after the route returns")
        self.assertLess(time.monotonic() - returned, 15)
        self.assertEqual(self.call("a", "/health")["repository_status"], "connected")
        self.assert_server_status("a", True)
        self.ok(self.call("a", "/get_program_version_control_status", path="/Alpha"))

    # --- One stall of the route costs at most one session (TKE #1407) ----------------------------------------

    def server_log_count(self, needle):
        return (self.root / "server.log").read_text(errors="replace").count(needle)

    def client_log_count(self, needle, role="a"):
        return (self.root / (role + ".log")).read_text(errors="replace").count(needle)

    def server_check(self, role="a"):
        """One run of the Ghidra Server's own 30 s handle check, now, for this client's handles."""
        user = "fixture_" + role
        marker = self.control / ("ticked-" + user)
        marker.unlink(missing_ok=True)
        (self.control / ("tick-" + user)).write_text("")
        self.wait_for(lambda: marker.exists() and marker.read_text().strip(), "the server checks the handles")
        return int(marker.read_text())

    def stage_stall_programs(self):
        """A clean published snapshot (Alpha) and a checked-out Program with an edit (Beta), in a client that
        runs with the production stall bound (TKE sets 120 s)."""
        self.restart_client_a("120")
        self.load("a", "/Alpha")
        self.ok(self.checkout("a", "/Beta"))
        self.load("a", "/Beta")
        renamed = self.call("a", "/rename_function_by_address",
                            {"function_address": "1000", "new_name": "GetEditedThroughStall"}, program="Beta")
        self.assertNotIn("error", renamed, renamed)
        edited = self.ok(self.call("a", "/get_program_version_control_status", path="/Beta"))
        self.assertTrue(edited["modified_since_checkout"], edited)
        before = self.health_of()
        self.assertEqual((before["repository_session"], before["repository_event_readers"],
                          before["stale_program_handles"]), ("connected", 1, 0), before)
        return edited, before

    def assert_edit_survived(self, edited):
        """The checked-out Program keeps its checkout and its edit, and the edit can still be published."""
        status = self.ok(self.call("a", "/get_program_version_control_status", path="/Beta"))
        self.assertEqual(status["checkout_id"], edited["checkout_id"], status)
        self.assertTrue(status["modified_since_checkout"], status)
        self.assertIn("GetEditedThroughStall", self.name("a", "Beta"))
        published = self.ok(self.call("a", "/checkin_program", {"path": "/Beta", "comment": "after the stall"}))
        self.assertTrue(published["version_bumped"], published)
        self.assertEqual(published["version"], edited["server_version"] + 1, published)

    @unittest.skipUnless(StalledRoute.available(), "iptables, tc and ss are needed to break the route")
    def test_a_route_stall_the_server_survives_costs_no_session_loss(self):
        """15 s of silence is less than the 30 to 60 s the Ghidra Server keeps a client that has gone quiet:
        the connections resume when the route returns, so nothing may be dropped, rebuilt or reopened."""
        edited, before = self.stage_stall_programs()
        handles = self.server_log_count("Generated handle (fixture_a@")
        self.route.drop()
        time.sleep(15)
        self.route.restore()  # the connections resume by themselves, after TCP's next retransmission
        self.wait_for(lambda: self.health_status() == 200, "health returns when the connections resume")
        # Let the server run at least one of its own checks after the stall before judging it.
        time.sleep(35)
        after = self.health_of()
        self.assertEqual(after["repository_session_losses"], before["repository_session_losses"], after)
        self.assertEqual((after["repository_session"], after["repository_event_readers"]), ("connected", 1), after)
        self.assertEqual((after["stale_program_handles"], after["stale_program_recoveries"]), (0, 0), after)
        self.assertEqual(self.client_log_count("Disconnected from"), 0)
        self.assertEqual(self.server_log_count("Generated handle (fixture_a@"), handles, "a new session was built")
        self.assertEqual(self.server_log_count("Not listening (may be sleeping)! (fixture_a)"), 0)
        self.assertIn("GetInitialValue", self.read_alpha("/decompile_function", address="1000"))
        self.assertEqual(self.health_of()["stale_program_recoveries"], 0, "the snapshot was reopened")
        self.assert_edit_survived(edited)

    @unittest.skipUnless(StalledRoute.available(), "iptables, tc and ss are needed to break the route")
    def test_a_route_stall_the_server_does_not_survive_costs_exactly_one_reconnect(self):
        """60 s of silence is longer than the server keeps the client: the session is lost once and rebuilt
        once. The event reader of the lost connection must not outlive it and fail the rebuilt one at the
        server's next check."""
        edited, before = self.stage_stall_programs()
        handles = self.server_log_count("Generated handle (fixture_a@")
        self.route.drop()
        time.sleep(60)
        self.route.restore()
        self.wait_for(lambda: self.health_status() == 200, "health returns after the route does", timeout=30)
        after = self.health_of()
        self.assertEqual(after["repository_session_losses"], before["repository_session_losses"] + 1, after)
        self.assertEqual(after["repository_event_readers"], 1, "the reader of the lost connection is still alive")
        self.assertEqual(self.server_log_count("Generated handle (fixture_a@"), handles + 1)

        # The server's checks go on: the abandoned handle is disposed, the live one is kept, and neither
        # may cost a second reconnect. A reader left over from the lost connection would fail the live one.
        for _ in range(3):
            self.assertGreaterEqual(self.server_check(), 1)
            time.sleep(1.5)
        self.assertEqual(self.client_log_count("Disconnected from repository"), 1)
        final = self.health_of()
        self.assertEqual((final["repository_session_losses"], final["repository_event_readers"]),
                         (before["repository_session_losses"] + 1, 1), final)
        self.assertEqual(self.server_log_count("Generated handle (fixture_a@"), handles + 1)

        # What the one reconnect costs the open Programs: the clean snapshot reopens by itself on its next
        # read, the edited checkout is not touched.
        self.assertEqual(final["stale_program_handles"], 1, final)
        self.assertIn("GetInitialValue", self.read_alpha("/decompile_function", address="1000"))
        self.assertEqual(self.health_of()["stale_program_recoveries"], 1)
        self.assert_edit_survived(edited)

    @unittest.skipUnless(StalledRoute.available(), "iptables, tc and ss are needed to break the route")
    def test_lazy_read_of_an_open_versioned_program_fails_fast_and_recovers(self):
        self.restart_client_a()
        self.load("a", "/Alpha")  # opened read-only at the published version: pages arrive on demand
        self.route.drop()
        self.route.restore(connections_lost=True)  # new connections work, the open Program's one does not
        started = time.monotonic()
        failures = []
        for endpoint, query in (("/list_functions", {}), ("/get_xrefs_to", {"address": "1000"}),
                                ("/decompile_function", {"address": "1000"})):
            status, reply = self.call_response("a", endpoint, program="Alpha", **query)
            failures.append((endpoint, status, reply))
            if status != 200:
                break
        elapsed = time.monotonic() - started
        endpoint, status, reply = failures[-1]
        self.assertEqual(status, 503, failures)
        self.assertEqual(reply["code"], "repository_unreachable", reply)
        self.assertIs(reply["read_only"], True, reply)
        self.assertGreaterEqual(reply["aborted_sockets"], 1, reply)
        self.assertNotIn("mutation_may_have_applied", reply)
        self.assertLess(elapsed, 12, "the read waited for the silent repository")
        # The route is whole again: the very same Program, never reopened, serves the same read.
        self.route.reset()
        self.wait_for(lambda: self.health_status() == 200, "health after the route returns")
        status, reply = self.call_response("a", endpoint, program="Alpha", **query)
        self.assertEqual(status, 200, reply)
        self.assertIn("GetInitialValue", json.dumps(self.call("a", "/list_functions", program="Alpha")))

    @unittest.skipUnless(StalledRoute.available(), "iptables, tc and ss are needed to break the route")
    def test_reopening_a_stale_program_over_a_dropped_route_does_not_block_other_reads(self):
        """TKE #1250: the repository part of a stale-handle recovery runs without the Programs' lifetime lock."""
        self.restart_client_a()
        self.ok(self.checkout("a", "/Gamma"))  # an owned checkout: its reads are local
        self.load("a", "/Gamma")
        self.load("a", "/Alpha")  # a published revision read page by page
        self.assertIn("GetInitialValue", self.name("a", "Gamma"))
        self.dispose_handle()
        self.wait_for_rebuilt_session()
        self.wait_for_stale(1)
        self.route.drop()
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            started = time.monotonic()
            stale_reads = [pool.submit(self.call_response, "a", endpoint, program="Alpha", **query)
                           for endpoint, query in (("/get_function_by_address", {"address": "1000"}),
                                                   ("/decompile_function", {"address": "1000"}))]
            local = []  # (seconds, status, text) of reads of the checked-out Program while the others are stuck
            while not all(read.done() for read in stale_reads) and len(local) < 40:
                begun = time.monotonic()
                status, reply = self.call_response("a", "/get_function_by_address", address="1000",
                                                   program="Gamma")
                local.append((time.monotonic() - begun, status, json.dumps(reply)))
                time.sleep(0.2)
            results = [read.result(timeout=30) for read in stale_reads]
            stuck_for = time.monotonic() - started
        for seconds, status, text in local:
            self.assertEqual(status, 200, local)
            self.assertIn("GetInitialValue", text)
            self.assertLess(seconds, 2, local)  # far below the 10 s connect bound
        self.assertGreaterEqual(len(local), 3, "the stale reads were not outstanding long enough to be measured")
        for status, reply in results:
            self.assertEqual(status, 503, results)
            self.assertIn("repository_unreachable", (reply.get("code"), reply.get("reason")), results)
        self.assertLess(stuck_for, 25, results)
        # The route returns: the very same read now reopens the Program once and answers.
        self.route.reset()
        self.wait_for(lambda: self.health_status() == 200, "health after the route returns")
        self.wait_for(lambda: self.call_response("a", "/get_function_by_address", address="1000",
                                                 program="Alpha")[0] == 200, "the stale Program recovers")
        self.assertIn("GetInitialValue", self.name("a", "Alpha"))
        self.assertEqual(self.health_of()["stale_program_handles"], 0)

    def stage_private_program(self, name, megabytes):
        client = self.processes["a"]
        client.terminate()
        client.wait(timeout=15)
        self.run_java("private", "com.xebyte.fixtures.SharedProjectFixture", str(self.root), "private",
                      "a", name, str(megabytes))
        self.restart_client_a()
        type(self).http_timeout = 60

    def server_lists(self, path):
        """Whether the server lists the item, asked by a fresh connection (the listing of a running client is cached)."""
        output = self.run_java("inspect", "com.xebyte.fixtures.SharedProjectFixture", str(self.root), "inspect",
                               "a", path)
        listing = [line for line in output.splitlines() if line.startswith("LISTING ")][-1].split()[1:]
        return path.lstrip("/") in listing

    def repository_items(self):
        """The items on the server, as a second connection sees them."""
        self.call("a", "/server/connect", {})
        listing = self.call("a", "/server/repository/files", repo="mcp_fixture", path="/")
        return {item["name"]: item for item in listing["files"]}

    @unittest.skipUnless(StalledRoute.available(), "iptables, tc and ss are needed to break the route")
    def test_slow_but_moving_upload_is_not_aborted_and_a_dead_one_leaves_no_version(self):
        self.route.wan_like()
        self.stage_private_program("Large", 5)
        # 5 MiB at 600 KiB/s takes about 9 s: three times the stall bound, with no monitor tick from the SDK.
        self.route.throttle(600)
        started = time.monotonic()
        published = self.call("a", "/server/version_control/add", {"path": "/Large", "comment": "slow"})
        slow = time.monotonic() - started
        self.assertTrue(published.get("success"), published)
        self.assertEqual(published["status"], "published", published)
        self.assertGreater(slow, 5, "the transfer was meant to outlast the stall bound")
        print(f"5 MiB published through a 600 KiB/s link in {slow:.1f}s with a 3 s stall bound", flush=True)
        self.assertEqual(self.repository_items()["Large"]["version"], 1)
        self.route.unthrottle()

        # A second file: the route dies in the middle of its upload.
        self.processes["a"].terminate()
        self.processes["a"].wait(timeout=15)
        self.run_java("private", "com.xebyte.fixtures.SharedProjectFixture", str(self.root), "private",
                      "a", "Second", "5")
        self.restart_client_a()
        self.route.throttle(300)
        result = {}
        upload = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        pending = upload.submit(self.call, "a", "/server/version_control/add", {"path": "/Second"})
        time.sleep(4)  # well inside the transfer (about 17 s at this rate)
        self.route.drop()
        dropped = time.monotonic()
        result = pending.result(timeout=40)
        aborted_in = time.monotonic() - dropped
        self.assertFalse(result.get("success"), result)
        self.assertEqual(result["code"], "repository_unreachable", result)
        self.assertIs(result["mutation_may_have_applied"], True, result)
        self.assertIs(result["do_not_replay"], True, result)
        self.assertLess(aborted_in, 12, "the dead transfer was not aborted within the bound")
        print(f"a dead upload was aborted {aborted_in:.1f}s after the route dropped", flush=True)
        self.route.reset()
        self.wait_for(lambda: self.health_status() == 200, "health after the route returns")
        self.assertIs(result["partial_server_item_possible"], True, result)
        # Ghidra Server keeps the truncated item of a cut upload (listed as version 1, creation checkout
        # still open) until it restarts. It must be recognised and never be published over or checked out.
        self.wait_for(lambda: self.server_lists("/Second"), "the server lists the truncated item")
        again = self.call("a", "/server/version_control/add", {"path": "/Second", "comment": "again"})
        self.assertFalse(again.get("success"), again)
        self.assertEqual(again["code"], "incomplete_server_item", again)
        self.assertIs(again["mutation_applied"], False, again)
        status = self.call("a", "/get_program_version_control_status", path="/Second")
        if status.get("success"):  # the project adopted the server item as the file's version 1
            self.assertIs(status["incomplete_upload"], True, status)
            self.assertEqual(status["code"], "incomplete_server_item", status)
            refused = self.checkout("a", "/Second")
            self.assertEqual(refused["code"], "incomplete_server_item", refused)
            self.assertIs(refused["mutation_applied"], False, refused)
        # The server drops an unfinished item when it restarts; then the publication goes through.
        server = self.processes.pop("server")
        server.terminate()
        server.wait(timeout=30)
        self.start_repository()
        self.wait_for(lambda: self.health_status() == 200, "health after the server restart")
        self.assertFalse(self.server_lists("/Second"))
        retried = self.call("a", "/server/version_control/add", {"path": "/Second", "comment": "again"})
        self.assertTrue(retried.get("success"), retried)
        self.assertEqual(self.repository_items()["Second"]["version"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
