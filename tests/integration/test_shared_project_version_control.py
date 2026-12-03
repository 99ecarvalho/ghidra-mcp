"""Opt-in shared-server regression using only synthetic programs and disposable identities.

Build test classes, then run this file with GHIDRA_HOME and
GHIDRA_SHARED_TEST_CLASSPATH (test-classes, classes and the SDK runtime jars).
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
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request


@unittest.skipUnless(os.environ.get("GHIDRA_SHARED_TEST_CLASSPATH"), "opt-in SDK integration fixture")
class TestSharedProjectVersionControl(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        host_namespace = os.environ.get("GHIDRA_SHARED_TEST_HOST_NETNS")
        if not host_namespace or str(os.stat("/proc/self/ns/net").st_ino) == host_namespace:
            raise RuntimeError("Record the host network namespace before unshare; never test on the host network")
        cls.processes = {}
        cls.logs = []
        cls.temporary = tempfile.TemporaryDirectory(prefix="ghidra-mcp-shared-", dir=os.environ.get("TKE_SCRATCH"))
        cls.root = Path(cls.temporary.name)
        cls.addClassCleanup(cls.cleanup)
        cls.passwords = {role: secrets.token_hex(24) for role in ("admin", "a", "b", "reader")}
        password_file = cls.root / "passwords.json"
        password_file.write_text(json.dumps(cls.passwords))
        password_file.chmod(0o600)
        cls.cp = os.environ["GHIDRA_SHARED_TEST_CLASSPATH"]
        cls.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        cls.run_java("users", "com.xebyte.fixtures.SharedProjectFixture", str(cls.root), "users")
        cls.start("server", "ghidra.server.remote.GhidraServer", "-a0", "-u", "-e0", "-ip", "127.0.0.1",
                  "-i", "127.0.0.1", "-p18100", str(cls.root / "repositories"))
        cls.wait_for(lambda: all("fixture_" + r in (cls.root / "repositories/users").read_text()
                                for r in cls.passwords), "synthetic server accounts")
        cls.run_java("bootstrap", "com.xebyte.fixtures.SharedProjectFixture", str(cls.root), "bootstrap")
        for role in ("a", "b", "reader"):
            cls.start_client(role)

    @classmethod
    def java_command(cls, role, main, *args):
        config = cls.root / ("config-" + role)
        cache = cls.root / ("cache-" + role)
        runtime = cls.root / ("runtime-" + role)
        runtime.mkdir(exist_ok=True, mode=0o700)
        env = dict(os.environ)
        env.update(XDG_CONFIG_HOME=str(config), XDG_CACHE_HOME=str(cache), XDG_RUNTIME_DIR=str(runtime))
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

    @classmethod
    def start(cls, role, main, *args):
        command, env = cls.java_command(role, main, *args)
        log = (cls.root / (role + ".log")).open("w+")
        cls.logs.append(log)
        cls.processes[role] = subprocess.Popen(command, env=env, stdout=log, stderr=subprocess.STDOUT)

    @classmethod
    def start_client(cls, role):
        port = {"a": 18201, "b": 18202, "reader": 18203}[role]
        cls.start(role, "com.xebyte.headless.GhidraMCPHeadlessServer", "--port", str(port), "--bind", "127.0.0.1",
                  "--project", str(cls.root / "clients" / role / "client.gpr"))
        cls.wait_for(lambda: cls.call(role, "/health").get("status") == "healthy", role + " MCP health")
        info = cls.call(role, "/get_project_info")
        if not info.get("project_server_bound"):
            raise AssertionError(info)

    @classmethod
    def wait_for(cls, predicate, label):
        deadline = time.monotonic() + 20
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
    def call(cls, role, endpoint, body=None, **query):
        port = {"a": 18201, "b": 18202, "reader": 18203}[role]
        url = "http://127.0.0.1:" + str(port) + endpoint
        if query:
            url += "?" + urllib.parse.urlencode(query)
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
        try:
            response = cls.opener.open(request, timeout=15)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            text = response.read().decode()
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return {"text": text}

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

    def test_two_clients_publish_refresh_undo_and_recover(self):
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
        self.denied(self.call("a", "/server/version_control/undo_checkout", {"path": "/Alpha"}))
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
        self.call("a", "/save_program", program="Alpha")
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

        # A saved crash must not silently steal the checkout or discard unpublished work.
        self.ok(self.checkout("a"))
        self.load("a")
        self.rename("a", "GetRecoveredValue")
        self.call("a", "/save_program", program="Alpha")
        self.processes["a"].kill()
        self.processes["a"].wait()
        self.denied(self.checkout("b"))
        self.start_client("a")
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
