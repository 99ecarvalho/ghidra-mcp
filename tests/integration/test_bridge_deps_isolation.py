"""The harness never writes bytecode into the bridge dependencies it is given (TKE #1272, #1151).

A verified GhidraMCP release is read-only (0500 directories, 0400 files), yet inside `unshare -Urn` the
process is root of its user namespace and ignores those modes. These tests rebuild that situation with a
synthetic, release-like dependency tree: no Java, no Ghidra, no network.
"""

import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest

import bridge_deps

NAMESPACE = ["unshare", "-Urn"]
PROBE = "import sample_dep, sample_dep.helper; print(sample_dep.VALUE + sample_dep.helper.VALUE)\n"


def namespace_available():
    if shutil.which("unshare") is None:
        return False
    return subprocess.run([*NAMESPACE, "true"], capture_output=True).returncode == 0


def make_read_only(tree):
    for parent, directories, files in os.walk(tree, topdown=False):
        for name in files:
            os.chmod(Path(parent) / name, 0o400)
        for name in directories:
            os.chmod(Path(parent) / name, 0o500)
    os.chmod(tree, 0o500)


def make_writable(tree):
    for parent, directories, _ in os.walk(tree):
        os.chmod(parent, 0o700)
        for name in directories:
            if not (Path(parent) / name).is_symlink():
                os.chmod(Path(parent) / name, 0o700)


def bytecode(tree):
    found = []
    for parent, directories, files in os.walk(tree):
        found += [str(Path(parent) / name) for name in directories if name == "__pycache__"]
        found += [str(Path(parent) / name) for name in files if name.endswith((".pyc", ".pyo"))]
    return sorted(found)


def modes(tree):
    return {str(path.relative_to(tree)): stat.S_IMODE(path.lstat().st_mode) for path in sorted(tree.rglob("*"))}


class BridgeDependencyIsolation(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="bridge-deps-", dir=os.environ.get("TKE_SCRATCH"))))
        self.addCleanup(make_writable, self.base)
        self.release = self.base / "release-site-packages"
        (self.release / "sample_dep").mkdir(parents=True)
        (self.release / "sample_dep/__init__.py").write_text("VALUE = 'a'\n")
        (self.release / "sample_dep/helper.py").write_text("VALUE = 'b'\n")
        self.probe = self.base / "probe.py"
        self.probe.write_text(PROBE)
        self.scratch = self.base / "scratch"
        self.scratch.mkdir()

    def run_in_namespace(self, command, **environment):
        env = {"PATH": os.environ["PATH"], "PYTHONPATH": environment.pop("PYTHONPATH", ""), **environment}
        return subprocess.run([*NAMESPACE, *command], env=env, capture_output=True, text=True, timeout=60)

    def private(self):
        return bridge_deps.dependencies({bridge_deps.DEPENDENCIES_VARIABLE: str(self.release), "TKE_SCRATCH": str(self.scratch)})

    def test_copy_drops_bytecode_gets_private_modes_and_leaves_the_source_alone(self):
        (self.release / "sample_dep/__pycache__").mkdir()
        (self.release / "sample_dep/__pycache__/helper.cpython-313.pyc").write_bytes(b"cache")
        (self.release / "sample_dep/old.pyc").write_bytes(b"cache")
        make_read_only(self.release)
        before = modes(self.release)
        copy = Path(self.private())
        self.assertEqual(bytecode(copy), [])
        self.assertEqual(sorted(path.relative_to(copy).as_posix() for path in copy.rglob("*")),
                         ["sample_dep", "sample_dep/__init__.py", "sample_dep/helper.py"])
        self.assertEqual((copy / "sample_dep/helper.py").read_text(), "VALUE = 'b'\n")
        self.assertEqual(stat.S_IMODE(copy.stat().st_mode), 0o700)
        self.assertEqual(modes(self.release), before)
        self.assertEqual(self.private(), str(copy))  # copied once per process, not per test

    def test_no_dependencies_means_no_copy(self):
        self.assertEqual(bridge_deps.dependencies({}), "")

    def test_a_link_in_the_dependencies_is_refused_not_followed(self):
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "secret.py").write_text("VALUE = 'outside'\n")
        (self.release / "linked").symlink_to(outside)
        with self.assertRaisesRegex(ValueError, "link"):
            self.private()
        (self.release / "linked").unlink()
        (self.release / "sample_dep/leak.py").symlink_to(outside / "secret.py")
        with self.assertRaisesRegex(ValueError, "link"):
            bridge_deps.private_copy(self.release, self.base / "second-copy")

    @unittest.skipUnless(namespace_available(), "unshare -Urn is not available")
    def test_children_in_a_user_namespace_write_no_bytecode_into_a_read_only_release(self):
        # Control: the premise. Root of a user namespace ignores the release modes, so a Python that
        # imports from a read-only tree without -B does write caches into it.
        control = self.base / "control"
        shutil.copytree(self.release, control)
        make_read_only(control)
        done = self.run_in_namespace(["python3", str(self.probe)], PYTHONPATH=str(control))
        self.assertEqual(done.returncode, 0, done.stderr)
        if not bytecode(control):
            self.skipTest("root of a user namespace does not bypass read-only modes on this machine")

        make_read_only(self.release)
        before = modes(self.release)
        copy = self.private()
        env = bridge_deps.environment({"PATH": os.environ["PATH"]}, copy)
        done = subprocess.run([*NAMESPACE, *bridge_deps.command(self.probe)], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual((done.returncode, done.stdout), (0, "ab\n"), done.stderr)
        self.assertEqual(bytecode(self.release), [])
        self.assertEqual(bytecode(copy), [])
        self.assertEqual(modes(self.release), before)

    @unittest.skipUnless(namespace_available(), "unshare -Urn is not available")
    def test_dash_b_not_the_environment_keeps_the_copy_clean(self):
        copy = self.private()
        env = bridge_deps.environment({"PATH": os.environ["PATH"]}, copy)
        del env["PYTHONDONTWRITEBYTECODE"]  # a child may start without the variable
        done = subprocess.run([*NAMESPACE, *bridge_deps.command(self.probe)], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual((done.returncode, done.stdout), (0, "ab\n"), done.stderr)
        self.assertEqual(bytecode(copy), [])
        self.assertEqual(bytecode(self.release), [])


if __name__ == "__main__":
    unittest.main()
