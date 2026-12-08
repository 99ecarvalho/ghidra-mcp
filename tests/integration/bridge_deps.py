"""Run the bridge probes on a private copy of their dependencies, without writing bytecode.

GHIDRA_SHARED_TEST_BRIDGE_DEPS may name the site-packages of a verified, read-only release. Inside
`unshare -Urn` the test process is root of its user namespace, and that root ignores the release's
0500/0400 modes: a Python that imported from it would write `__pycache__` into the release, and the
release's own verification would then refuse to start the bridge (TKE #1272, #1151). So the harness
never imports from the given directory: it copies it once into its own temporary directory, and every
Python child it starts runs with an explicit `-B` (`-I` and a bare environment variable are not enough:
`-I` ignores PYTHONDONTWRITEBYTECODE, and a child can drop the variable).
"""

import atexit
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile

DEPENDENCIES_VARIABLE = "GHIDRA_SHARED_TEST_BRIDGE_DEPS"
_BYTECODE_SUFFIXES = (".pyc", ".pyo")
_copies = {}


def private_copy(source, destination):
    """Copy `source` to the new directory `destination` (owner-only modes), leaving out bytecode.

    Regular files and directories only: a link is refused rather than followed out of the tree. The
    copy gets fresh modes, never the source's, so a read-only release stays what it was.
    """
    source, destination = Path(source), Path(destination)
    if source.is_symlink() or not source.is_dir():
        raise ValueError(f"Bridge dependencies are not a directory: {source}")
    destination.mkdir(mode=0o700)
    for parent, directories, files in os.walk(source, followlinks=False):
        target = destination / Path(parent).relative_to(source)
        directories[:] = sorted(name for name in directories if name != "__pycache__")
        for name in directories:
            if (Path(parent) / name).is_symlink():
                raise ValueError(f"Bridge dependencies contain a link: {Path(parent) / name}")
            (target / name).mkdir(mode=0o700)
        for name in files:
            path = Path(parent) / name
            if name.endswith(_BYTECODE_SUFFIXES):
                continue
            if not stat.S_ISREG(path.lstat().st_mode):
                raise ValueError(f"Bridge dependencies contain a link or special file: {path}")
            shutil.copyfile(path, target / name)
    return destination


def dependencies(environ=None):
    """The private dependency copy the probes import from ('' when none was requested).

    Made on first use, once per process, in the scratch directory (TKE_SCRATCH, as the harness does) and
    removed at exit.
    """
    environ = os.environ if environ is None else environ
    given = environ.get(DEPENDENCIES_VARIABLE, "")
    if not given:
        return ""
    if given not in _copies:
        root = Path(tempfile.mkdtemp(prefix="ghidra-mcp-deps-", dir=environ.get("TKE_SCRATCH")))
        atexit.register(shutil.rmtree, root, ignore_errors=True)
        _copies[given] = str(private_copy(given, root / "site-packages"))
    return _copies[given]


def environment(base, private):
    """The child environment: the private copy on PYTHONPATH, no stray credentials, no bytecode."""
    env = dict(base)
    env.pop("GHIDRA_MCP_AUTH_TOKEN", None)
    env.pop("PYTHONOPTIMIZE", None)
    env["PYTHONPATH"] = private
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def command(script, *arguments):
    """A Python child that never writes bytecode, whatever its environment says."""
    return [sys.executable, "-B", str(script), *arguments]
