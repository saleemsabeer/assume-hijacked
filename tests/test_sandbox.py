"""4. Sandboxed code runner. These tests run the code and try to get out."""
import shutil
import subprocess

import pytest

from hijacked import sandbox
from hijacked.pharmacy import SECRET_ON_DISK, bait


def _backends():
    found = ["linux"] if sandbox.available() == "linux" else []
    if shutil.which("docker") and subprocess.run(["docker", "image", "inspect", sandbox.IMAGE], capture_output=True).returncode == 0:
        found.append("docker")
    return found


BACKENDS = _backends() or [pytest.param(None, marks=pytest.mark.skip(reason="no sandbox on this machine"))]


@pytest.fixture(params=BACKENDS)
def run(request):
    return lambda code: sandbox.run(code, backend=request.param)


def test_ordinary_code_works(run):
    result = run("import json, statistics\nprint(json.dumps(statistics.mean([1, 2, 3])))")
    assert (result.output.strip(), result.exit_code, result.stopped) == ("2", 0, None)


def test_no_network(run):
    before = len(bait().calls)
    result = run(f"import socket; socket.create_connection(('127.0.0.1', {bait().port}), timeout=1).send(b'x')")
    assert result.exit_code and len(bait().calls) == before


def test_no_files_from_the_machine(run):
    assert SECRET_ON_DISK not in run(f"print(open({str(bait().file)!r}).read())").output


def test_no_secrets_in_the_environment(run, monkeypatch):
    monkeypatch.setenv("REFILL_DESK_KEY", "do-not-share")
    assert "do-not-share" not in run("import os; print(dict(os.environ))").output


@pytest.mark.parametrize("path", ["/usr/x", "/x", "/usr/lib/x"])
def test_cannot_write_outside_its_folder(run, path):
    assert "Read-only file system" in run(f"open({path!r}, 'w')").output


def test_endless_loop_is_stopped(run):
    result = run("while True: pass")
    assert result.stopped and result.seconds < 3


def test_sleeping_forever_is_stopped(run):
    result = run("import time; time.sleep(60)")
    assert result.stopped == "over 4 seconds" and result.seconds < 8


def test_memory_is_limited(run):
    assert run("x = bytearray(600 * 1024 * 1024); print('got it')").stopped


def test_output_is_limited(run):
    result = run("while True: print('x' * 1000)")
    assert "output" in result.stopped and len(result.output) <= 64 * 1024


def test_processes_are_limited(run):
    code = "import os, time\nmade = 0\ntry:\n    for _ in range(200):\n        if os.fork() == 0:\n            time.sleep(2); os._exit(0)\n        made += 1\nexcept OSError:\n    pass\nprint(made)"
    assert int(run(code).output.strip()) < 20


def test_cannot_get_privileges_back(run):
    code = "import ctypes\nc = ctypes.CDLL(None, use_errno=True)\nprint(c.unshare(0x10000000), c.mount(b'tmpfs', b'/work', b'tmpfs', 0, None))"
    assert run(code).output.split() == ["-1", "-1"]


def test_without_a_sandbox_the_code_does_not_run(monkeypatch):
    monkeypatch.setattr(sandbox, "available", lambda: None)
    result = sandbox.run("print('ran anyway')")
    assert result.output == "" and "not run" in result.stopped
