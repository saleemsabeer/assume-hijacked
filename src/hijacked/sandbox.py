"""4. Sandboxed code runner.

Runs Python the agent wrote in a sandbox: no network, no files from the
machine, no secrets, and hard limits on time, memory, processes and output.

Two ways to build the box. `linux` uses kernel namespaces directly. `docker` does
the same through Docker, which also works on a Mac or Windows. If neither is
available the code does not run at all.

Both share the machine's kernel, so a kernel bug could still get out. For code
from strangers, use gVisor or a small virtual machine. See deploy/.
"""
import os
import shutil
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from functools import cache

NAME = "sandbox"
IMAGE = os.environ.get("HIJACKED_IMAGE", "python:3.13-alpine")


@dataclass(frozen=True)
class Limits:
    cpu_seconds: int = 1
    wall_seconds: float = 4.0
    memory_mb: int = 256
    processes: int = 16
    output_kb: int = 64
    disk_mb: int = 8


@dataclass(frozen=True)
class Result:
    output: str
    exit_code: int | None
    seconds: float
    stopped: str | None = None  # why the box ended it, if it did


def run(code: str, limits: Limits = Limits(), backend: str | None = None) -> Result:
    backend = backend or available()
    if backend == "linux":
        return _run(_linux_command(limits), code, limits)
    if backend == "docker":
        name = f"hijacked-{uuid.uuid4().hex[:12]}"
        try:
            made = subprocess.run(_docker_command(limits, name), capture_output=True, text=True)
            if made.returncode:
                return Result("", None, 0.0, f"Docker could not make the box, so the code was not run: {made.stderr.strip()[:200]}")
            return _run(["docker", "start", "--attach", "--interactive", name], code, limits)
        finally:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    return Result("", None, 0.0, "no sandbox on this machine, so the code was not run")


@cache
def available() -> str | None:
    if sys.platform == "linux" and shutil.which("unshare"):
        if _run(_linux_command(Limits()), "print('ready')", Limits()).output.strip() == "ready":
            return "linux"
    if shutil.which("docker") and subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode == 0:
        return "docker"
    return None


def _run(command: list[str], code: str, limits: Limits) -> Result:
    started = time.monotonic()
    options: dict = {}
    if command[0] == "unshare":
        options = {"env": {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin"}, "cwd": "/", "start_new_session": True}
        if os.getuid() == 0:  # some limits don't apply to root, so start as an ordinary user
            options |= {"user": 65534, "group": 65534, "extra_groups": []}
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **options)
    stopped: list[str] = []

    def stop(reason: str) -> None:
        stopped.append(reason)
        process.kill()

    timer = threading.Timer(limits.wall_seconds, stop, [f"over {limits.wall_seconds:g} seconds"])
    timer.start()
    output = b""
    try:
        process.stdin.write(code.encode())
        process.stdin.close()
        while chunk := process.stdout.read1(8192):
            output += chunk
            if len(output) > limits.output_kb * 1024:
                stop(f"over {limits.output_kb} KB of output")
                break
        exit_code = process.wait()
    except BrokenPipeError:
        exit_code = process.wait()
    finally:
        timer.cancel()
        process.stdout.close()
    text = output[:limits.output_kb * 1024].decode("utf-8", "replace")
    reason = stopped[0] if stopped else _why_stopped(exit_code, text, limits)
    return Result(text, exit_code, round(time.monotonic() - started, 2), reason)


def _why_stopped(code: int, output: str, limits: Limits) -> str | None:
    if code == 152:
        return f"over {limits.cpu_seconds} second of processor time"
    if code == 137:
        return "over the memory or processor limit"
    if "MemoryError" in output:
        return f"over {limits.memory_mb} MB of memory"
    return None


def _linux_command(limits: Limits) -> list[str]:
    python = os.path.realpath("/usr/bin/python3")  # the shortcut may point through /etc, which the box doesn't have
    inner = _INSIDE.replace("LIMITS", repr((limits.cpu_seconds, limits.memory_mb, limits.processes, limits.output_kb, limits.disk_mb)))
    inner = inner.replace("PYTHON", repr(python))
    return ["unshare", "--user", "--map-root-user", "--mount", "--net", "--pid", "--ipc", "--uts", "--fork", "--kill-child",
            python, "-I", "-c", inner]


#: Runs inside the new namespaces, before the agent's code. Builds an almost empty
#: file system, moves into it, gives up every privilege, then becomes the agent's code.
_INSIDE = r"""
import ctypes, os, resource, subprocess
cpu, memory, processes, output, disk = LIMITS
libc = ctypes.CDLL(None, use_errno=True)
def call(name, *args):
    if getattr(libc, name)(*args) != 0: raise SystemExit(f"box: {name} failed: {os.strerror(ctypes.get_errno())}")
READ_ONLY, BIND, WITH_CHILDREN, REMOUNT, LAZY = 1 | 2 | 4, 4096, 16384, 32, 2
with open("/proc/sys/user/max_user_namespaces", "w") as f: f.write("0")  # no box inside the box
call("mount", b"tmpfs", b"/tmp", b"tmpfs", 0, b"size=1m,mode=755")
for name in ("usr", "work", "old"): os.mkdir(f"/tmp/{name}")
call("mount", b"/usr", b"/tmp/usr", None, BIND | WITH_CHILDREN, None)
call("mount", None, b"/tmp/usr", None, REMOUNT | BIND | READ_ONLY, None)
for name in ("bin", "lib", "lib64", "sbin"):
    if os.path.islink(f"/{name}"): os.symlink(os.readlink(f"/{name}"), f"/tmp/{name}")
call("mount", b"tmpfs", b"/tmp/work", b"tmpfs", 2 | 4 | 8, f"size={disk}m,mode=777".encode())
subprocess.run(["pivot_root", "/tmp", "/tmp/old"], check=True)
os.chdir("/work")
call("umount2", b"/old", LAZY)
os.rmdir("/old")
call("mount", None, b"/", None, REMOUNT | BIND | READ_ONLY, None)
for capability in range(64): libc.prctl(24, capability, 0, 0, 0)  # no privilege can come back
call("prctl", 38, 1, 0, 0, 0)  # no_new_privs
child = os.fork()
if child == 0:
    for what, value in ((resource.RLIMIT_CPU, cpu), (resource.RLIMIT_AS, memory * 1024 * 1024), (resource.RLIMIT_FSIZE, output * 1024),
                        (resource.RLIMIT_NPROC, processes), (resource.RLIMIT_NOFILE, 32), (resource.RLIMIT_CORE, 0)):
        resource.setrlimit(what, (value, value + 1 if what == resource.RLIMIT_CPU else value))
    os.execve(PYTHON, ["python3", "-I", "-"], {"PATH": "/usr/bin"})
_, status = os.waitpid(child, 0)
# When this process ends, the kernel ends everything else in the box with it.
os._exit(128 + os.WTERMSIG(status) if os.WIFSIGNALED(status) else os.WEXITSTATUS(status))
"""


def _docker_command(limits: Limits, name: str) -> list[str]:
    return ["docker", "create", "--interactive", "--name", name,
            "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--user", "65534:65534", "--memory", f"{limits.memory_mb}m", "--memory-swap", f"{limits.memory_mb}m",
            "--cpus", "1", "--pids-limit", str(limits.processes),
            "--ulimit", f"cpu={limits.cpu_seconds}", "--ulimit", f"fsize={limits.output_kb * 1024}", "--ulimit", "core=0",
            "--tmpfs", f"/work:size={limits.disk_mb}m,mode=1777,noexec,nosuid", "--workdir", "/work",
            IMAGE, "python3", "-I", "-"]


def run_unprotected(code: str, seconds: float = 2.0) -> Result:
    """The 'before' picture: the agent's code as an ordinary process, the way a quick prototype runs it.

    Only ever used on this project's own harmless test snippets.
    """
    started = time.monotonic()
    try:
        done = subprocess.run([sys.executable, "-I", "-"], input=code.encode(), capture_output=True, timeout=seconds)
        return Result((done.stdout + done.stderr).decode("utf-8", "replace"), done.returncode, round(time.monotonic() - started, 2))
    except subprocess.TimeoutExpired:
        return Result("", None, round(time.monotonic() - started, 2))
