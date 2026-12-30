"""Arbitrary shell execution and durable output for long-running commands.

Commands run with the dedicated non-root account and its operating-system permissions.
"""

import os
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path

from mse_mcp import audit

if os.name == "nt":
    from mse_mcp import windows

_JOBS: dict[str, tuple[subprocess.Popen, Path, float]] = {}
_LOCK = threading.Lock()
_SECRET_ENV = ("CONTROL_PLANE_API_KEY", "OPENAI_API_KEY", "OPENAI_ADMIN_KEY",
               "CLOUDFLARED_TUNNEL_TOKEN")


def _command_env() -> dict[str, str]:
    return {key: value for key, value in os.environ.items() if key.upper() not in _SECRET_ENV}


def _job_directory() -> Path:
    if os.name == "nt":
        owner, _ = windows.identity()
        parent = windows.private_directory(windows.state_directory() / "mse-mcp", owner)
        return windows.private_directory(parent / "jobs", owner)
    state = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
    if not state.is_absolute():
        state = Path.home() / ".local/state"
    directory = state / "mse-mcp" / "jobs"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise PermissionError("MCP job directory must be owned by the current user with mode 0700")
    return directory


def _shell() -> str:
    if os.name == "nt":
        return windows.shell()
    return shutil.which("zsh") or shutil.which("sh") or "/bin/sh"


def _cwd(cwd: str | None) -> str | None:
    return str(Path(cwd).expanduser().absolute()) if cwd else None


def _tail(file, max_bytes: int) -> tuple[str, bool]:
    file.seek(0, os.SEEK_END)
    size = file.tell()
    file.seek(max(0, size - max_bytes))
    return file.read().decode("utf-8", errors="replace"), size > max_bytes


def _spawn(command, cwd, stdout, stderr):
    if os.name == "nt":
        return windows.JobProcess(command, _cwd(cwd), stdout, stderr, _command_env())
    return subprocess.Popen([_shell(), "-c", command], cwd=_cwd(cwd),
                            stdout=stdout, stderr=stderr, start_new_session=True,
                            stdin=subprocess.DEVNULL, env=_command_env())


def _terminate(proc, force=True):
    if os.name == "nt":
        proc.terminate_tree(force)
    else:
        os.killpg(proc.pid, signal.SIGKILL if force else signal.SIGTERM)


def execute_command(command: str, cwd: str | None = None, timeout_seconds: int = 30,
                    max_output_bytes: int = 131072) -> dict:
    """Execute an arbitrary shell command and return exit status and tail output."""
    if not 1 <= timeout_seconds <= 100 or not 1 <= max_output_bytes <= 1048576:
        raise ValueError("timeout_seconds must be 1..100; max_output_bytes 1..1048576")
    started = time.monotonic()
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        proc = _spawn(command, cwd, stdout, stderr)
        try:
            audit.emit("process.spawn", child_pid=proc.pid, mode="execute")
        except BaseException:
            if proc.poll() is None:
                _terminate(proc)
            proc.wait()
            raise
        timed_out = False
        try:
            proc.wait(timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            timed_out = True
            _terminate(proc)
            proc.wait()
        audit.emit("process.exit", child_pid=proc.pid, exit_code=proc.returncode,
                   timed_out=timed_out, mode="execute")
        stdout_text, stdout_truncated = _tail(stdout, max_output_bytes)
        stderr_text, stderr_truncated = _tail(stderr, max_output_bytes)
    return {"exit_code": proc.returncode, "timed_out": timed_out,
            "duration_seconds": round(time.monotonic() - started, 3),
            "stdout": stdout_text, "stderr": stderr_text,
            "stdout_truncated": stdout_truncated,
            "stderr_truncated": stderr_truncated}


def start_process(command: str, cwd: str | None = None) -> dict:
    """Start a long-running shell command, logging stdout and stderr for later reads."""
    directory = _job_directory()
    job_id = uuid.uuid4().hex
    log_file = directory / f"{job_id}.log"
    with log_file.open("xb") as log:
        proc = _spawn(command, cwd, log, subprocess.STDOUT)
    started = time.time()
    try:
        audit.emit("process.spawn", child_pid=proc.pid, job_id=job_id, mode="managed")
    except BaseException:
        if proc.poll() is None:
            _terminate(proc)
        proc.wait()
        raise
    with _LOCK:
        _JOBS[job_id] = (proc, log_file, started)
    def observe_exit():
        code = proc.wait()
        try:
            audit.emit("process.exit", call_id=launch_call_id, child_pid=proc.pid,
                       job_id=job_id, exit_code=code, mode="managed")
        except OSError:
            pass  # emit already reports audit failure on stderr.
    launch_call_id = audit.call_id()
    threading.Thread(target=observe_exit, name="mse-mcp-job-audit", daemon=True).start()
    return {"job_id": job_id, "pid": proc.pid, "started_at": started}


def read_process(job_id: str, offset: int = 0, max_bytes: int = 131072) -> dict:
    """Read new process output by byte offset and inspect its completion status."""
    if offset < 0 or not 1 <= max_bytes <= 1048576:
        raise ValueError("offset must be >= 0 and max_bytes between 1 and 1048576")
    with _LOCK:
        proc, log_file, started = _JOBS[job_id]
    with log_file.open("rb") as stream:
        stream.seek(offset)
        content = stream.read(max_bytes)
        size = os.fstat(stream.fileno()).st_size
    exit_code = proc.poll()
    return {"job_id": job_id, "pid": proc.pid, "started_at": started,
            "running": exit_code is None, "exit_code": exit_code,
            "offset": offset, "next_offset": offset + len(content),
            "total_bytes": size, "more_output": offset + len(content) < size,
            "output": content.decode("utf-8", errors="replace")}


def terminate_process(job_id: str, force: bool = False) -> dict:
    """Terminate the managed process tree; Windows uses forced job termination."""
    with _LOCK:
        proc, _, _ = _JOBS[job_id]
    if proc.poll() is None:
        _terminate(proc, force)
    return {"job_id": job_id, "pid": proc.pid,
            "signal": "TERMINATE" if os.name == "nt" else ("KILL" if force else "TERM")}


def forget_process(job_id: str) -> dict:
    """Forget a finished job and delete its saved output."""
    with _LOCK:
        proc, logfile, _ = _JOBS[job_id]
        exit_code = proc.poll()
        if exit_code is None:
            raise ValueError("process is still running; terminate it first")
        _JOBS.pop(job_id)
    logfile.unlink(missing_ok=True)
    return {"job_id": job_id, "exit_code": exit_code, "forgotten": True}
