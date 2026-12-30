"""Durable, structured local audit for MCP tool invocations (never stdout)."""
import contextvars
import datetime
import functools
import hashlib
import inspect
import json
import os
import re
import stat
import socket
import struct
import sys
import threading
import time
import uuid
from pathlib import Path

if os.name == "nt":
    from mse_mcp import windows

_SESSION = uuid.uuid4().hex
_CALL = contextvars.ContextVar("audit_call", default=None)
_LOCK = threading.Lock()
_SEQUENCE = 0
_PREVIOUS = None
_PROTECTED = False
_SECRET = re.compile(r"(?i)(password|passwd|passphrase|secret|token|credential|api[-_ ]?key|authorization|bearer|private[-_ ]?key|cookie|-----BEGIN|://[^/\s]+:[^@\s]+@|\bsk-[a-z0-9_-]+)")
_LIMIT = 32768
_METADATA = frozenset(("path", "cwd", "offset", "max_bytes", "max_entries",
                       "max_output_bytes", "timeout_seconds", "job_id", "force",
                       "append", "create_parents"))
_RESULT = frozenset(("pid", "job_id", "started_at", "exit_code", "timed_out",
                     "duration_seconds", "running", "offset", "next_offset",
                     "total_bytes", "more_output", "size", "truncated",
                     "encoding", "bytes_written", "append", "signal", "forgotten",
                     "stdout_truncated", "stderr_truncated", "total", "uid",
                     "gid", "sid", "owner_sid", "is_admin", "is_root", "mode", "mtime", "is_symlink", "hostname",
                     "kernel", "python", "shell", "path", "cwd"))
_PAYLOAD = frozenset(("content", "content_base64", "stdout", "stderr", "output"))

def _directory():
    if os.name == "nt":
        owner, _ = windows.identity()
        parent = windows.private_directory(windows.state_directory() / "mse-mcp", owner)
        return windows.private_directory(parent / "audit", owner)
    state = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
    if not state.is_absolute():
        state = Path.home() / ".local/state"
    directory = state / "mse-mcp" / "audit"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    return directory

def _safe_string(value):
    if _SECRET.search(value):
        return {"redacted": True, "characters": len(value)}
    if len(value) > _LIMIT:
        return {"prefix": value[:_LIMIT], "characters": len(value), "truncated": True}
    return value

def _size(value):
    return len(value.encode("utf-8", errors="surrogatepass")) if isinstance(value, str) else None

def _arguments(values):
    data = {}
    for key, value in values.items():
        if key in _PAYLOAD:
            data[key + "_bytes"] = _size(value)
        elif key == "command":
            data[key] = (_safe_string(value) if os.environ.get("MSE_MCP_AUDIT_COMMANDS", "1") == "1"
                         else {"redacted": True, "characters": len(value)})
        elif key in _METADATA:
            data[key] = _safe_string(value) if isinstance(value, str) else value
    return data

def _result(value):
    if not isinstance(value, dict):
        return {"type": type(value).__name__}
    data = {}
    for key, item in value.items():
        if key in _PAYLOAD:
            data[key + "_bytes"] = _size(item)
        elif key in _RESULT:
            data[key] = _safe_string(item) if isinstance(item, str) else item
        elif key == "entries" and isinstance(item, list):
            data["entries_returned"] = len(item)
    return data

def _append(directory, filename, line):
    if os.name == "nt":
        owner, _ = windows.identity()
        windows.private_append(directory, filename, line, owner)
        return
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    dfd = os.open(directory, flags)
    try:
        info = os.fstat(dfd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise PermissionError("audit directory must be owned by the MCP account with mode 0700")
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        fd = os.open(filename, flags, 0o600, dir_fd=dfd)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                raise PermissionError("audit file must be a private regular file with one link")
            pending = memoryview(line)
            while pending:
                count = os.write(fd, pending)
                if count <= 0:
                    raise OSError("short audit write")
                pending = pending[count:]
            os.fsync(fd)
            os.fsync(dfd)
        finally:
            os.close(fd)
    finally:
        os.close(dfd)

def _identity_fields():
    if os.name == "nt":
        sid, _ = windows.identity()
        return {"sid": sid, "uid": None, "euid": None, "gid": None}
    return {"uid": os.getuid(), "euid": os.geteuid(), "gid": os.getgid()}


def emit(event, *, call_id=None, **fields):
    global _SEQUENCE, _PREVIOUS
    with _LOCK:
        now = datetime.datetime.now(datetime.timezone.utc)
        record = {"schema": 1, "timestamp": now.isoformat(timespec="microseconds"),
                  "monotonic_ns": time.monotonic_ns(), "session": _SESSION,
                  "sequence": _SEQUENCE + 1, "pid": os.getpid(), "ppid": os.getppid(),
                  **_identity_fields(),
                  "call_id": call_id if call_id is not None else _CALL.get(),
                  "event": event, "previous_sha256": _PREVIOUS, **fields}
        canonical = json.dumps(record, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
        digest = hashlib.sha256(canonical.encode("ascii")).hexdigest()
        record["sha256"] = digest
        line = (json.dumps(record, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii")
        # One file per process session/day: no inter-process line interleaving.
        filename = f"{now.date()}-{_SESSION}.jsonl"
        try:
            if _PROTECTED:
                _send_protected(line)
            else:
                _append(_directory(), filename, line)
        except OSError as exc:
            print(f"mse-mcp audit failure: {type(exc).__name__}", file=sys.stderr, flush=True)
            raise
        _SEQUENCE += 1
        _PREVIOUS = digest

def call_id():
    return _CALL.get()

def audited(func):
    signature = inspect.signature(func)
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        token = _CALL.set(uuid.uuid4().hex)
        started = time.monotonic_ns()
        try:
            bound = signature.bind(*args, **kwargs)
            bound.apply_defaults()
            emit("tool.begin", tool=func.__name__, arguments=_arguments(bound.arguments))
            try:
                result = func(*args, **kwargs)
            except BaseException as exc:
                emit("tool.error", tool=func.__name__, error_type=type(exc).__name__,
                     errno=getattr(exc, "errno", None), duration_ns=time.monotonic_ns()-started)
                raise
            emit("tool.end", tool=func.__name__, result=_result(result),
                 duration_ns=time.monotonic_ns()-started)
            return result
        finally:
            _CALL.reset(token)
    return wrapper

def enable_protected_sink():
    global _PROTECTED
    if os.name == "nt":
        raise OSError("the protected audit collector is Linux-only")
    _PROTECTED = True

def _send_protected(line, path="/run/mse-mcp-audit/submit.sock", expected_uid=0):
    if not 0 < len(line) <= 262144:
        raise ValueError("audit record too large")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(5)
        conn.connect(path)
        _, uid, _ = struct.unpack("3i", conn.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
        if uid != expected_uid:
            raise PermissionError("audit collector has an unexpected UID")
        conn.sendall(struct.pack("!I", len(line)) + line)
        if conn.recv(1) != b"\x01":
            raise OSError("audit collector did not acknowledge durable storage")
