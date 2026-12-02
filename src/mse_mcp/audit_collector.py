#!/usr/bin/python3
"""Independent local audit sink. Never execute or trust submitted data."""
import datetime
import json
import os
import pwd
import socket
import stat
import struct
import sys
from pathlib import Path

MAX_RECORD = 262144
SOCKET_PATH = Path("/run/mse-mcp-audit/submit.sock")
LOG_DIR = Path("/var/log/mse-mcp-audit")
PEER_FORMAT = "3i"

def receive_exact(conn, length):
    data = bytearray()
    while len(data) < length:
        chunk = conn.recv(length - len(data))
        if not chunk:
            raise EOFError("incomplete audit record")
        data.extend(chunk)
    return bytes(data)

def peer(conn):
    return struct.unpack(PEER_FORMAT, conn.getsockopt(
        socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize(PEER_FORMAT)))

def check_directory(directory, mode, owner):
    try:
        directory.mkdir(mode=mode)
        created = True
    except FileExistsError:
        created = False
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if info.st_uid != owner:
            raise PermissionError("unsafe audit directory owner")
        if created:
            os.fchmod(fd, mode)
            info = os.fstat(fd)
        if stat.S_IMODE(info.st_mode) != mode:
            raise PermissionError("unsafe audit directory")
    except BaseException:
        os.close(fd)
        raise
    return fd

def persist(dfd, record, owner):
    now = datetime.datetime.now(datetime.timezone.utc)
    record = {"collector_utc": now.isoformat(timespec="microseconds"), **record}
    payload = (json.dumps(record, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
               + "\n").encode("ascii")
    fd = os.open(f"{now.date()}.jsonl", os.O_WRONLY | os.O_CREAT | os.O_APPEND |
                 os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600, dir_fd=dfd)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise PermissionError("unsafe audit log")
        pending = memoryview(payload)
        while pending:
            count = os.write(fd, pending)
            if count <= 0:
                raise OSError("short audit write")
            pending = pending[count:]
        os.fsync(fd)
        os.fsync(dfd)
    finally:
        os.close(fd)

def handle(conn, dfd, allowed_uid, owner):
    conn.settimeout(3)
    pid, uid, gid = peer(conn)
    identity = {"peer_pid": pid, "peer_uid": uid, "peer_gid": gid}
    if uid != allowed_uid:
        persist(dfd, {"kind": "collector.reject", **identity, "reason": "uid"}, owner)
        return
    try:
        length, = struct.unpack("!I", receive_exact(conn, 4))
        if not 0 < length <= MAX_RECORD:
            raise ValueError("length")
        raw = receive_exact(conn, length)
        event = json.loads(raw)
        if not isinstance(event, dict):
            raise ValueError("record")
        # Validate serialization before opening the log (including NaN/deep data).
        json.dumps(event, allow_nan=False)
    except (ValueError, EOFError, UnicodeError, RecursionError, TimeoutError) as exc:
        persist(dfd, {"kind": "collector.reject", **identity,
                      "reason": type(exc).__name__}, owner)
        return
    persist(dfd, {"kind": "mcp.event", **identity, "event": event}, owner)
    # Acknowledgement means the record was durably stored.
    conn.sendall(b"\x01")

def main():
    if os.getuid() != 0 or os.geteuid() != 0:
        raise SystemExit("collector must be started by the administrator")
    os.umask(0o077)
    account = pwd.getpwnam("chatgpt")
    runtime_fd = check_directory(SOCKET_PATH.parent, 0o755, 0)
    log_fd = check_directory(LOG_DIR, 0o700, 0)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        # Root-owned directory prevents unprivileged socket replacement.
        try:
            info = SOCKET_PATH.lstat()
            if not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0:
                raise PermissionError("unsafe existing socket")
            # Do not displace a live collector.
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                probe.settimeout(1)
                try:
                    probe.connect(str(SOCKET_PATH))
                except ConnectionRefusedError:
                    SOCKET_PATH.unlink()
                else:
                    raise RuntimeError("collector already running")
        except FileNotFoundError:
            pass
        listener.bind(str(SOCKET_PATH))
        os.chown(SOCKET_PATH, 0, account.pw_gid)
        os.chmod(SOCKET_PATH, 0o660)
        listener.listen(32)
        persist(log_fd, {"kind": "collector.start", "pid": os.getpid()}, 0)
        while True:
            conn, _ = listener.accept()
            with conn:
                try:
                    handle(conn, log_fd, account.pw_uid, 0)
                except (OSError, ValueError, RecursionError) as exc:
                    print("audit collector error: " + type(exc).__name__,
                          file=sys.stderr, flush=True)
    finally:
        listener.close()
        os.close(log_fd)
        os.close(runtime_fd)

if __name__ == "__main__":
    main()
