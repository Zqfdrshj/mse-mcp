"""Independent Windows audit collector using an authenticated local named pipe."""

import argparse
import datetime
import json
import os
import struct
import sys
import time
from pathlib import Path

import pywintypes
import win32api
import win32con
import win32event
import win32file
import win32pipe
import win32security

from mse_mcp import windows

PIPE = r"\\.\pipe\mse-mcp-audit"
MAX_RECORD = 262144
# Do not grant FILE_APPEND_DATA/FILE_CREATE_PIPE_INSTANCE to the MCP client.
CLIENT_ACCESS = 0x00120003
SERVER_ACCESS = 0x001F01FF
PENDING = 997
CONNECTED = 535
TIMEOUT = 5000


def pipe_aces(client):
    return {windows.ADMIN: SERVER_ACCESS, windows.SYSTEM: SERVER_ACCESS,
            client: CLIENT_ACCESS}


def _overlapped(handle, operation, timeout=TIMEOUT):
    overlap = pywintypes.OVERLAPPED()
    with windows.closing(win32event.CreateEvent(None, True, False, None)) as event:
        overlap.hEvent = event
        result = operation(overlap)
        if result == CONNECTED:
            return 0
        if result == PENDING:
            wait = win32event.WaitForSingleObject(event, timeout)
            if wait != win32event.WAIT_OBJECT_0:
                try:
                    win32file.CancelIo(handle)
                finally:
                    try:
                        win32file.GetOverlappedResult(handle, overlap, True)
                    except pywintypes.error:
                        pass
                raise TimeoutError("Windows audit pipe timeout")
        return win32file.GetOverlappedResult(handle, overlap, True)


def _read(handle, length):
    deadline = time.monotonic() + TIMEOUT / 1000
    data = bytearray()
    while len(data) < length:
        buffer = win32file.AllocateReadBuffer(length - len(data))
        remaining = int((deadline - time.monotonic()) * 1000)
        if remaining <= 0:
            raise TimeoutError("Windows audit pipe timeout")
        count = _overlapped(handle, lambda ov: win32file.ReadFile(handle, buffer, ov)[0],
                            remaining)
        if count <= 0:
            raise EOFError("incomplete audit record")
        data.extend(bytes(buffer)[:count])
    return bytes(data)


def _write(handle, data):
    count = _overlapped(handle, lambda ov: win32file.WriteFile(handle, data, ov)[0])
    if count != len(data):
        raise OSError("short Windows audit pipe write")


def send(line, path=PIPE):
    if not 0 < len(line) <= MAX_RECORD:
        raise ValueError("audit record too large")
    client, _ = windows.identity()
    try:
        # SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION prevents the server
        # from using the client identity for anything beyond identification.
        deadline = time.monotonic() + 5
        while True:
            try:
                handle = win32file.CreateFile(
                    path, CLIENT_ACCESS, 0, None, win32con.OPEN_EXISTING,
                    win32con.FILE_FLAG_OVERLAPPED | 0x00100000 | 0x00010000, None)
                break
            except pywintypes.error as exc:
                if exc.winerror != 231 or time.monotonic() >= deadline:
                    raise
                win32pipe.WaitNamedPipe(path, max(1, int((deadline - time.monotonic()) * 1000)))
        with windows.closing(handle):
            descriptor = win32security.GetSecurityInfo(
                handle, win32security.SE_FILE_OBJECT, windows.SECURITY_INFO)
            windows.verify_security(descriptor, windows.ADMIN, pipe_aces(client))
            _write(handle, struct.pack("!I", len(line)) + line)
            if _read(handle, 1) != b"\x01":
                raise OSError("audit collector did not acknowledge durable storage")
            _write(handle, b"\x01")  # Let the server know the ACK was consumed.
    except (pywintypes.error, EOFError) as exc:
        raise OSError("Windows audit collector unavailable") from exc


def _peer(handle):
    win32security.ImpersonateNamedPipeClient(handle)
    try:
        with windows.closing(win32security.OpenThreadToken(win32api.GetCurrentThread(),
                                                  win32con.TOKEN_QUERY, True)) as token:
            return windows.token_identity(token)
    finally:
        try:
            win32security.RevertToSelf()
        except BaseException:
            # Never continue a privileged service with an unknown thread token.
            os._exit(1)


def _persist(logs, record):
    now = datetime.datetime.now(datetime.timezone.utc)
    line = (json.dumps({"collector_utc": now.isoformat(timespec="microseconds"), **record},
                       ensure_ascii=True, separators=(",", ":"), allow_nan=False)
            + "\n").encode("ascii")
    windows.private_append(logs, f"{now.date()}.jsonl", line, windows.ADMIN)


def _handle(handle, logs, allowed):
    length, = struct.unpack("!I", _read(handle, 4))
    user, groups = _peer(handle)
    peer_pid = win32pipe.GetNamedPipeClientProcessId(handle)
    if user != allowed or windows.ADMIN in groups or user == windows.SYSTEM:
        _persist(logs, {"kind": "collector.reject", "peer_sid": user, "peer_pid": peer_pid, "reason": "sid"})
        return
    if not 0 < length <= MAX_RECORD:
        _persist(logs, {"kind": "collector.reject", "peer_sid": user, "peer_pid": peer_pid, "reason": "length"})
        return
    try:
        event = json.loads(_read(handle, length))
        if not isinstance(event, dict):
            raise ValueError("record")
        json.dumps(event, allow_nan=False)
    except (ValueError, UnicodeError, RecursionError):
        _persist(logs, {"kind": "collector.reject", "peer_sid": user, "peer_pid": peer_pid, "reason": "record"})
        return
    _persist(logs, {"kind": "mcp.event", "peer_sid": user, "peer_pid": peer_pid, "event": event})
    _write(handle, b"\x01")
    _read(handle, 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--account", required=True, help="Dedicated Windows standard account")
    args = parser.parse_args()
    if not win32security.CheckTokenMembership(None, win32security.ConvertStringSidToSid(windows.ADMIN)):
        raise SystemExit("collector requires an elevated administrator")
    sid, _, kind = win32security.LookupAccountName(None, args.account)
    allowed = windows.sid_string(sid)
    if kind != 1 or allowed in (windows.ADMIN, windows.SYSTEM):
        raise SystemExit("collector requires a dedicated standard user account")
    # Use the known Windows ProgramData folder, not a caller-controlled path.
    from win32com.shell import shell, shellcon
    root = Path(shell.SHGetFolderPath(0, shellcon.CSIDL_COMMON_APPDATA, None, 0))
    logs = windows.private_directory(root / "mse-mcp-audit", windows.ADMIN)
    attributes = windows.security_attributes(windows.ADMIN, pipe_aces(allowed))
    # FIRST_PIPE_INSTANCE rejects squatting; remote clients are prohibited.
    with windows.closing(win32pipe.CreateNamedPipe(
            PIPE, win32pipe.PIPE_ACCESS_DUPLEX | win32con.FILE_FLAG_OVERLAPPED | 0x00080000,
            win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | 0x00000008,
            1, MAX_RECORD + 4, MAX_RECORD + 4, 5000, attributes)) as handle:
        _persist(logs, {"kind": "collector.start", "pid": os.getpid(), "allowed_sid": allowed})
        print("mse-mcp audit collector ready", file=sys.stderr, flush=True)
        while True:
            try:
                _overlapped(handle, lambda ov: win32pipe.ConnectNamedPipe(handle, ov) or 0,
                            win32event.INFINITE)
                _handle(handle, logs, allowed)
            except (OSError, EOFError, ValueError, pywintypes.error) as exc:
                print("audit collector error: " + type(exc).__name__, file=sys.stderr, flush=True)
            finally:
                try:
                    win32pipe.DisconnectNamedPipe(handle)
                except pywintypes.error as exc:
                    if exc.winerror != 233:
                        raise


if __name__ == "__main__":
    main()

