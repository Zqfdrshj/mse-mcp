import os
import struct
import threading
import unittest
import uuid
from unittest.mock import patch
from contextlib import closing

from mse_mcp import audit, commands

if os.name == "nt":
    import pywintypes
    import win32api
    import win32con
    import win32event
    import win32pipe
    import win32security
    from mse_mcp import windows, windows_audit


@unittest.skipUnless(os.name == "nt", "Windows native API tests")
class WindowsTests(unittest.TestCase):
    def test_privileged_account_rejected(self):
        for user, groups, expected in (
                (windows.SYSTEM, set(), True),
                ("S-1-5-21-1-2-3-1001", {windows.ADMIN}, True),
                ("S-1-5-21-1-2-3-1001", set(), False)):
            with patch.object(windows, "identity", return_value=(user, groups)):
                self.assertEqual(windows.privileged(), expected)

    def test_missing_collector(self):
        with self.assertRaises(OSError):
            windows_audit.send(b"{}", r"\\.\pipe\mse-mcp-test-" + uuid.uuid4().hex)

    def _pipe(self, name, owner, aces):
        return win32pipe.CreateNamedPipe(
            name, win32pipe.PIPE_ACCESS_DUPLEX | win32con.FILE_FLAG_OVERLAPPED | 0x00080000,
            win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | 0x00000008,
            1, 4096, 4096, 5000, windows.security_attributes(owner, aces))

    def test_unprivileged_pipe_owner_rejected(self):
        user, _ = windows.identity()
        if user in (windows.ADMIN, windows.SYSTEM):
            self.skipTest("requires a user SID")
        path = r"\\.\pipe\mse-mcp-test-" + uuid.uuid4().hex
        with closing(self._pipe(path, user, windows.private_aces(user))):
            with self.assertRaises(PermissionError):
                windows_audit.send(b"{}", path)

    def test_pipe_protocol_and_peer(self):
        if not win32security.CheckTokenMembership(
                None, win32security.ConvertStringSidToSid(windows.ADMIN)):
            self.skipTest("administrator-owned pipe test requires elevation")
        user, _ = windows.identity()
        if user in (windows.ADMIN, windows.SYSTEM):
            self.skipTest("requires a user SID")
        path = r"\\.\pipe\mse-mcp-test-" + uuid.uuid4().hex
        received = []
        errors = []
        with closing(self._pipe(path, windows.ADMIN, windows_audit.pipe_aces(user))) as handle:
            def server():
                try:
                    windows_audit._overlapped(
                        handle, lambda ov: win32pipe.ConnectNamedPipe(handle, ov) or 0)
                    length, = struct.unpack("!I", windows_audit._read(handle, 4))
                    received.append(windows_audit._peer(handle)[0])
                    received.append(win32pipe.GetNamedPipeClientProcessId(handle))
                    received.append(windows_audit._read(handle, length))
                    windows_audit._write(handle, b"\x01")
                    received.append(windows_audit._read(handle, 1))
                except BaseException as exc:
                    errors.append(exc)
            thread = threading.Thread(target=server)
            thread.start()
            try:
                windows_audit.send(b'{"event":"test"}', path)
            finally:
                thread.join(12)
            self.assertFalse(thread.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(received, [user, os.getpid(), b'{"event":"test"}', b"\x01"])

    def test_timeout_terminates_descendants(self):
        command = (
            '$p = Start-Process -FilePath "$env:SystemRoot\\System32\\cmd.exe" '
            "-ArgumentList '/c','ping -n 60 127.0.0.1 >nul' -PassThru; "
            '[Console]::WriteLine($p.Id); Start-Sleep -Seconds 30')
        with patch.object(audit, "emit"):
            result = commands.execute_command(command, timeout_seconds=5)
        self.assertTrue(result["timed_out"], result)
        pid = int(result["stdout"].strip())
        try:
            handle = win32api.OpenProcess(win32con.SYNCHRONIZE, False, pid)
        except pywintypes.error as exc:
            self.assertEqual(exc.winerror, 87)
        else:
            with closing(handle):
                self.assertEqual(win32event.WaitForSingleObject(handle, 5000),
                                 win32event.WAIT_OBJECT_0)


if __name__ == "__main__":
    unittest.main()

