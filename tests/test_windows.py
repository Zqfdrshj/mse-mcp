import os
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mse_mcp import audit, commands

if os.name == "nt":
    import pywintypes
    import win32api
    import win32con
    import win32event
    from mse_mcp import windows, server


@unittest.skipUnless(os.name == "nt", "Windows native API tests")
class WindowsTests(unittest.TestCase):
    def test_privileged_account_detection(self):
        for user, groups, expected in (
                (windows.SYSTEM, set(), True),
                ("S-1-5-21-1-2-3-1001", {windows.ADMIN}, True),
                ("S-1-5-21-1-2-3-1001", set(), False)):
            with patch.object(windows, "identity", return_value=(user, groups)):
                self.assertEqual(windows.privileged(), expected)

    def test_server_uses_local_audit_without_privilege_restriction(self):
        with tempfile.TemporaryDirectory() as temporary, \
             patch.dict(os.environ, {"XDG_STATE_HOME": temporary}), \
             patch.object(audit, "_PROTECTED", False), \
             patch.object(windows, "privileged", side_effect=AssertionError("unexpected privilege check")), \
             patch.object(audit, "enable_protected_sink", side_effect=AssertionError("unexpected collector")), \
             patch.object(server.mcp, "run") as run:
            server.main()
            run.assert_called_once_with(transport="stdio")
            logs = list((Path(temporary) / "mse-mcp" / "audit").glob("*.jsonl"))
            self.assertEqual(len(logs), 1)
            events = [json.loads(line)["event"] for line in logs[0].read_text().splitlines()]
            self.assertEqual(events, ["server.start", "server.stop"])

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
            with windows.closing(handle):
                self.assertEqual(win32event.WaitForSingleObject(handle, 5000),
                                 win32event.WAIT_OBJECT_0)


if __name__ == "__main__":
    unittest.main()

