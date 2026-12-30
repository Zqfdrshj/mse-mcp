import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mse_mcp import audit

if os.name == "nt":
    from mse_mcp import windows
    import win32security

class AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.env = patch.dict(os.environ, {"XDG_STATE_HOME": self.tmp.name, "MSE_MCP_AUDIT_COMMANDS": "1"})
        self.env.start()
        self.addCleanup(self.env.stop)

    def records(self):
        return [json.loads(line) for path in sorted(Path(self.tmp.name).rglob("*.jsonl"))
                for line in path.read_text().splitlines()]

    def test_begin_end_and_hash(self):
        @audit.audited
        def command(command, timeout_seconds=30):
            return {"exit_code": 0, "stdout": "private output"}
        command("printf hello")
        begin, end = self.records()
        self.assertEqual(begin["arguments"]["command"], "printf hello")
        self.assertEqual(begin["arguments"]["timeout_seconds"], 30)
        self.assertEqual(begin["call_id"], end["call_id"])
        self.assertEqual(end["previous_sha256"], begin["sha256"])
        self.assertEqual(end["result"]["exit_code"], 0)
        self.assertNotIn("private output", json.dumps(end))
        for event in (begin, end):
            digest = event.pop("sha256")
            canonical = json.dumps(event, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
            self.assertEqual(digest, hashlib.sha256(canonical.encode("ascii")).hexdigest())

    def test_error_and_redaction(self):
        @audit.audited
        def command(command, content):
            raise ValueError("private error")
        with self.assertRaises(ValueError):
            command("curl -H 'Authorization: Bearer abc123'", "private payload")
        begin, error = self.records()
        self.assertTrue(begin["arguments"]["command"]["redacted"])
        self.assertEqual(error["error_type"], "ValueError")
        for secret in ("abc123", "private payload", "private error"):
            self.assertNotIn(secret, json.dumps([begin, error]))

    def test_fail_closed(self):
        called = []
        @audit.audited
        def action():
            called.append(True)
        with patch.object(audit, "_append", side_effect=OSError("disk unavailable")):
            with self.assertRaises(OSError):
                action()
        self.assertFalse(called)

    def test_private_file(self):
        audit.emit("test")
        file = next(Path(self.tmp.name).rglob("*.jsonl"))
        if os.name == "nt":
            owner, _ = windows.identity()
            for path in (file, file.parent):
                descriptor = win32security.GetNamedSecurityInfo(
                    str(path), win32security.SE_FILE_OBJECT, windows.SECURITY_INFO)
                windows.verify_security(descriptor, owner, windows.private_aces(owner))
        else:
            self.assertEqual(file.stat().st_mode & 0o777, 0o600)
            self.assertEqual(file.parent.stat().st_mode & 0o777, 0o700)

    @unittest.skipIf(os.name == "nt", "Windows symlink creation may require privileges")
    def test_symlink_rejected(self):
        directory = audit._directory()
        target = Path(self.tmp.name) / "target"
        target.write_text("unchanged")
        (directory / "bad.jsonl").symlink_to(target)
        with self.assertRaises(OSError):
            audit._append(directory, "bad.jsonl", b"bad")
        self.assertEqual(target.read_text(), "unchanged")

    @unittest.skipUnless(os.name == "nt", "Windows ACL and hardlink test")
    def test_windows_hardlink_rejected(self):
        directory = audit._directory()
        target = Path(self.tmp.name) / "target"
        target.write_text("unchanged")
        os.link(target, directory / "bad.jsonl")
        with self.assertRaises(PermissionError):
            audit._append(directory, "bad.jsonl", b"bad")
        self.assertEqual(target.read_text(), "unchanged")


if __name__ == "__main__":
    unittest.main()
