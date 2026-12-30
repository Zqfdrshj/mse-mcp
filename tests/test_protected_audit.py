import json
import os
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from mse_mcp import audit

if os.name != "nt":
    from mse_mcp import audit_collector

class ProtectedAuditTests(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "Linux peer credentials")
    def test_runtime_mode_with_restrictive_umask(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "runtime"
            previous = os.umask(0o077)
            try:
                fd = audit_collector.check_directory(directory, 0o755, os.geteuid())
                os.close(fd)
                self.assertEqual(directory.stat().st_mode & 0o777, 0o755)
            finally:
                os.umask(previous)

    @unittest.skipIf(os.name == "nt", "Linux peer credentials")
    def test_durable_acknowledgement(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "socket"
            logs = Path(tmp) / "logs"
            dfd = audit_collector.check_directory(logs, 0o700, os.geteuid())
            self.addCleanup(os.close, dfd)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                listener.bind(str(path))
                listener.listen()
                def receive():
                    conn, _ = listener.accept()
                    with conn:
                        audit_collector.handle(conn, dfd, os.getuid(), os.geteuid())
                thread = threading.Thread(target=receive)
                thread.start()
                try:
                    audit._send_protected(b'{"event":"test"}', str(path), os.geteuid())
                finally:
                    thread.join(6)
                self.assertFalse(thread.is_alive())
                record = json.loads(next(logs.glob("*.jsonl")).read_text())
                self.assertEqual(record["event"]["event"], "test")
                self.assertEqual(record["peer_uid"], os.getuid())
                self.assertEqual(record["peer_pid"], os.getpid())

    @unittest.skipIf(os.name == "nt", "Linux protected audit collector")
    def test_protected_mode_has_no_local_fallback(self):
        with patch.object(audit, "_PROTECTED", True), \
             patch.object(audit, "_send_protected", side_effect=OSError("unavailable")), \
             patch.object(audit, "_append") as local:
            with self.assertRaises(OSError):
                audit.emit("test")
            local.assert_not_called()

    @unittest.skipIf(os.name == "nt", "Linux peer credentials")
    def test_wrong_peer_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "socket")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                listener.bind(path)
                listener.listen()
                with self.assertRaises(PermissionError):
                    audit._send_protected(b'{}', path, os.geteuid() + 1)

if __name__ == "__main__":
    unittest.main()
