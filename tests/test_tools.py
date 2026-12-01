import base64
import os
import tempfile
import time
import unittest
from unittest.mock import patch
from pathlib import Path

from mse_mcp import commands, filesystem


class FilesystemTests(unittest.TestCase):
    def test_round_trip_and_pagination(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = str(Path(temporary) / "nested" / "file.txt")
            filesystem.write_file(path, "éçABC", create_parents=True)
            first = filesystem.read_file(path, 0, 3)
            self.assertEqual(first["encoding"], "base64")  # offset splits UTF-8
            self.assertTrue(first["truncated"])
            complete = filesystem.read_file(path)
            self.assertEqual(complete["content"], "éçABC")
            self.assertEqual(filesystem.list_directory(str(Path(temporary) / "nested"))["total"], 1)
            filesystem.write_file(path, "!", append=True)
            self.assertEqual(filesystem.read_file(path)["content"], "éçABC!")
            filesystem.write_file_base64(path, base64.b64encode(b"\x00\xff").decode())
            self.assertEqual(filesystem.read_file(path)["encoding"], "base64")


class ProcessTests(unittest.TestCase):
    def test_sync_and_async_processes(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = commands.execute_command("printf hello; printf error >&2", cwd=temporary)
            self.assertEqual(result["exit_code"], 0)
            self.assertEqual(result["stdout"], "hello")
            self.assertEqual(result["stderr"], "error")
            with patch.dict(os.environ, {"XDG_STATE_HOME": temporary}):
                job = commands.start_process("printf started", cwd=temporary)
            self.assertEqual((Path(temporary) / "mse-mcp/jobs").stat().st_mode & 0o777, 0o700)
            for _ in range(100):
                result = commands.read_process(job["job_id"])
                if not result["running"]:
                    break
                time.sleep(0.01)
            self.assertFalse(result["running"])
            self.assertEqual(result["output"], "started")
            self.assertEqual(result["exit_code"], 0)
            self.assertTrue(commands.forget_process(job["job_id"])["forgotten"])


    def test_command_stdin_and_secret_environment(self):
        with tempfile.TemporaryDirectory() as temporary:
            with patch.dict(os.environ, {"CONTROL_PLANE_API_KEY": "dummy",
                                         "OPENAI_API_KEY": "dummy",
                                         "OPENAI_ADMIN_KEY": "dummy",
                                         "CLOUDFLARED_TUNNEL_TOKEN": "dummy",
                                         "XDG_STATE_HOME": temporary}):
                command = 'if read -r line; then exit 1; fi; test -z "$CONTROL_PLANE_API_KEY$OPENAI_API_KEY$OPENAI_ADMIN_KEY$CLOUDFLARED_TUNNEL_TOKEN"'
                self.assertEqual(commands.execute_command(command)["exit_code"], 0)
                job = commands.start_process(command)
                for _ in range(100):
                    result = commands.read_process(job["job_id"])
                    if not result["running"]:
                        break
                    time.sleep(0.01)
                self.assertEqual(result["exit_code"], 0)
                commands.forget_process(job["job_id"])

    def test_reject_insecure_job_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / "mse-mcp/jobs"
            directory.mkdir(parents=True, mode=0o755)
            directory.chmod(0o755)
            with patch.dict(os.environ, {"XDG_STATE_HOME": temporary}):
                with self.assertRaises(PermissionError):
                    commands.start_process("true")


if __name__ == "__main__":
    unittest.main()
