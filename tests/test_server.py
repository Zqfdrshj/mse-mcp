import os
import unittest
from unittest.mock import patch

from mse_mcp import server


@unittest.skipIf(os.name == "nt", "Unix account identity")
class ServerTests(unittest.TestCase):
    def test_server_starts_as_root_or_unprivileged_user(self):
        for uid in (0, 1000):
            with self.subTest(uid=uid), \
                 patch.object(os, "getuid", return_value=uid), \
                 patch.object(os, "geteuid", return_value=uid), \
                 patch.object(os, "umask"), \
                 patch.dict(os.environ), \
                 patch.object(server.mcp, "run") as run:
                server.main()
                run.assert_called_once_with(transport="stdio")


if __name__ == "__main__":
    unittest.main()
