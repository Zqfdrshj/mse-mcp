import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class PluginManifestTests(unittest.TestCase):
    def test_portable_plugin(self):
        manifest = json.loads((ROOT / "plugin.json").read_text())
        self.assertEqual(manifest["name"], "mse-mcp")
        self.assertEqual(manifest["version"], "0.2.1")
        self.assertIn("/plugin.schema.json", manifest["$schema"])

    def test_local_stdio_only(self):
        data = json.loads((ROOT / "mcp.json").read_text())
        server = data["mcpServers"]["mse-mcp"]
        self.assertEqual(server["type"], "stdio")
        self.assertEqual(server["command"], "sudo")
        self.assertEqual(server["args"], ["-n", "/opt/mse-mcp/.venv/bin/mse-mcp"])
        self.assertEqual(server["cwd"], "${PLUGIN_ROOT}")
        self.assertNotIn("url", server)


if __name__ == "__main__":
    unittest.main()
