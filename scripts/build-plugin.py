#!/usr/bin/env python3
"""Build a ZIP that ChatGPT Desktop can import as a local MCP plugin."""

from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist" / "mse-mcp-plugin.zip"
FILES = [
    "plugin.json",
    "mcp.json",
    "pyproject.toml",
    "README.md",
    "src/mse_mcp/__init__.py",
    "src/mse_mcp/commands.py",
    "src/mse_mcp/filesystem.py",
    "src/mse_mcp/server.py",
    "scripts/install-local.sh",
    "scripts/build-plugin.py",
]


def main() -> None:
    DIST.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(DIST, "w", ZIP_DEFLATED) as archive:
        for relative in FILES:
            archive.write(ROOT / relative, arcname=relative)
    print(DIST)


if __name__ == "__main__":
    main()
