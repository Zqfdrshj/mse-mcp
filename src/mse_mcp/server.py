"""mse-mcp stdio server for OpenAI Secure MCP Tunnel."""

import os
import platform
import sys

from mcp.server import MCPServer

from mse_mcp import commands, filesystem

if os.name == "nt":
    from mse_mcp import windows

mcp = MCPServer(
    "mse-mcp",
    version="0.3.0",
    instructions=("Tools operate on the local machine using the identity of the "
                  "mse-mcp process. Operating-system permissions apply. "
                  "Use start_process/read_process for commands lasting more than 100 seconds. "
                  "Read and edit files in place and inspect results after mutations."),
)


@mcp.tool()
def system_info() -> dict:
    """Show the actual machine, operating-system identity and shell backing these tools."""
    if os.name == "nt":
        sid, _ = windows.identity()
        return {"hostname": platform.node(), "kernel": platform.release(),
                "python": sys.version.split()[0], "uid": None, "gid": None,
                "sid": sid, "is_root": False, "is_admin": windows.privileged(),
                "cwd": os.getcwd(), "shell": commands._shell()}
    return {"hostname": platform.node(), "kernel": platform.release(),
            "python": sys.version.split()[0], "uid": os.geteuid(),
            "gid": os.getegid(), "is_root": os.geteuid() == 0,
            "cwd": os.getcwd(), "shell": commands._shell()}


@mcp.tool()
def execute_command(command: str, cwd: str | None = None, timeout_seconds: int = 30,
                    max_output_bytes: int = 131072) -> dict:
    """Execute any shell command with current process privileges; return exit code and output tail."""
    return commands.execute_command(command, cwd, timeout_seconds, max_output_bytes)


@mcp.tool()
def start_process(command: str, cwd: str | None = None) -> dict:
    """Launch a shell command in its own process group; return a job ID for polling output."""
    return commands.start_process(command, cwd)


@mcp.tool()
def read_process(job_id: str, offset: int = 0, max_bytes: int = 131072) -> dict:
    """Read running or completed job output, using next_offset to continue."""
    return commands.read_process(job_id, offset, max_bytes)


@mcp.tool()
def terminate_process(job_id: str, force: bool = False) -> dict:
    """Terminate a managed job and its subprocess group; on Unix force uses SIGKILL; Windows terminates the job."""
    return commands.terminate_process(job_id, force)


@mcp.tool()
def forget_process(job_id: str) -> dict:
    """Forget a completed job and delete its saved log."""
    return commands.forget_process(job_id)


@mcp.tool()
def read_file(path: str, offset: int = 0, max_bytes: int = 131072) -> dict:
    """Read any file in byte ranges; binary data is returned as base64."""
    return filesystem.read_file(path, offset, max_bytes)


@mcp.tool()
def write_file(path: str, content: str, append: bool = False,
               create_parents: bool = False) -> dict:
    """Create, overwrite or append a UTF-8 file, subject to operating-system permissions."""
    return filesystem.write_file(path, content, append, create_parents)


@mcp.tool()
def write_file_base64(path: str, content_base64: str, append: bool = False,
                      create_parents: bool = False) -> dict:
    """Create, overwrite or append binary content from base64, subject to operating-system permissions."""
    return filesystem.write_file_base64(path, content_base64, append, create_parents)


@mcp.tool()
def list_directory(path: str, offset: int = 0, max_entries: int = 200) -> dict:
    """List all direct entries in any directory with byte sizes and entry types."""
    return filesystem.list_directory(path, offset, max_entries)


@mcp.tool()
def path_info(path: str) -> dict:
    """Stat any path, reporting permissions, owner, size and symlink target."""
    return filesystem.path_info(path)


def main() -> None:
    if os.name != "nt":
        os.umask(0o077)
    for name in commands._SECRET_ENV:
        os.environ.pop(name, None)
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
