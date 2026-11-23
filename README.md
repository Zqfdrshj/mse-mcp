# mse-mcp

Local MCP server for a disposable Debian VM with full root shell, files and process access. ChatGPT Desktop launches the server through STDIO: **no tunnel, HTTP port or OpenAI API key**.

## Tools

- system_info: machine, UID and root status
- execute_command: unrestricted shell commands
- start_process, read_process, terminate_process, forget_process: long-running jobs
- read_file, write_file, write_file_base64: unrestricted text/binary filesystem access
- list_directory, path_info: inspect the filesystem

## Installation on Debian

Run in the non-root user account that launches the desktop app. Private GitHub repositories require normal Git authentication.

```sh
sudo apt update
sudo apt install -y git python3 python3-venv sudo
git clone -b wip https://github.com/Zqfdrshj/mse-mcp.git
cd mse-mcp
sudo sh scripts/install-local.sh "$(id -un)"
python3 scripts/build-plugin.py
```

The installer copies the Python package to /opt/mse-mcp, installs it into a virtual environment, and grants this desktop user passwordless sudo only for the server executable. That executable intentionally gives the assistant unrestricted root capabilities.

## Plugin installation

In ChatGPT Desktop, select Plugins > Add > Upload plugin archive, then choose dist/mse-mcp-plugin.zip.

The portable `mcp.json` uses `cwd: ${PLUGIN_ROOT}` because plugin packages cannot declare a working directory outside their own root. The server itself is still executed from `/opt/mse-mcp/.venv/bin/mse-mcp` using `sudo -n`.

Alternatively configure the server directly under Settings > MCP servers > Add server:

- Name: mse-mcp
- Type: STDIO
- Command: sudo
- Arguments: -n /opt/mse-mcp/.venv/bin/mse-mcp
- CWD: /opt/mse-mcp

Equivalent configuration in ~/.codex/config.toml:

```toml
[mcp_servers.mse-mcp]
command = "sudo"
args = ["-n", "/opt/mse-mcp/.venv/bin/mse-mcp"]
cwd = "/opt/mse-mcp"
```

After restarting the MCP server in the app, call system_info and check is_root=true.

**Availability:** Local MCP plugins require desktop threads with local execution. Ordinary hosted Chat threads and web/mobile may not expose them. Plugin uploads and local MCP controls can differ by account and app version.

## Update

```sh
git switch wip
git pull --ff-only
sudo sh scripts/install-local.sh "$(id -un)"
python3 scripts/build-plugin.py
```

## Tests

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Security

Root MCP access is equivalent to giving the assistant a root shell. Only use on a disposable VM you control. No secrets you need to preserve should be stored there. MCP tool results and approved actions can become part of the ChatGPT conversation. MCP client-side approvals are still enforced. stdout is reserved for protocol messages; long-running job handles disappear when the server restarts.

Documentation: https://learn.chatgpt.com/docs/extend/mcp and https://developers.openai.com/plugins/deploy/desktop-only
