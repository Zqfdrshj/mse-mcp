# mse-mcp

Local, **root-capable** MCP tools for a disposable Debian development VM, connected to a normal ChatGPT conversation with OpenAI Secure MCP Tunnel.

The MCP server uses **stdio**: it does not open any listening port. Only `tunnel-client` makes an outbound HTTPS connection. The command and filesystem tools have **no allowlist or permission sandbox**; every action runs with the privileges of this process (root when launched as below).

## Tools

- `system_info`: actual hostname, kernel, UID, root status.
- `execute_command`: arbitrary shell command, exit status, stdout/stderr tail, configurable timeout (up to 100 s).
- `start_process`, `read_process`, `terminate_process`, `forget_process`: managed long-running commands, output readable by byte offset. Useful for compilers.
- `read_file`, `write_file`, `write_file_base64`: unrestricted text/binary filesystem access.
- `list_directory`, `path_info`: filesystem inspection and metadata.

Git, package management, service control and file deletion can be done through `execute_command`.

## Install on Debian (as root)

```sh
apt update
apt install -y git python3 python3-venv

git clone --branch wip https://github.com/Zqfdrshj/mse-mcp.git /opt/mse-mcp
cd /opt/mse-mcp
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e .

# Check that this shell is root.
id -u
# Run unit tests (no MCP connection needed):
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -v
```

Install the official `tunnel-client` release from https://github.com/openai/tunnel-client/releases/latest or from https://platform.openai.com/settings/organization/tunnels . Verify `tunnel-client help quickstart` works. Create a tunnel for your intended ChatGPT workspace in Platform tunnel settings and note its `tunnel_...` ID.

Use a **restricted runtime API key** with `Tunnels Read + Use`, not an administrator key. Keep the key out of Git and chat; set it in the local root shell using a secure environment variable named `CONTROL_PLANE_API_KEY`.

Then, still as root:

```sh
tunnel-client init \
  --sample sample_mcp_stdio_local \
  --profile mse-mcp \
  --tunnel-id 'tunnel_REPLACE_ME' \
  --mcp-command '/opt/mse-mcp/.venv/bin/mse-mcp'

tunnel-client doctor --profile mse-mcp --explain
tunnel-client run --profile mse-mcp
```

The client must remain running to service calls. Its admin interface and readiness endpoints appear at the local address shown in its output. A ready tunnel does not automatically mean the server tools have been discovered; check `/health/mcp` in the tunnel-client UI.

In ChatGPT **Plugins → Add custom MCP server** select **Tunnel**, choose that same tunnel ID, name it `mse-mcp`, choose **No authentication** for this local server (the tunnel client itself is authenticated to the OpenAI control plane), create/install the plugin, then address it from a normal Chat conversation using `@mse-mcp`. First call `system_info` and confirm `is_root: true`.

## Boundaries

- With root access, this is equivalent to granting shell access to the VM. Use only on the disposable machine, without secrets you want to protect.
- Jobs are stored in the running MCP server process; a restart loses the job index. Log files live at `/tmp/mse-mcp-jobs/` (mode `0700`).
- Long processes need `start_process` followed by `read_process`, since a single tunnel MCP request has a fixed timeout.
- The ChatGPT client may still prompt for approval of destructive calls; this is independent of the server's root privileges.
- stdout is reserved for the MCP protocol: do not add debug prints to the server startup.

Official docs: https://developers.openai.com/api/docs/guides/secure-mcp-tunnels and https://github.com/openai/tunnel-client/blob/master/docs/end-user-guide.md .
