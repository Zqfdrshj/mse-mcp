# mse-mcp

Non-root MCP tools for a dedicated development account, using the official OpenAI Secure MCP Tunnel. The server uses STDIO; it opens no listening port. The tunnel client owns the outbound HTTPS connection.

## Install

Use a dedicated Unix account without sudo, privileged groups, or access to unrelated services or secrets. Install Python 3.11+, its venv support, and Git using the system package manager if needed. All commands below run as the dedicated non-root account.

```sh
git clone --branch wip https://github.com/Zqfdrshj/mse-mcp.git
cd mse-mcp
python3 -m venv .venv
.venv/bin/python -m pip install -e .
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -v
```

Use normal Git authentication to clone the private repository; do not store personal or administrator credentials in the MCP account.

Install the official tunnel-client for your platform from https://github.com/openai/tunnel-client/releases/latest . Create a tunnel at https://platform.openai.com/settings/organization/tunnels and a restricted runtime key with Tunnels Read + Use. Never use an administrator key for the runtime. Do not paste keys into chat or Git.

## Tunnel setup

Start the Linux tunnel directly from the mse-mcp repository directory, as the dedicated non-root account. No tunnel-client profile or `tunnel-client init` is required. The following is the complete Linux tunnel startup command block; replace the placeholders with your existing restricted runtime key and tunnel ID.

```sh
export CONTROL_PLANE_API_KEY="YOUR_EXISTING_RUNTIME_KEY"
export CONTROL_PLANE_TUNNEL_ID="YOUR_EXISTING_TUNNEL_ID"
tunnel-client run --mcp.command "command=$PWD/.venv/bin/mse-mcp,channel=main"
```

The tunnel client starts mse-mcp itself. Do not start a separate MCP process. On Linux, use the `.venv/bin/mse-mcp` executable, not the Windows executable.

Before activating the tunnel on a shared server, arrange a credential boundary: the tunnel-client and the MCP command must have distinct security identities if the runtime key must be inaccessible to MCP tools. A single UID cannot protect the client's key from arbitrary commands or filesystem access under that same UID. The direct STDIO command above is for an isolated test account with no other secrets, and only if you accept that the restricted runtime key is accessible to that account. Production credential isolation requires a separately provisioned transport or launcher; it is not implemented by this package. Do not grant the MCP account sudo or add a privileged launcher controlled by the MCP account.

Keep the client running. Its local health interface should report readiness and MCP discovery (/health/mcp). In ChatGPT, add a custom MCP server using the Tunnel option if it is available for the workspace, select the same tunnel ID, and keep client-side approval controls enabled. First call system_info and verify the expected hostname and is_root=false. Do not expose the client's local administration interface publicly.

## Tools

- system_info: hostname, UID, GID, kernel, shell and working directory.
- execute_command: command execution (1–100 seconds) with separate stdout and stderr.
- start_process, read_process, terminate_process, forget_process: long-running jobs with incremental output.
- read_file, write_file, write_file_base64, list_directory, path_info: text, binary and filesystem operations.

## Boundaries

The server rejects real or effective UID 0. Commands and file operations follow Unix permissions; the account must not have privileged group memberships or writable privileged service files. The server and its command children remove known OpenAI tunnel key environment variables to avoid accidental inheritance, but this does not isolate secrets from arbitrary code or file access under the same UID. STDIO is reserved for MCP; command stdin is disconnected. Job logs live in a private 0700 directory under XDG_STATE_HOME/mse-mcp/jobs (default ~/.local/state/mse-mcp/jobs). A restart loses the in-memory job registry. Long-running jobs are not automatically recovered. Use separate resource limits or quotas if this account shares a production host.

## Update

```sh
git switch wip
git pull --ff-only
.venv/bin/python -m pip install -e .
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -v
```

Restart the tunnel client after updating. If migrating from the former root-only installer, an administrator should remove the obsolete mse-mcp sudoers grant after verifying it is no longer needed. This package never modifies sudoers.

Official docs: https://developers.openai.com/api/docs/guides/secure-mcp-tunnels and https://github.com/openai/tunnel-client/blob/master/docs/end-user-guide.md .
