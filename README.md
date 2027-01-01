# mse-mcp

MCP tools for Linux and Windows, using the official OpenAI Secure MCP Tunnel. The server uses STDIO; it opens no listening port. The tunnel client owns the outbound HTTPS connection.

## Linux installation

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

## Linux tunnel setup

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

On Linux, the server rejects real or effective UID 0. Commands and file operations follow Unix permissions; the account must not have privileged group memberships or writable privileged service files. The server and its command children remove known OpenAI tunnel key environment variables to avoid accidental inheritance, but this does not isolate secrets from arbitrary code or file access under the same UID. STDIO is reserved for MCP; command stdin is disconnected. Job logs live in a private 0700 directory under XDG_STATE_HOME/mse-mcp/jobs (default ~/.local/state/mse-mcp/jobs). A restart loses the in-memory job registry. Long-running jobs are not automatically recovered. Use separate resource limits or quotas if this account shares a production host.

## Update

```sh
git switch wip
git pull --ff-only
.venv/bin/python -m pip install -e .
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -v
```

Restart the tunnel client after updating. If migrating from the former root-only installer, an administrator should remove the obsolete mse-mcp sudoers grant after verifying it is no longer needed. This package never modifies sudoers.

Official docs: https://developers.openai.com/api/docs/guides/secure-mcp-tunnels and https://github.com/openai/tunnel-client/blob/master/docs/end-user-guide.md .


## Security audit (enabled by default)

On Linux, for standalone library tests only, the local audit backend writes UTC JSON Lines records under
`$XDG_STATE_HOME/mse-mcp/audit` (default
`~/.local/state/mse-mcp/audit`). One file per UTC day and server session;
no automatic deletion. The directory is 0700 and files are 0600. Every record
is appended and fsynced (including its directory). Audit failure before a tool
call prevents its execution; a failure after execution can produce an error
even if an operation already took effect. Do not blindly retry mutations.

The audit covers server start/error/stop, all registered tool calls that reach
their Python handler, tool parameters, completion/error, duration, process PID,
job ID, exit status, timeouts and file-operation metadata. Managed process exit
is recorded while the server remains alive. A call or process without a matching
completion is an investigation lead, not proof of an attack. Invalid protocol
messages, tool discovery, transport connections, caller identity and remote IP
are not visible through these handlers and are not claimed as audited.

Command text is recorded by default, capped at 32768 characters and suppressed
when common credential markers are detected. Set
`MSE_MCP_AUDIT_COMMANDS=0` to suppress all command text. Detection is heuristic:
never pass secrets in command arguments. File payloads and command output are
recorded as lengths only; error messages are omitted. Protect audit files as
sensitive operational data and monitor disk usage. Each event includes a
session ID, sequence, request correlation ID and SHA-256 link to the preceding
event in the same session (including across midnight). The chain detects
accidental corruption and supports forensic correlation; it is not a signature
or a tamper-proof journal. A compromised account with arbitrary shell access can
modify its own logs. For trustworthy evidence, collect these logs independently
under a different security identity and enable OS-level execution auditing.
Keep tunnel-client logs separately and correlate using UTC timestamps.


### Protected collector (required for the Linux production STDIO server)

On Linux the production server requires a root-owned Unix socket collector; there
is no fallback to account-owned audit files. The administrator must install
the standalone collector from a trusted, separately verified checkout, not a
script that remains writable by the development account. On Mouse Linux,
install the supplied Serman service. The service uses only the Python standard
library; it runs independently of the tunnel and never executes submitted data.

The collector stores daily records in /var/log/mse-mcp-audit (root:root 0700,
files 0600), and exposes /run/mse-mcp-audit/submit.sock (root-owned, group
chatgpt, mode 0660). It checks kernel peer credentials and accepts only the
chatgpt UID. Every entry includes a collector-side UTC timestamp and peer
PID/UID/GID, plus the submitted event. The sender verifies the collector UID
and requires an acknowledgement after fsync. If the service is unavailable,
a new production MCP server will refuse to start and tool invocations fail
closed before execution.

The root-owned records cannot be changed or removed by the unprivileged MCP
account. This does not prove completeness or authenticity of client-supplied
fields: arbitrary code with that UID can submit fabricated events, and
compromise of the client or root can defeat the overall audit. Use independent
kernel/transport auditing and off-host backups for stronger guarantees. The
collector does not receive tunnel-client transport logs; preserve those
separately. Existing account-owned logs are not retroactively authenticated.
Monitor log disk usage; the collector does not automatically delete records.

## Windows 10 / 11 (native)

Use 64-bit CPython 3.11+ and the official Windows tunnel-client. The
Windows dependency pywin32 is installed automatically. Reuse the existing
tunnel ID and restricted runtime key; stop the old client using that ID first.
No separate user, administrator collector, service, or protected installation
directory is required. The MCP server runs with the privileges of the Windows
account that starts tunnel-client. An elevated session grants its tools
administrator privileges; use an ordinary session unless elevation is needed.

### Install and start

From the existing mse-mcp checkout on the wip branch, in PowerShell:

```powershell
git pull --ff-only
python -m venv .venv
& .\.venv\Scripts\python.exe -m pip install -e .
& .\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

The venv creation can be skipped if it already exists. With tunnel-client
already installed and accessible on PATH, set the existing restricted runtime
credentials locally and start the client from the same checkout:

```powershell
$env:CONTROL_PLANE_API_KEY = "YOUR_EXISTING_RUNTIME_KEY"
$env:CONTROL_PLANE_TUNNEL_ID = "YOUR_EXISTING_TUNNEL_ID"
tunnel-client.exe run --mcp.command "command=./.venv/Scripts/mse-mcp.exe,channel=main"
```

The tunnel client starts mse-mcp itself. No additional process is required.
Check system_info to verify the hostname and privileges.

### Windows audit and process behavior

Windows commands use Windows PowerShell with no profile, disconnected stdin,
and a native Job Object. Both terminate modes force termination on Windows;
closing the job also terminates surviving descendants. Linux retains the
original SIGTERM/SIGKILL behavior. A Windows filesystem result uses null for
Unix-only mode/UID/GID, and path_info reports the owner SID for ordinary paths.
Job output and audit records are stored in the user's local application data
directory (or XDG_STATE_HOME if explicitly set), under mse-mcp/jobs and
mse-mcp/audit. Audit records are flushed to disk before completion. They are
not isolated from the account executing MCP and can be altered or removed by
that account. The separate Linux collector is unchanged. Known tunnel key
environment variables are removed before command execution; this does not
protect credentials from arbitrary commands running with the same account.
