#!/bin/sh
# Install mse-mcp as a root-only local STDIO service for ChatGPT Desktop.
set -eu

if [ "$(id -u)" -ne 0 ]; then
    printf '%s\n' 'Run with sudo: sudo sh scripts/install-local.sh "$(id -un)"' >&2
    exit 1
fi

DESKTOP_USER=${1:-${SUDO_USER:-}}
if [ -z "$DESKTOP_USER" ] || [ "$DESKTOP_USER" = root ]; then
    printf '%s\n' 'Pass the non-root user who runs ChatGPT Desktop as the first argument.' >&2
    exit 1
fi
case "$DESKTOP_USER" in
    *[!a-zA-Z0-9_.-]*)
        printf '%s\n' 'Invalid username for sudoers; only ASCII letters, digits, _, . and - are supported.' >&2
        exit 1
        ;;
esac
id "$DESKTOP_USER" >/dev/null
for program in python3 sudo visudo; do
    if ! command -v "$program" >/dev/null 2>&1; then
        printf 'Missing dependency: %s\n' "$program" >&2
        exit 1
    fi
done

SOURCE=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
PREFIX=/opt/mse-mcp
install -d -m 0755 "$PREFIX"
cp -R "$SOURCE/src" "$PREFIX/"
cp "$SOURCE/pyproject.toml" "$SOURCE/README.md" "$PREFIX/"
python3 -m venv "$PREFIX/.venv"
"$PREFIX/.venv/bin/python" -m pip install -e "$PREFIX"

# Grant the desktop user passwordless sudo for ONLY the root MCP entry point.
# The entry point deliberately exposes arbitrary root shell actions.
SUDOERS_TMP=$(mktemp /etc/sudoers.d/.mse-mcp.XXXXXX)
trap 'rm -f "$SUDOERS_TMP"' EXIT HUP INT TERM
printf '%s ALL=(root) NOPASSWD: %s/.venv/bin/mse-mcp\n' "$DESKTOP_USER" "$PREFIX" > "$SUDOERS_TMP"
chmod 0440 "$SUDOERS_TMP"
visudo -cf "$SUDOERS_TMP" >/dev/null
mv -f "$SUDOERS_TMP" /etc/sudoers.d/mse-mcp
trap - EXIT HUP INT TERM

printf '\nInstalled %s for desktop user %s.\n' "$PREFIX" "$DESKTOP_USER"
printf '%s\n' 'No tunnel, HTTP port or OpenAI API key is required.'
printf '%s\n' 'In ChatGPT Desktop: Settings > MCP servers > Add server > STDIO.'
printf '%s\n' 'Or upload the archive from scripts/build-plugin.py in Plugins.'
