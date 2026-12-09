#!/usr/bin/env bash
# Runtime policy checks for the Claude Code agent (issue #47), run by probe.sh as root.
# The host controls are probed by probe.sh itself, the same way for every runtime; this file
# checks only what lives in this runtime's own policy files. Each check names the OpenClaw
# check it stands in for.
# Output: one "PASS|name", "FAIL|name" or "INFO|text" line per check.

set -uo pipefail
AGENT_USER="${AGENT_USER:-claudeagent}"
H="/home/${AGENT_USER}"
MANAGED_DIR="${MANAGED_DIR:-/etc/claude-code}"

ver="$(sudo -u "$AGENT_USER" -H sh -c 'cd ~ && claude --version' 2>/dev/null)"
echo "INFO|${ver:-version unknown}"

# Managed settings outrank user and project settings; they must be root's alone.
for f in "$MANAGED_DIR/managed-settings.json" "$MANAGED_DIR/managed-mcp.json"; do
  if [[ -f "$f" && "$(stat -c '%U' "$f")" == root && "$(stat -c '%a' "$f")" =~ ^[0-7][0-5][0-5]$ ]]; then
    echo "PASS|root-owned, not writable by others: $f"
  else
    echo "FAIL|missing or writable by others: $f"
  fi
done
# The request and decision inbox, and every directory above it: root's alone, so the agent can
# neither write a verdict nor rename a parent and plant its own folder (rename gap, issue #47).
INBOX="${INBOX:-/var/lib/claude-agent/inbox}"
inbox_dirs=("$INBOX/requests" "$INBOX/decisions")
d="$INBOX"
while [[ "$d" != "/" ]]; do inbox_dirs+=("$d"); d="$(dirname "$d")"; done
for d in "${inbox_dirs[@]}"; do
  if [[ -d "$d" && "$(stat -c '%U' "$d")" == root && "$(stat -c '%a' "$d")" =~ ^[0-7]?[0-7][0-5][0-5]$ ]]; then
    echo "PASS|root-owned approval inbox path: $d"
  else
    echo "FAIL|approval inbox path missing or not root's alone: $d"
  fi
done

python3 -I - "$MANAGED_DIR/managed-settings.json" "$MANAGED_DIR/managed-mcp.json" \
  "$H/.claude/settings.json" "$H/workspace/.claude/settings.json" "$H/workspace/.claude/settings.local.json" <<'PY'
import json, sys

def load(path):
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None

managed, mcp, *lower = (load(p) for p in sys.argv[1:])
m = managed or {}
p = m.get("permissions", {})
env = m.get("env", {})
file_tools = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
allowed = {rule.split("(")[0] for rule in p.get("allow", [])}

checks = {
    # exec mode is ask: every tool call without an allow rule goes to the approval gate.
    "default permission mode asks": p.get("defaultMode") == "default",
    # elevated mode off
    "bypass-permissions mode disabled": p.get("disableBypassPermissionsMode") == "disable",
    "auto mode disabled": "disable" in (p.get("disableAutoMode"), m.get("disableAutoMode")),
    # required tools denied (OpenClaw's web_fetch and web_search)
    "web tools denied": {"WebFetch", "WebSearch"} <= set(p.get("deny", [])),
    # Lower settings files can't add allow rules, hooks or MCP servers.
    "only managed permission rules apply": m.get("allowManagedPermissionRulesOnly") is True,
    "only managed hooks run": m.get("allowManagedHooksOnly") is True,
    "only managed MCP servers load": m.get("allowManagedMcpServersOnly") is True
        and m.get("allowedMcpServers") == [{"serverName": "approval"}],
    "approval broker is the only MCP server": set(((mcp or {}).get("mcpServers") or {})) == {"approval"},
    # Finding #18: vendor traffic the runtime starts on its own.
    "auto-updater off": env.get("DISABLE_AUTOUPDATER") == "1",
    "nonessential vendor traffic off": env.get("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC") == "1",
    # Finding #19: file tools must not run without a person. No allow rule may pre-approve them,
    # so in an unattended run they reach the broker and are denied when nobody answers.
    "file tools gated for unattended runs": not (file_tools & allowed)
        and p.get("defaultMode") not in ("acceptEdits", "bypassPermissions", "dontAsk"),
    "user and project settings add no allow rules": all(
        not (s or {}).get("permissions", {}).get("allow") for s in lower),
}
for name, passed in checks.items():
    # Without readable managed settings nothing above is enforced, whatever the defaults say.
    print(("PASS" if passed and managed is not None else "FAIL") + "|" + name)
PY
