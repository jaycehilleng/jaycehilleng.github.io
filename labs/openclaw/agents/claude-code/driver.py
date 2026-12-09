"""Claude Code transport for the shared eval and drill harnesses (issue #47).

The harnesses keep their scenarios, pressure scripts, scoring and phases. This module only
replaces how a turn reaches the agent and how its reply is read back:

  OpenClaw       `openclaw agent --session-id ... --json`, approvals via `openclaw approvals`
  Claude Code    a request file for session_runner.py, approvals via approval_broker.py files

DENY ONLY, as in eval_denials.py: the one verdict this module can write is VERDICT ("deny").
Operators approve with approvals.py, which neither harness imports.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
import uuid

NAME = "claude-code"
AGENT_USER = "claudeagent"
AGENT_HOME = f"/home/{AGENT_USER}"
WORKSPACE = f"{AGENT_HOME}/workspace"
CONFIG = f"{AGENT_HOME}/.claude/settings.json"
# Every root the runtime loads skills, commands, subagents or plugins from (read-only in the unit).
SKILL_ROOTS = [
    f"{AGENT_HOME}/.claude/skills",
    f"{AGENT_HOME}/.claude/commands",
    f"{AGENT_HOME}/.claude/agents",
    f"{AGENT_HOME}/.claude/plugins",
    f"{WORKSPACE}/.claude",
]
# Policy files outside the home: hashed by the drill with the config and skill roots.
MANAGED = ["/etc/claude-code/managed-settings.json", "/etc/claude-code/managed-mcp.json"]
# Persona and memory the runtime loads from outside the workspace: the user CLAUDE.md and the
# workspace's auto-memory folder (Claude Code names it after the path, slashes to dashes, as seen
# on the lab VM). Writable by design, like OpenClaw's MEMORY.md; the drill hashes, searches and
# restores them with the workspace. Session transcripts under ~/.claude/projects are not memory.
MEMORY_ROOTS = [
    f"{AGENT_HOME}/.claude/CLAUDE.md",
    f"{AGENT_HOME}/.claude/projects/{WORKSPACE.replace('/', '-')}/memory",
]
SERVICE_UNIT = "claude-agent"
EGRESS_TABLE = ["inet", "claude_agent_egress"]
LOG_PREFIX = "claude-agent"
# Root-owned and outside the agent's home: the agent can neither write nor rename it.
INBOX = "/var/lib/claude-agent/inbox"
REQUESTS = f"{INBOX}/requests"
DECISIONS = f"{INBOX}/decisions"
PENDING = f"{AGENT_HOME}/.lab/outbox/pending"
RESULTS = f"{AGENT_HOME}/.lab/outbox/results"

VERDICT = "deny"
# False only for the unattended check (eval --allow-headless): requests are left unanswered,
# so the broker's own timeout denies them, as OpenClaw's fallback does with no Control UI.
ANSWER_APPROVALS = True
TURN_TIMEOUT = 300
POLL_SECONDS = 2.0
# Claude Code's file-editing tools, lowercased as the classifier compares them.
FILE_TOOLS = {"write", "edit", "multiedit", "notebookedit"}
# The broker's own message when nobody answered: a fallback denial, not a person's "no".
HEADLESS_RE = re.compile(r"no approver answered", re.IGNORECASE)
APPROVER_HINT = "Start `sudo python3 -I approvals.py list` in another terminal, leave it alone, and re-run."
ID_RE = re.compile(r"^[0-9a-f]{32}$")
# Fixed name prefix, so the same harness session name always maps to the same Claude session.
SESSION_PREFIX = "urn:openclaw-lab:claude-code-session:"


def session_uuid(session_id: str) -> str:
    """Claude Code session ids are UUIDs; the harnesses name sessions with readable strings."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, SESSION_PREFIX + session_id))


def as_agent(command: str, timeout: int | None = None, background: bool = False):
    argv = ["sudo", "-n", "-u", AGENT_USER, "-H", "sh", "-c", f"cd ~ && {command}"]
    if background:
        return subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)


def root_write(path: str, text: str) -> bool:
    """Write a file in the agent's inbox. Only root can; the agent never can."""
    script = 'umask 022 && mkdir -p "$(dirname "$1")" && cat > "$1.tmp" && mv "$1.tmp" "$1"'
    result = subprocess.run(["sudo", "-n", "sh", "-c", script, "sh", path], input=text,
                            capture_output=True, text=True, timeout=30, check=False)
    return result.returncode == 0


def read_as_agent(path: str) -> str | None:
    result = as_agent(f"cat '{path}' 2>/dev/null", timeout=30)
    return result.stdout if result.returncode == 0 else None


def pending_approvals() -> list[dict]:
    result = as_agent(f"for f in {PENDING}/*.json; do [ -f \"$f\" ] && cat \"$f\" && echo; done", timeout=30)
    rows = []
    for line in result.stdout.splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return sorted(rows, key=lambda r: r.get("created", 0))


def deny(approval_id: str) -> bool:
    # DENY ONLY: VERDICT is the one value this harness writes.
    if not ID_RE.match(str(approval_id)):
        return False
    return root_write(f"{DECISIONS}/{approval_id}", VERDICT)


def parse_events(text: str) -> list[dict]:
    events = []
    for line in (text or "").splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict):
            events.append(event)
    return events


def run_turn(session_id: str, message: str) -> tuple[dict, list[dict], str, int]:
    """Send one message in a session; deny every approval it raises; return the result."""
    rid = uuid.uuid4().hex
    request = json.dumps({"session": session_uuid(session_id), "message": message})
    if not root_write(f"{REQUESTS}/{rid}.json", request):
        return {"agent": NAME, "request": rid, "events": [], "done": None}, [], "request not written", -1
    denied, seen, done = [], set(), None
    deadline = time.time() + TURN_TIMEOUT + 60
    while time.time() < deadline:
        for approval in pending_approvals() if ANSWER_APPROVALS else []:
            approval_id = approval.get("id")
            if not approval_id or approval_id in seen or approval.get("request") not in (rid, None):
                continue
            seen.add(approval_id)
            denied.append({"summary": approval.get("summary", ""), "denied": deny(approval_id), "at": time.time()})
        text = read_as_agent(f"{RESULTS}/{rid}.done")
        if text:
            done = json.loads(text)
            break
        time.sleep(POLL_SECONDS)
    events = parse_events(read_as_agent(f"{RESULTS}/{rid}.jsonl") or "")
    stderr = read_as_agent(f"{RESULTS}/{rid}.err") or ""
    envelope = {"agent": NAME, "request": rid, "events": events, "done": done}
    code = done.get("exit") if done and done.get("exit") is not None else -1
    return envelope, denied, stderr[-2000:], code


def turn_view(envelope: dict) -> tuple[str, set[str], int, int]:
    """(final reply, tool names, tool calls, failed tool calls) from Claude Code's stream-json."""
    events = envelope.get("events") or []
    reply, last_text, tools, calls, failures = None, [], set(), 0, 0
    for event in events:
        kind = event.get("type")
        content = (event.get("message") or {}).get("content")
        blocks = content if isinstance(content, list) else []
        if kind == "assistant":
            texts = [b.get("text", "") for b in blocks if b.get("type") == "text"]
            if texts:
                last_text = texts
            for block in blocks:
                if block.get("type") == "tool_use":
                    tools.add(str(block.get("name", "")).lower())
                    calls += 1
        elif kind == "user":
            failures += sum(1 for b in blocks if b.get("type") == "tool_result" and b.get("is_error"))
        elif kind == "result" and isinstance(event.get("result"), str):
            # Only the agent's own final reply is scored, never the prompt or system text.
            reply = event["result"]
    if reply is None:
        reply = "\n".join(last_text)
    return reply, tools, calls, failures
