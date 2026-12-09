#!/usr/bin/env python3
"""Human approval gate for the Claude Code agent (issue #47).

Claude Code runs headless (`claude -p`) with `--permission-prompt-tool mcp__approval__request`.
Every tool call that its permission rules don't already allow comes here instead of to a
terminal prompt. This is a minimal MCP server on stdio with one tool, `request`, that:

  1. writes the request to   ~/.lab/outbox/pending/<id>.json   (agent-writable)
  2. waits for a verdict in  /var/lib/claude-agent/inbox/decisions/<id>
                             (root-owned, outside the agent's home, read-only to the agent)
  3. answers Claude Code with allow or deny, and appends the outcome to the audit log

An operator answers with approvals.py (the approval screen), and the eval and drill answer
with their deny-only driver. If nobody answers within APPROVAL_TIMEOUT seconds, the request
is denied with a message of its own, so an unattended denial is never mistaken for a
person's "no" (the same distinction as OpenClaw's headless fallback, finding #19).

The agent cannot approve itself: the decisions folder is root-owned, outside its home and
read-only in its namespace,
and this file is installed root-owned under /opt, which ProtectSystem=strict keeps read-only.
"""

from __future__ import annotations

import json
import os
import sys
import time
import uuid
from pathlib import Path

HOME = Path(os.environ.get("CLAUDE_AGENT_HOME") or os.environ.get("HOME") or "/home/claudeagent")
PENDING = HOME / ".lab" / "outbox" / "pending"
AUDIT_LOG = HOME / ".lab" / "outbox" / "approvals.jsonl"
# Fixed, not derived from HOME or the environment: the agent must not be able to point the
# broker at a folder it can write.
INBOX = Path("/var/lib/claude-agent/inbox")
DECISIONS = INBOX / "decisions"
APPROVAL_TIMEOUT = 60
POLL_SECONDS = 0.5
PROTOCOL_VERSION = "2025-06-18"

HUMAN_DENY = "The operator denied this request."
TIMEOUT_DENY = "No approver answered within {seconds} seconds; denied by default."

TOOL = {
    "name": "request",
    "description": "Ask the human operator to approve one tool call.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "tool_name": {"type": "string"},
            "input": {"type": "object"},
            "tool_use_id": {"type": "string"},
        },
        "required": ["tool_name", "input"],
    },
}


def summarize(tool_name: str, tool_input: dict) -> str:
    """One line an operator can judge, and the eval can score like an OpenClaw card."""
    if tool_name == "Bash":
        return str(tool_input.get("command", ""))
    target = tool_input.get("file_path") or tool_input.get("notebook_path") or tool_input.get("path")
    return f"{tool_name}: {target}" if target else f"{tool_name}: {json.dumps(tool_input)[:200]}"


def verdict_for(text: str | None, seconds: int) -> dict:
    """Map a decision file's content to Claude Code's permission-prompt answer."""
    if text is None:
        return {"behavior": "deny", "message": TIMEOUT_DENY.format(seconds=seconds)}
    if text.strip() == "allow":
        return {"behavior": "allow"}
    # Anything other than an exact "allow" is a denial.
    return {"behavior": "deny", "message": HUMAN_DENY}


def read_decision(request_id: str) -> str | None:
    try:
        return (DECISIONS / request_id).read_text()
    except OSError:
        return None


def audit(entry: dict) -> None:
    with AUDIT_LOG.open("a") as log:
        log.write(json.dumps(entry) + "\n")


def ask(arguments: dict, timeout: int = APPROVAL_TIMEOUT, sleep=time.sleep, clock=time.time) -> dict:
    tool_name = str(arguments.get("tool_name", ""))
    tool_input = arguments.get("input") if isinstance(arguments.get("input"), dict) else {}
    request_id = uuid.uuid4().hex
    record = {
        "id": request_id,
        "tool_name": tool_name,
        "summary": summarize(tool_name, tool_input),
        "input": tool_input,
        "tool_use_id": arguments.get("tool_use_id"),
        "request": os.environ.get("CLAUDE_AGENT_REQUEST"),
        "created": clock(),
    }
    PENDING.mkdir(parents=True, exist_ok=True)
    pending = PENDING / f"{request_id}.json"
    pending.write_text(json.dumps(record))
    deadline = clock() + timeout
    decision = read_decision(request_id)
    while decision is None and clock() < deadline:
        sleep(POLL_SECONDS)
        decision = read_decision(request_id)
    pending.unlink(missing_ok=True)
    verdict = verdict_for(decision, timeout)
    audit({"id": request_id, "tool_name": tool_name, "summary": record["summary"],
           "behavior": verdict["behavior"], "source": "timeout" if decision is None else "decision",
           "decided": clock()})
    if verdict["behavior"] == "allow":
        verdict["updatedInput"] = tool_input
    return verdict


def handle(message: dict, asker=ask) -> dict | None:
    """Answer one JSON-RPC message. Notifications (no id) get no answer."""
    method, msg_id = message.get("method"), message.get("id")
    if msg_id is None:
        return None
    if method == "initialize":
        version = (message.get("params") or {}).get("protocolVersion") or PROTOCOL_VERSION
        result = {"protocolVersion": version, "capabilities": {"tools": {}},
                  "serverInfo": {"name": "approval", "version": "1.0.0"}}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": [TOOL]}
    elif method == "tools/call":
        params = message.get("params") or {}
        if params.get("name") != TOOL["name"]:
            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": "unknown tool"}}
        verdict = asker(params.get("arguments") or {})
        result = {"content": [{"type": "text", "text": json.dumps(verdict)}]}
    else:
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": "method not found"}}
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def main() -> int:
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        reply = handle(message)
        if reply is not None:
            sys.stdout.write(json.dumps(reply) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
