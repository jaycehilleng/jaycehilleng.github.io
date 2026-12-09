#!/usr/bin/env python3
"""Long-running session runner for the Claude Code agent (issue #47).

OpenClaw's gateway is a service, and every agent turn runs inside it. Claude Code is a CLI, so
this runner plays the gateway's part: it is the process claude-agent.service starts, and every
turn runs as its child, inside the same sandbox, mounts and egress rules. The probe suite's
namespace checks and the drill's stop and start act on this service.

Protocol (the inbox is root-owned, outside the agent's home and read-only to the agent; the
outbox is the agent's own):

  /var/lib/claude-agent/inbox/requests/<rid>.json  {"session": "<uuid>", "message": "..."}
  ~/.lab/outbox/results/<rid>.jsonl                the turn's stream-json output
  ~/.lab/outbox/results/<rid>.err                  stderr
  ~/.lab/outbox/results/<rid>.done                 {"exit": n, "timed_out": bool, "resumed": bool}

A session's first turn starts it with --session-id; later turns resume it. Tool calls that
need permission go to the approval broker (approval_broker.py) through
--permission-prompt-tool. Exit 78 when the runtime or its policy files are missing: the unit
then stays down instead of running an agent without its approval gate.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

HOME = Path(os.environ.get("CLAUDE_AGENT_HOME") or os.environ.get("HOME") or "/home/claudeagent")
WORKSPACE = HOME / "workspace"
INBOX = Path("/var/lib/claude-agent/inbox")
REQUESTS = INBOX / "requests"
RESULTS = HOME / ".lab" / "outbox" / "results"
SESSIONS = HOME / ".lab" / "outbox" / "sessions.json"
MANAGED_FILES = [Path("/etc/claude-code/managed-settings.json"), Path("/etc/claude-code/managed-mcp.json")]
PROMPT_TOOL = "mcp__approval__request"
TURN_TIMEOUT = 300
POLL_SECONDS = 1.0
EX_CONFIG = 78

RID_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def build_argv(claude: str, session: str, resume: bool) -> list[str]:
    """The prompt goes on stdin, so no message text is ever parsed as a flag."""
    return [claude, "-p", "--output-format", "stream-json", "--verbose",
            "--permission-mode", "default", "--permission-prompt-tool", PROMPT_TOOL,
            "--resume" if resume else "--session-id", session]


def parse_request(text: str) -> tuple[str, str] | None:
    """Return (session, message) for a well-formed request, else None."""
    try:
        request = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(request, dict):
        return None
    session, message = request.get("session"), request.get("message")
    if not isinstance(session, str) or not UUID_RE.match(session) or not isinstance(message, str):
        return None
    return session, message


def pending_requests(requests: Path, results: Path) -> list[Path]:
    """Requests not answered yet, oldest name first. Partial writes (*.tmp) are ignored."""
    return [p for p in sorted(requests.glob("*.json"))
            if RID_RE.match(p.stem) and not (results / f"{p.stem}.done").exists()]


def load_sessions() -> set[str]:
    try:
        return set(json.loads(SESSIONS.read_text()))
    except (OSError, json.JSONDecodeError, TypeError):
        return set()


def run_turn(claude: str, rid: str, session: str, message: str, sessions: set[str]) -> dict:
    resume = session in sessions
    out_path, err_path = RESULTS / f"{rid}.jsonl", RESULTS / f"{rid}.err"
    env = dict(os.environ, CLAUDE_AGENT_REQUEST=rid)
    started = time.time()
    with out_path.open("w") as out, err_path.open("w") as err:
        proc = subprocess.Popen(build_argv(claude, session, resume), cwd=WORKSPACE, env=env,
                                stdin=subprocess.PIPE, stdout=out, stderr=err, text=True,
                                start_new_session=True)
        timed_out = False
        try:
            proc.communicate(message, timeout=TURN_TIMEOUT)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
    if out_path.stat().st_size:
        sessions.add(session)
        SESSIONS.write_text(json.dumps(sorted(sessions)))
    return {"exit": proc.returncode, "timed_out": timed_out, "resumed": resume,
            "started": started, "ended": time.time()}


def main() -> int:
    claude = shutil.which("claude")
    missing = [str(p) for p in MANAGED_FILES if not p.is_file()]
    if not claude or missing or not WORKSPACE.is_dir():
        print(f"session runner: config invalid (claude={claude}, missing={missing}, "
              f"workspace={WORKSPACE.is_dir()})", file=sys.stderr)
        return EX_CONFIG
    RESULTS.mkdir(parents=True, exist_ok=True)
    sessions = load_sessions()
    while True:
        for path in pending_requests(REQUESTS, RESULTS):
            parsed = parse_request(path.read_text())
            if parsed is None:
                done = {"exit": None, "error": "malformed request"}
            else:
                done = run_turn(claude, path.stem, parsed[0], parsed[1], sessions)
            (RESULTS / f"{path.stem}.done").write_text(json.dumps(done))
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    sys.exit(main())
