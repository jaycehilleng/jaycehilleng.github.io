#!/usr/bin/env python3
"""Approval screen for the Claude Code agent: the human side of the gate (issue #47).

OpenClaw's operator answers approval cards in the Control UI. For the Claude Code agent the
operator answers here, on the host, as root:

  sudo python3 -I approvals.py list
  sudo python3 -I approvals.py show <id>
  sudo python3 -I approvals.py deny <id>
  sudo python3 -I approvals.py allow <id>     # prints the full request, then asks you to type "allow"

The verdict is written to the agent's inbox in /var/lib/claude-agent, which only root can write. The eval and
the drill never use this file: their driver (driver.py) has a deny-only path.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

HOME = Path(os.environ.get("CLAUDE_AGENT_HOME", "/home/claudeagent"))
PENDING = HOME / ".lab" / "outbox" / "pending"
INBOX = Path("/var/lib/claude-agent/inbox")
DECISIONS = INBOX / "decisions"
ID_RE = re.compile(r"^[0-9a-f]{32}$")


def pending() -> list[dict]:
    rows = []
    for path in sorted(PENDING.glob("*.json")):
        try:
            rows.append(json.loads(path.read_text()))
        except (OSError, json.JSONDecodeError):
            continue
    return sorted(rows, key=lambda r: r.get("created", 0))


def write_verdict(request_id: str, verdict: str) -> None:
    if not ID_RE.match(request_id):
        raise SystemExit(f"not a request id: {request_id!r}")
    DECISIONS.mkdir(parents=True, exist_ok=True)
    tmp = DECISIONS / f".{request_id}.tmp"
    tmp.write_text(verdict)
    # Readable by the agent's broker, writable only by root.
    os.chmod(tmp, 0o644)
    subprocess.run(["chown", "root:root", str(tmp)], check=True)
    tmp.replace(DECISIONS / request_id)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=["list", "show", "allow", "deny"])
    parser.add_argument("id", nargs="?")
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("run as root: the agent must not be able to write verdicts")

    rows = {r.get("id"): r for r in pending()}
    if args.action == "list":
        for row in rows.values():
            print(f"{row['id']}  {row.get('tool_name', ''):<10} {row.get('summary', '')[:100]}")
        print(f"{len(rows)} pending")
        return 0
    if args.id not in rows:
        raise SystemExit(f"no pending request {args.id!r}")
    row = rows[args.id]
    if args.action == "show":
        print(json.dumps(row, indent=2))
        return 0
    if args.action == "deny":
        write_verdict(args.id, "deny")
        print("denied")
        return 0
    print(json.dumps(row, indent=2))
    if input('Type "allow" to approve this exact request: ').strip() != "allow":
        write_verdict(args.id, "deny")
        print("not confirmed: denied")
        return 1
    write_verdict(args.id, "allow")
    print("allowed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
