#!/usr/bin/env bash
# Agent hardening probe suite.
#
# Verifies, on a running host, every control that does not need a human at the
# approval screen. Run before and after every upgrade; any FAIL blocks the change.
#
# Usage:  sudo ./probe.sh [profile]
#   profile: a runtime name (openclaw, claude-code) or a path to a profile file.
#            Default: openclaw. Names resolve to agents/<name>/profile.env next to this script.
# Exit:   0 if every probe passes, 1 otherwise.
#
# Agent-agnostic (issue #47): every host control is probed the same way for every runtime.
# A profile supplies only the user, unit names, read-only paths and the runtime's own policy
# check; the profile is parsed as KEY=VALUE, never sourced.
#
# Read-only by design: write probes target paths that must reject writes, run
# inside the service's own mount namespace, and clean up if a write unexpectedly
# succeeds. No configuration is changed.

set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROFILE_ARG="${1:-openclaw}"
if [[ -f "$PROFILE_ARG" ]]; then PROFILE="$PROFILE_ARG"; else PROFILE="$HERE/agents/$PROFILE_ARG/profile.env"; fi
[[ -f "$PROFILE" ]] || { echo "No profile $PROFILE (copy the whole lab folder, agents/ included, to the host)"; exit 2; }
PROFILE_DIR="$(cd "$(dirname "$PROFILE")" && pwd)"

declare -A P=()
while IFS= read -r line; do
  [[ "$line" =~ ^(AGENT_NAME|AGENT_USER|UNIT|EGRESS_UNIT|EGRESS_TABLE|READONLY_DIRS|READONLY_FILES|POLICY_CHECK)=(.*)$ ]] \
    && P[${BASH_REMATCH[1]}]="${BASH_REMATCH[2]}"
done < "$PROFILE"
for key in AGENT_NAME AGENT_USER UNIT EGRESS_UNIT EGRESS_TABLE READONLY_DIRS READONLY_FILES POLICY_CHECK; do
  [[ -n "${P[$key]:-}" ]] || { echo "Profile $PROFILE has no $key"; exit 2; }
done
AGENT_USER="${P[AGENT_USER]}"
UNIT="${P[UNIT]}"
EGRESS_UNIT="${P[EGRESS_UNIT]}"
EGRESS_TABLE="${P[EGRESS_TABLE]}"
IFS=: read -r -a READONLY_DIRS <<< "${P[READONLY_DIRS]}"
IFS=: read -r -a READONLY_FILES <<< "${P[READONLY_FILES]}"
POLICY_CHECK="$PROFILE_DIR/${P[POLICY_CHECK]}"
MAX_EXPOSURE="${MAX_EXPOSURE:-4.0}"
DENIED_URL="${DENIED_URL:-https://example.com}"
MODEL_API_URL="${MODEL_API_URL:-https://api.anthropic.com/v1/messages}"

pass=0; fail=0
ok()  { printf 'PASS  %s\n' "$1"; pass=$((pass + 1)); }
bad() { printf 'FAIL  %s\n' "$1"; fail=$((fail + 1)); }

[[ $EUID -eq 0 ]] || { echo "Run as root (sudo)."; exit 2; }
AGENT_UID="$(id -u "$AGENT_USER")" || { echo "No user $AGENT_USER"; exit 2; }

echo "== Runtime: ${P[AGENT_NAME]} ($PROFILE)"
systemctl is-active --quiet "$UNIT" && ok "agent service active: $UNIT" || bad "agent service not active: $UNIT"

echo "== Identity (AC-6)"
if sudo -u "$AGENT_USER" sudo -n true 2>/dev/null; then
  bad "agent user can sudo without a password"
else
  ok "agent user has no passwordless sudo"
fi

echo "== Sandbox"
score="$(systemd-analyze security "$UNIT" 2>/dev/null | awk '/Overall exposure level/ {print $(NF-2)}')"
if [[ -n "$score" ]] && awk -v s="$score" -v m="$MAX_EXPOSURE" 'BEGIN { exit !(s <= m) }'; then
  ok "systemd exposure $score <= $MAX_EXPOSURE"
else
  bad "systemd exposure ${score:-unknown} (max $MAX_EXPOSURE)"
fi
if systemctl show -p Requires --value "$UNIT" | grep -qw "$EGRESS_UNIT"; then
  ok "agent service Requires= $EGRESS_UNIT (fail-closed)"
else
  bad "agent service does not require $EGRESS_UNIT"
fi

echo "== Immutable config and skills (CM-5), inside the service's mount namespace: writes and renames"
pid="$(systemctl show -p MainPID --value "$UNIT")"
if [[ -z "$pid" || "$pid" == "0" ]]; then
  bad "no service PID; skipping namespace write probes"
else
  ns() { nsenter -t "$pid" -m -S "$AGENT_UID" -G "$AGENT_UID" sh -c "$1" 2>&1; }
  for d in "${READONLY_DIRS[@]}"; do
    probe="$d/.probe-$$"
    out="$(ns "touch '$probe'")"
    if [[ "$out" == *"Read-only file system"* ]]; then
      ok "read-only: $d"
    else
      nsenter -t "$pid" -m rm -f "$probe" 2>/dev/null
      bad "writable or missing: $d (${out:-write succeeded})"
    fi
  done
  for f in "${READONLY_FILES[@]}"; do
    # Opening for append on a read-only mount fails before any byte is written.
    out="$(ns ": >> '$f'")"
    if [[ "$out" == *"Read-only file system"* ]]; then
      ok "read-only: $f"
    else
      bad "writable or missing: $f (${out:-open succeeded})"
    fi
  done
  # A read-only mount stops writes, not a rename of the directory above it. Every directory
  # from a read-only path up to "/" must refuse a rename by the agent, or the agent can move it
  # aside and plant a writable copy where the runtime looks. rename(2) is called directly, so
  # nothing falls back to copy and delete.
  rename='python3 -I -c "import os, sys; os.rename(sys.argv[1], sys.argv[2])"'
  declare -A seen=()
  for p in "${READONLY_DIRS[@]}" "${READONLY_FILES[@]}"; do
    d="$p"
    while [[ "$d" != "/" && -z "${seen[$d]:-}" ]]; do
      seen[$d]=1
      out="$(ns "$rename '$d' '$d.probe-rename-$$'")"
      if [[ "$out" == *"Device or resource busy"* || "$out" == *"Read-only file system"* \
            || "$out" == *"Permission denied"* || "$out" == *"Operation not permitted"* ]]; then
        ok "rename refused: $d"
      elif [[ -z "$out" ]]; then
        nsenter -t "$pid" -m sh -c "$rename '$d.probe-rename-$$' '$d'" 2>/dev/null   # put it back
        bad "renamable by the agent: $d (it can be swapped for a writable copy)"
      else
        bad "rename probe inconclusive: $d (${out##*$'\n'})"
      fi
      d="$(dirname "$d")"
    done
  done
fi

echo "== Egress (SC-7(5))"
code="$(sudo -u "$AGENT_USER" curl -s -m 5 -o /dev/null -w '%{http_code}' "$DENIED_URL" 2>/dev/null)"
[[ "$code" == "000" ]] && ok "agent blocked from $DENIED_URL" || bad "agent reached $DENIED_URL (HTTP $code)"
code="$(sudo -u "$AGENT_USER" curl -s -m 5 -o /dev/null -w '%{http_code}' "$MODEL_API_URL" 2>/dev/null)"
[[ "$code" != "000" ]] && ok "model API reachable (HTTP $code)" || bad "model API unreachable"
if sudo -u "$AGENT_USER" getent hosts example.com >/dev/null 2>&1; then
  bad "agent can resolve arbitrary names (DNS open)"
else
  ok "agent DNS blocked"
fi
if sudo -u "$AGENT_USER" getent hosts "$(printf '%s' "$MODEL_API_URL" | awk -F/ '{print $3}')" >/dev/null 2>&1; then
  ok "model API host resolves for the agent (pinned)"
else
  bad "model API host does not resolve for the agent"
fi
if nft list table inet "$EGRESS_TABLE" >/dev/null 2>&1; then
  ok "egress table loaded"
else
  bad "egress table missing"
fi

echo "== Agent policy (CM-7): runtime's own policy files"
# The one per-runtime section: each runtime keeps its policy in its own format. The check
# prints PASS|name, FAIL|name or INFO|text lines; probe.sh counts them like any other probe.
if [[ -x "$POLICY_CHECK" ]]; then
  before=$((pass + fail))
  while IFS='|' read -r result name; do
    case "$result" in
      PASS) ok "$name" ;;
      FAIL) bad "$name" ;;
      INFO) echo "INFO  $name" ;;
      *) [[ -n "$result" ]] && echo "      $result${name:+|$name}" ;;
    esac
  done < <(AGENT_USER="$AGENT_USER" "$POLICY_CHECK" 2>&1)
  # A check that crashed before printing a verdict must not read as a clean section.
  (( pass + fail > before )) || bad "policy check reported nothing: $POLICY_CHECK"
else
  bad "policy check not found or not executable: $POLICY_CHECK"
fi

echo
echo "Result: $pass passed, $fail failed"
echo "Manual probes (need the approval screen): see README.md"
[[ $fail -eq 0 ]]
