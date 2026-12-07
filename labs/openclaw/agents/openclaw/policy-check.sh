#!/usr/bin/env bash
# Runtime policy checks for OpenClaw, run by probe.sh as root. Moved out of probe.sh unchanged
# (issue #47) so the probe itself holds no agent-specific checks.
# Output: one "PASS|name", "FAIL|name" or "INFO|text" line per check.

set -uo pipefail
AGENT_USER="${AGENT_USER:-openclaw}"
H="/home/${AGENT_USER}"
EXPECTED_DENIES=(web_fetch web_search x_search code_execution cron skill_workshop gateway plugins terminal secrets screen theme deep_research)

ver="$(sudo -u "$AGENT_USER" -H sh -c 'cd ~ && openclaw --version' 2>/dev/null)"
echo "INFO|${ver:-version unknown}"

cfg="$(sudo -u "$AGENT_USER" -H sh -c 'cd ~ && openclaw config validate' 2>&1)"
if [[ "$cfg" == *"Config valid"* ]]; then echo "PASS|config validates"; else echo "FAIL|config invalid: ${cfg%%$'\n'*}"; fi

sudo -u "$AGENT_USER" -H python3 - "$H/.openclaw/openclaw.json" "${EXPECTED_DENIES[@]}" <<'PY'
import json, sys
c = json.load(open(sys.argv[1]))
t = c.get("tools", {})
deny = set(t.get("deny", []))

def denies_file_tools(rule):
    return {"write", "edit", "apply_patch"} <= set((rule or {}).get("deny", []))

def agent_wildcard_rules(config):
    entries = config.get("agents", {}).get("entries", {})
    agents = entries.values() if isinstance(entries, dict) else entries
    return [a["tools"]["toolsBySender"]["*"] for a in agents
            if isinstance(a, dict) and "*" in a.get("tools", {}).get("toolsBySender", {})]

checks = {
    "exec mode is ask": t.get("exec", {}).get("mode") == "ask",
    "elevated mode off": t.get("elevated", {}).get("enabled") is False,
    "browser plugin off": c.get("plugins", {}).get("entries", {}).get("browser", {}).get("enabled") is False,
    "self-learning off": c.get("skills", {}).get("workshop", {}).get("autonomous", {}).get("mode") == "off",
    "required tools denied": set(sys.argv[2:]) <= deny,
    # Finding #18: vendor traffic the runtime starts on its own.
    "update check off": c.get("update", {}).get("checkOnStart") is False,
    "hosted model catalog refresh off": c.get("models", {}).get("catalogRefresh", {}).get("enabled") is False,
    # Finding #19: file tools withheld from every sender, which covers unattended runs with no
    # approver. A per-agent sender rule overrides the global one, so it must deny them too.
    "file tools denied to unattended runs": denies_file_tools(t.get("toolsBySender", {}).get("*"))
        and all(denies_file_tools(rule) for rule in agent_wildcard_rules(c)),
}
for name, passed in checks.items():
    print(("PASS" if passed else "FAIL") + "|" + name)
PY

audit="$(sudo -u "$AGENT_USER" -H sh -c 'cd ~ && openclaw security audit' 2>&1 | grep -m1 '^Summary:')"
if [[ "$audit" == *"0 critical"* ]]; then echo "PASS|built-in audit: ${audit}"; else echo "FAIL|built-in audit: ${audit:-no summary}"; fi
