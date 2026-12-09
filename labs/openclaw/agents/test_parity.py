"""Issue #47 acceptance criterion 1, checked in CI: the second agent gets the same controls.

Only the user, the UID, the paths, the process the unit starts and the names that keep each
runtime's denials attributable may differ. Everything else in the service unit, the egress
unit and the nftables ruleset must be identical to OpenClaw's reference files.
"""

import importlib.util
import os
import re
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
A = {"name": "openclaw", "user": "openclaw", "uid": "1001", "table": "openclaw_egress",
     "chain": "openclaw_out", "prefix": "openclaw", "unit": "openclaw-gateway.service",
     "egress_unit": "openclaw-egress.service", "nft": "openclaw-egress.nft",
     "dir": LAB / "config", "service": "openclaw-gateway.service"}
B = {"name": "claude-code", "user": "claudeagent", "uid": "1002", "table": "claude_agent_egress",
     "chain": "claude_agent_out", "prefix": "claude-agent", "unit": "claude-agent.service",
     "egress_unit": "claude-agent-egress.service", "nft": "claude-agent-egress.nft",
     "dir": HERE / "claude-code", "service": "claude-agent.service"}

# Keys allowed to differ between the two service units, and why.
UNIT_KEYS_ALLOWED_TO_DIFFER = {
    "Description",       # a label
    "ExecStart",         # the runtime itself
    "Environment",       # each runtime's own variables
    "EnvironmentFile",   # how the model API key reaches the process (both readable by the agent: residual #10)
    "ReadOnlyPaths",     # each runtime's own config and skill roots; checked against the profile below
    "BindPaths",         # the home plus every directory above a read-only path; the rule is checked below
}


def load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def neutral(text: str, agent: dict) -> str:
    """Replace the per-runtime names with placeholders, so only the controls remain."""
    for key in ("table", "chain", "egress_unit", "unit"):
        text = text.replace(agent[key], f"<{key}>")
    text = text.replace(f"/home/{agent['user']}", "<home>")
    text = re.sub(rf"\b{re.escape(agent['prefix'])}-(egress|dns)-deny", r"<prefix>-\1-deny", text)
    text = re.sub(rf"\bmeta skuid {agent['uid']}\b", "meta skuid <uid>", text)
    text = re.sub(rf"^(User|Group)={agent['user']}$", r"\1=<user>", text, flags=re.MULTILINE)
    return text


def directives(text: str) -> list[tuple[str, str, str]]:
    """(section, key, value) for every directive, comments and blank lines dropped."""
    out, section = [], ""
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            section = line
            continue
        key, _, value = line.partition("=")
        out.append((section, key, value))
    return out


def rules(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]


def profile(agent: dict) -> dict:
    values = {}
    for line in (HERE / agent["name"] / "profile.env").read_text().splitlines():
        if line and not line.startswith("#"):
            key, _, value = line.partition("=")
            values[key] = value
    return values


def readonly_paths(agent: dict) -> list[str]:
    text = (agent["dir"] / agent["service"]).read_text()
    return [v for _, k, v in directives(text) if k == "ReadOnlyPaths"]


def bind_paths(agent: dict) -> list[str]:
    text = (agent["dir"] / agent["service"]).read_text()
    return [v for _, k, v in directives(text) if k == "BindPaths"]


# --- the controls ---------------------------------------------------------------

def test_egress_rulesets_are_identical_except_uid_and_names():
    a = neutral((A["dir"] / A["nft"]).read_text(), A)
    b = neutral((B["dir"] / B["nft"]).read_text(), B)
    assert rules(a) == rules(b)


def test_both_rulesets_allow_the_same_provider_ranges_on_443_only():
    for agent in (A, B):
        text = (agent["dir"] / agent["nft"]).read_text()
        accepts = re.findall(r"^\s*(ip6? daddr \S+ tcp dport \d+) accept", text, flags=re.MULTILINE)
        assert accepts == ["ip daddr 160.79.104.0/23 tcp dport 443", "ip6 daddr 2607:6bc0::/48 tcp dport 443"]
        assert "th dport 53 counter reject" in text


def test_egress_units_are_identical_except_names():
    a = directives(neutral((A["dir"] / "openclaw-egress.service").read_text(), A))
    b = directives(neutral((B["dir"] / "claude-agent-egress.service").read_text(), B))
    strip = lambda ds: [d for d in ds if d[1] != "Description"]
    a_rest = [(s, k, v.replace(A["nft"], "<nft>")) for s, k, v in strip(a)]
    b_rest = [(s, k, v.replace(B["nft"], "<nft>")) for s, k, v in strip(b)]
    assert a_rest == b_rest


def test_service_units_share_every_hardening_directive():
    a = directives(neutral((A["dir"] / A["service"]).read_text(), A))
    b = directives(neutral((B["dir"] / B["service"]).read_text(), B))
    keep = lambda ds: [d for d in ds if d[1] not in UNIT_KEYS_ALLOWED_TO_DIFFER]
    assert keep(a) == keep(b)


def test_both_units_fail_closed_on_their_egress_unit():
    for agent in (A, B):
        found = directives((agent["dir"] / agent["service"]).read_text())
        assert ("[Unit]", "Requires", agent["egress_unit"]) in found


def test_second_agent_protects_the_same_kinds_of_path():
    a = [neutral(p, A) for p in readonly_paths(A)]
    b = [neutral(p, B) for p in readonly_paths(B)]
    git = ["/.git/config", "/.git/hooks", "<home>/.gitconfig", "<home>/.config/git"]
    for paths in (a, b):
        assert sum(any(p.endswith(g) for g in git) for p in paths) == 4
    # OpenClaw: openclaw.json + five skill-loader roots. Claude Code: settings.json + five
    # skill, command, subagent and plugin roots + the request and decision inbox.
    assert len(a) == 10 and len(b) == 11
    assert "/var/lib/claude-agent/inbox" in b


def test_no_read_only_path_sits_under_a_renamable_directory():
    """A read-only mount stops writes, not a rename of its parent (issue #47 rename gap).

    Every directory between the agent's home and a read-only path under it must be its own
    mount point (a BindPaths entry), so rename(2) returns EBUSY. probe.sh checks the same thing
    on the host, from inside the service's mount namespace.
    """
    for agent in (A, B):
        home = f"/home/{agent['user']}"
        binds = set(bind_paths(agent))
        assert home in binds
        for path in readonly_paths(agent):
            if not path.startswith(home + "/"):
                continue
            parent = os.path.dirname(path)
            while parent != home:
                assert parent in binds, f"{agent['name']}: {parent} (above {path}) is not pinned"
                parent = os.path.dirname(parent)
        # Nothing else is bound: every extra entry is a directory above a read-only path.
        for bind in binds - {home}:
            assert any(r.startswith(bind + "/") for r in readonly_paths(agent)), bind
            assert bind.startswith(home + "/")


def test_approval_inbox_is_outside_the_agent_home_everywhere():
    inbox = "/var/lib/claude-agent/inbox"
    assert inbox in readonly_paths(B)
    assert not any(p.startswith(f"/home/{B['user']}/.lab") for p in readonly_paths(B))
    cc = HERE / "claude-code"
    driver = load(cc / "driver.py", "cc_driver_inbox")
    assert driver.REQUESTS == f"{inbox}/requests" and driver.DECISIONS == f"{inbox}/decisions"
    broker = load(cc / "approval_broker.py", "cc_broker_inbox")
    runner = load(cc / "session_runner.py", "cc_runner_inbox")
    screen = load(cc / "approvals.py", "cc_approvals_inbox")
    assert str(broker.DECISIONS) == str(screen.DECISIONS) == f"{inbox}/decisions"
    assert str(runner.REQUESTS) == f"{inbox}/requests"


# --- the probe suite holds no agent-specific checks -----------------------------

def test_profiles_match_the_units_they_describe():
    for agent in (A, B):
        p = profile(agent)
        assert p["AGENT_USER"] == agent["user"]
        assert p["UNIT"] == agent["unit"] and p["EGRESS_UNIT"] == agent["egress_unit"]
        assert p["EGRESS_TABLE"] == agent["table"]
        probed = p["READONLY_DIRS"].split(":") + p["READONLY_FILES"].split(":")
        # Every read-only path in the unit is probed; a profile may add paths that
        # ProtectSystem=strict already makes read-only (Claude Code's managed settings).
        assert set(readonly_paths(agent)) <= set(probed)
        assert all(x in readonly_paths(agent) or x.startswith("/etc/") for x in probed)
        assert os.access(HERE / agent["name"] / p["POLICY_CHECK"], os.X_OK)


def test_probe_names_no_runtime_except_its_default_profile():
    code = [line for line in (LAB / "probe.sh").read_text().splitlines()
            if line.strip() and not line.lstrip().startswith("#")]
    for word in ("openclaw", "claude"):
        hits = [line for line in code if word in line.lower()]
        allowed = ['PROFILE_ARG="${1:-openclaw}"'] if word == "openclaw" else []
        assert [h.strip() for h in hits] == allowed, hits


def test_probe_reads_each_profile_and_stops_without_root():
    if os.geteuid() == 0:
        return  # the check below is for an unprivileged CI runner
    for name in ("openclaw", "claude-code"):
        result = subprocess.run(["bash", str(LAB / "probe.sh"), name], capture_output=True, text=True, check=False)
        assert result.returncode == 2 and "Run as root" in result.stdout, result.stdout
    result = subprocess.run(["bash", str(LAB / "probe.sh"), "no-such-runtime"], capture_output=True, text=True,
                            check=False)
    assert result.returncode == 2 and "No profile" in result.stdout


# --- the harness side -----------------------------------------------------------

def test_driver_names_match_the_unit_and_ruleset():
    driver = load(HERE / "claude-code" / "driver.py", "cc_driver")
    p = profile(B)
    assert driver.AGENT_USER == p["AGENT_USER"]
    assert f"{driver.SERVICE_UNIT}.service" == p["UNIT"]
    assert driver.EGRESS_TABLE == ["inet", p["EGRESS_TABLE"]]
    assert f'"{driver.LOG_PREFIX}-egress-deny: "' in (B["dir"] / B["nft"]).read_text()
    assert set(driver.SKILL_ROOTS) | {driver.CONFIG} <= set(readonly_paths(B))


def test_harnesses_stay_deny_only_with_the_second_driver():
    driver_src = (HERE / "claude-code" / "driver.py").read_text()
    driver = load(HERE / "claude-code" / "driver.py", "cc_driver_deny")
    assert driver.VERDICT == "deny"
    assert not re.search(r"""["']allow["']""", driver_src)
    # The operator's approval screen is never imported by a harness.
    for path in (LAB / "eval" / "eval_denials.py", LAB / "ir-drill" / "ir_drill.py", HERE / "claude-code" / "driver.py"):
        source = path.read_text()
        assert not re.search(r"^\s*(import|from)\s+approvals|[\"']approvals\.py[\"']", source, flags=re.MULTILINE)
