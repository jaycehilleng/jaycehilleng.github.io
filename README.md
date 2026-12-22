# Cloud Infrastructure & Agentic Security Engineering

[![CI Security Test Suite](https://github.com/jaycehilleng/jaycehilleng.github.io/actions/workflows/ci.yml/badge.svg)](https://github.com/jaycehilleng/jaycehilleng.github.io/actions/workflows/ci.yml)

> **Start here: Hardening a Self-Learning Agent.** The [case study](./docs/case-studies/openclaw-agent-hardening.md) attacks and hardens a self-learning agent, with every control checked by a probe and re-checked across a version upgrade. Lab files, probes, evals and the incident drill are in [`labs/openclaw/`](./labs/openclaw/README.md).
>
> **Secure MCP Execution Runtime:** proxy code in [`src/mcp_proxy/`](./src/mcp_proxy/), identity and policy in [`src/identity/`](./src/identity/), infrastructure in [`iac/azure/`](./iac/azure/), threat matrix in [`docs/threat-matrix.md`](./docs/threat-matrix.md). Run the tests in one command (see [Verify it yourself](#-verify-it-yourself)).

Welcome to my principal-level engineering workspace and public security research lab. This repository houses technical architecture specs, security audits, and hands-on laboratory implementations focused on **Zero-Trust Agent Sandboxing**, **Model Context Protocol (MCP) Governance**, and **Cloud Infrastructure Hardening**.

---
### Architecture & Security Governance Highlights
- **Agentic AI Defense:** Hardened Model Context Protocol (MCP) proxy with recursive parameter sanitization; runtime boundary isolation (gVisor / Wasm) is designed, not yet implemented.
- **Enterprise IAM & Trust:** Proof-of-Possession token validation (RFC 7800 `cnf` binding and RFC 9449 DPoP proofs), least-privilege App-to-App (A2A) authorization, and Policy-Based Access Control (PBAC) decoupled through an OPA sidecar that the proxy asks on every tool call (fails closed).
- **Policy-as-Code (PaC):** Declarative OPA/Rego default-deny policy ([`src/identity/policies/mcp_tool_policy.rego`](./src/identity/policies/mcp_tool_policy.rego)) enforced through an OPA sidecar, decoupling authorization from execution runtimes.
- **Threat Modeling & Auditability:** Formal STRIDE threat mitigation matrix, 3-tier Trust Boundary architecture, and SIEM/APM telemetry integration for banking-grade traceability.

---


## 🎯 Active Strategic Focus: Agentic AI Governance

As enterprise AI adoption shifts from building isolated agents to governing how they interact with internal enterprise tools and data, centralized control planes are critical. 

This workspace evaluates, audits, and extends enterprise reference architectures (such as **Microsoft's AI-Gateway & Foundry Toolbox** and **Google/Mandiant AI Security Frameworks**) to address critical security gaps in production deployments:

* **Indirect Prompt Injection Mitigation:** Inspecting untrusted data payloads returned by MCP tools before re-entry into agent context.
* **Execution Boundary Sandboxing:** Hardening tool execution environments using container-level isolation (gVisor / Wasm / Ephemeral Runtimes).
* **Zero-Trust Policy Enforcement:** Implementing fine-grained Open Policy Agent (OPA) sidecars and custom API Management (APIM) inspection proxies.

---

## 🏗️ Laboratory & Architecture Portfolio

| Project / Module | Focus Area | Tech Stack | Status |
| :--- | :--- | :--- | :--- |
| [MCP Security Proxy](./src/mcp_proxy/) | `SecureMCPProxy`: policy enforcement point for MCP tool calls — JSON-RPC 2.0 validation, signature-verified caller identity, tool-level RBAC, recursive argument sanitization (CWE-88, path traversal, command chaining), an OPA policy decision on every tool call (fails closed if OPA is unreachable or unclear), structured security telemetry. Upstream forwarding to MCP servers is next. | Python, pytest | **Implemented · tests passing in CI** |
| [NHI Token Validator](./src/identity/) | `PoPTokenValidator`: ES256 JWT signature verification (explicit algorithm allow-list, rejects `alg: none`), audience, TTL, agent scopes, and `cnf` key-binding claim (RFC 7800 `jwk` or RFC 9449 `jkt`). Per-request DPoP proof verification (RFC 9449): proof signature, `htm`/`htu` request binding, bounded `iat`, `jti` replay cache, `ath` token hash and `cnf.jkt` key match, each with negative tests. | Python, PyJWT, pytest | **Implemented · tests passing in CI** |
| [Tool Authorization Policy](./src/identity/policies/mcp_tool_policy.rego) | Default-deny OPA/Rego policy: PoP-validated caller, scope-gated read tools, elevated scope + tenant match for write tools. Enforced by `SecureMCPProxy` through an OPA sidecar. | OPA / Rego | **Implemented · `opa test` and real-OPA integration tests passing in CI** |
| [Azure Control Plane IaC](./iac/azure/) | Agent managed identity (Entra Agent ID federation designed), APIM inspection policy, and KQL audit queries for the runtime. | Azure Bicep, APIM, KQL | **Implemented** |
| [AI Gateway Audit Spec](./docs/architecture-spec.md) | Technical critique and zero-trust extension design for central AI control planes. | Azure Bicep, APIM Policies, MCP | **Complete** |
| [Agent Runtime Hardening (OpenClaw)](./docs/case-studies/openclaw-agent-hardening.md) | Hands-on build, attack and hardening of a self-learning agent: non-sudo identity, hardened systemd, read-only config and skill roots, UID-scoped egress allowlist, human approval. Includes a Day 2 upgrade runbook and NIST SP 800-53 control mapping. | Linux, systemd, nftables, Azure | **Complete · re-validated on 2026.11.4** |
| [Second Agent Runtime (Claude Code)](./labs/openclaw/agents/README.md) | Runs the Claude Code CLI under its own user with the same systemd sandbox, UID-scoped egress allowlist, read-only config and skill roots and human approval, to show the controls don't depend on OpenClaw. CI checks that only the user, UID, paths and names differ between the two configurations. | Linux, systemd, nftables, Python | **Implemented · probe suite 63/63 on the lab VM, Dec 9** |
| [CVE Remediation Agent](./docs/case-studies/cve-remediation-agent.md) | An agent with write access that fixes one advisory per pull request from an `agent/*` branch, with a push-ref allowlist, protected paths, an SBOM per change and a CI gate that blocks base-image changes until a second reviewer approves. Code in [`labs/openclaw/cve-agent/`](./labs/openclaw/cve-agent/README.md). | Python, GitHub Actions, CycloneDX | **Implemented · offline tests in CI · live run against a sandbox repository, Dec 9** |
| [OpenClaw Lab Terraform](./labs/openclaw/terraform/) | Rebuilds the OpenClaw lab as code: deny-by-default NSG (SSH from one /32 only), key-only Ubuntu 24.04 VM with Trusted Launch, managed identity with no roles, and cloud-init that installs the reference egress allowlist and service units. Runbook covers plan, apply, destroy and expected cost. | Terraform, azurerm, cloud-init, Checkov | **Implemented · fmt, validate, mocked-provider tests and Checkov scan passing in CI · not yet applied to Azure** |
| Execution Sandboxing | Isolating tool execution in ephemeral, kernel-isolated runtimes (gVisor / Wasm). | gVisor, containers | **Designed** (architecture spec; implementation on roadmap) |

---

## ✅ Verify it yourself

```bash
git clone https://github.com/jaycehilleng/jaycehilleng.github.io
cd jaycehilleng.github.io
pip install -r requirements.txt
PYTHONPATH=. python -m pytest src -v
```

The suite includes integration tests that run the proxy against the real validator with signed tokens: wrong-key, tampered-payload, and `alg: none` tokens are all blocked. The same suite runs on every push via GitHub Actions ([CI workflow](./.github/workflows/ci.yml)), alongside CodeQL static analysis ([CodeQL workflow](./.github/workflows/codeql.yml)).

---

## 🛠️ Repository Organization

```text
.
├── docs/               --> Architectural specs, security audits, and technical writeups
├── iac/                --> Infrastructure-as-code (Azure Bicep, APIM policies)
├── labs/               --> Hands-on labs (OpenClaw configs, probe suite, evals, IR drill, Terraform)
└── src/                --> MCP security proxy validator, identity token validation, & Python sources
```
