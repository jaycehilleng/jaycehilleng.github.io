# OpenClaw lab: Terraform

Infrastructure as code for the [OpenClaw lab](../README.md), so the lab can be rebuilt and reviewed instead of configured by hand in the portal.

It pins versions, records the state decision and defines the lab network. The VM, CI scanning and full runbook follow in the rest of the milestone (#32 to #34).

## Files

| File | Purpose |
| --- | --- |
| [`versions.tf`](versions.tf) | Terraform `~> 1.17.2`, azurerm provider pinned to `5.14.0`, local backend |
| [`providers.tf`](providers.tf) | azurerm provider; subscription and tenant come from the operator's environment |
| [`main.tf`](main.tf) | Root module index |
| [`network.tf`](network.tf) | Resource group, VNet, agent subnet and deny-by-default NSG |
| [`variables.tf`](variables.tf) | Inputs: region, address space, admin source address, name prefix, tags |
| [`outputs.tf`](outputs.tf) | Resource group, subnet and NSG IDs for the VM |
| [`tests/network.tftest.hcl`](tests/network.tftest.hcl) | Plan-only tests against a mocked provider |
| [`.terraform.lock.hcl`](.terraform.lock.hcl) | Provider checksums for Linux, macOS and Windows (amd64 and arm64) |

## Network

One VNet with one agent subnet. The NSG sits on the subnet and holds exactly two rules:

| Priority | Rule | Effect |
| --- | --- | --- |
| 100 | `AllowSshFromAdmin` | TCP 22 from `admin_source_address` (one /32) to the subnet |
| 4096 | `DenyAllInbound` | Denies every other inbound flow, including Azure's default VNet and load balancer allows |

- The Control UI (gateway port 18789) listens on loopback and is reached over an SSH tunnel, so no rule opens it.
- Rules are inline, so the NSG is authoritative: a rule added in the portal shows as drift and is removed on apply.
- Outbound stays on Azure's defaults. The agent's egress is limited on the host by the nftables allowlist in [`config/`](../config/openclaw-egress.nft), which the VM installs in #32.
- `admin_source_address` rejects ranges, `0.0.0.0/0`, `*` and service tags.

### Inputs

Region and addresses have no defaults, so real values never land in the repository. Set them in the shell or in a gitignored `*.tfvars` file:

```bash
export TF_VAR_location=<region>
export TF_VAR_vnet_address_space=<private CIDR>
export TF_VAR_subnet_address_prefix=<CIDR inside the VNet>
export TF_VAR_admin_source_address=<your public IPv4>/32
```

This builds a new network. It does not adopt the hand-built lab VM's existing resources.

## State

**Decision: local state for the lab.**

- One operator builds the lab, tests it and destroys it. There is no team sharing state and no concurrent applies to lock against.
- A remote backend needs a storage account that exists before Terraform runs, which is a bootstrap resource outside this module.
- The state file holds resource IDs and any secrets the provider returns. It stays on the operator's machine and is gitignored (`*.tfstate`, `*.tfstate.*`), along with plans and `*.tfvars`.

Move to the `azurerm` backend (Azure Storage, blob lease locking, Entra ID auth with shared keys disabled) when more than one person or a pipeline applies this module, or when the lab is kept running long term.

## Secrets and identifiers

No subscription IDs, tenant IDs, credentials or state live in this folder. Set them in the shell instead:

```bash
az login
export ARM_SUBSCRIPTION_ID=<your lab subscription>
```

The repository's docs-consistency check fails a pull request that adds a GUID under `labs/`.

## Check the module

```bash
terraform fmt -check -recursive
terraform init -backend=false -lockfile=readonly
terraform validate
terraform test
```

`-lockfile=readonly` makes `init` fail if the downloaded provider doesn't match the committed checksums. `terraform test` plans against a mocked provider: no credentials, no Azure calls. It checks that the NSG holds only the two intended rules, that nothing allows the Control UI port, and that wide admin sources are rejected.
