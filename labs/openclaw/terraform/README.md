# OpenClaw lab: Terraform

Infrastructure as code for the [OpenClaw lab](../README.md), so the lab can be rebuilt and reviewed instead of configured by hand in the portal.

This is the scaffold. It pins versions and records the state decision; it creates no resources yet. The network, VM, CI scanning and full runbook follow in the rest of the milestone (#31 to #34).

## Files

| File | Purpose |
| --- | --- |
| [`versions.tf`](versions.tf) | Terraform `~> 1.17.2`, azurerm provider pinned to `5.14.0`, local backend |
| [`providers.tf`](providers.tf) | azurerm provider; subscription and tenant come from the operator's environment |
| [`main.tf`](main.tf) | Root module, empty until #31 |
| [`.terraform.lock.hcl`](.terraform.lock.hcl) | Provider checksums for Linux, macOS and Windows (amd64 and arm64) |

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

## Check the scaffold

```bash
terraform fmt -check -recursive
terraform init -backend=false -lockfile=readonly
terraform validate
```

`-lockfile=readonly` makes `init` fail if the downloaded provider doesn't match the committed checksums.
