# OpenClaw lab: Terraform

Infrastructure as code for the [OpenClaw lab](../README.md), so the lab can be rebuilt and reviewed instead of configured by hand in the portal.

It pins versions, records the state decision, defines the lab network and the hardened agent VM, and is checked and security-scanned in CI.

**Status: checked in CI, not yet applied to Azure.** Format, validation, plan-only tests against a mocked provider and a Checkov scan pass on every pull request. Nobody has run `plan` or `apply` against a real subscription yet, so the [run steps](#run-it) below describe the intended path, not a recorded result. The lab VM described in the [case study](../../../docs/case-studies/openclaw-agent-hardening.md) was built by hand; this module builds a new one and does not adopt it.

## Files

| File | Purpose |
| --- | --- |
| [`versions.tf`](versions.tf) | Terraform `~> 1.17.2`, azurerm provider pinned to `5.14.0`, local backend |
| [`providers.tf`](providers.tf) | azurerm provider; subscription and tenant come from the operator's environment |
| [`main.tf`](main.tf) | Root module index |
| [`network.tf`](network.tf) | Resource group, VNet, agent subnet and deny-by-default NSG |
| [`vm.tf`](vm.tf) | Agent VM, public IP, NIC and system-assigned identity |
| [`cloud-init.yaml.tftpl`](cloud-init.yaml.tftpl) | Host hardening: agent user, sshd, egress allowlist, units, `/etc/hosts` pin |
| [`variables.tf`](variables.tf) | Inputs: region, addresses, admin user and key, VM size, model API pin, name prefix, tags |
| [`outputs.tf`](outputs.tf) | Network IDs, the VM's public IP, an SSH tunnel command and the identity's principal |
| [`tests/network.tftest.hcl`](tests/network.tftest.hcl) | Plan-only network tests against a mocked provider |
| [`tests/vm.tftest.hcl`](tests/vm.tftest.hcl) | Plan-only VM and cloud-init tests against a mocked provider |
| [`.terraform.lock.hcl`](.terraform.lock.hcl) | Provider checksums for Linux, macOS and Windows (amd64 and arm64) |


## Prerequisites

- Terraform 1.17.x (`~> 1.17.2`). Check with `terraform version`.
- Azure CLI, signed in with `az login` to the lab subscription, with rights to create a resource group, a VNet, an NSG, a public IP and a VM in it (Contributor on the subscription is enough).
- An SSH key pair for the admin user. Only the public key goes to Terraform.
- Your current public IPv4 address, for the one SSH rule.
- The address you pin for the model API host (see [Inputs](#inputs)).
- A region where your `vm_size` is offered and supports Trusted Launch.

## Network

One VNet with one agent subnet. The NSG sits on the subnet and holds exactly two rules:

| Priority | Rule | Effect |
| --- | --- | --- |
| 100 | `AllowSshFromAdmin` | TCP 22 from `admin_source_address` (one /32) to the subnet |
| 4096 | `DenyAllInbound` | Denies every other inbound flow, including Azure's default VNet and load balancer allows |

- The Control UI (gateway port 18789) listens on loopback and is reached over an SSH tunnel, so no rule opens it.
- Rules are inline, so the NSG is authoritative: a rule added in the portal shows as drift and is removed on apply.
- Outbound stays on Azure's defaults. The agent's egress is limited on the host by the nftables allowlist in [`config/`](../config/openclaw-egress.nft), which the VM installs (see [Agent VM](#agent-vm)).
- `admin_source_address` rejects ranges, `0.0.0.0/0`, `*` and service tags.

### Inputs

Region and addresses have no defaults, so real values never land in the repository. Set them in the shell or in a gitignored `*.tfvars` file:

```bash
export TF_VAR_location=<region>
export TF_VAR_vnet_address_space=<private CIDR>
export TF_VAR_subnet_address_prefix=<CIDR inside the VNet>
export TF_VAR_admin_source_address=<your public IPv4>/32
export TF_VAR_admin_ssh_public_key="$(cat ~/.ssh/<your key>.pub)"
export TF_VAR_model_api_address=<address you pin for the model API host>
```

`model_api_address` has no default: resolve the model API host yourself and pin the address you get. Plan fails if it's outside the range the nft file allows. `vm_size` defaults to `Standard_B2s` (4 GiB; the unit caps Node's heap at 2 GiB) and must support Trusted Launch.

This builds a new network. It does not adopt the hand-built lab VM's existing resources.

## Agent VM

Ubuntu 24.04 LTS on the agent subnet with a Standard static public IP. The subnet's NSG is attached before the NIC exists, so the address is never open beyond SSH from `admin_source_address`.

| Control | How |
| --- | --- |
| No password login | `disable_password_authentication = true`, one admin SSH key; sshd drop-in turns off password and keyboard-interactive login, denies root and allows only the admin user |
| Agent identity (OS) | cloud-init creates `openclaw` with a locked password, no sudo, no SSH keys and no extra groups. Its UID is read from the nft file's `meta skuid` rule, so user and firewall can't drift |
| Agent identity (Azure) | System-assigned managed identity with **no role assignments**. The agent's UID can't reach the instance metadata service, because the allowlist permits only loopback and the model API |
| Egress | [`config/openclaw-egress.nft`](../config/openclaw-egress.nft) installed byte for byte and loaded at every boot by `openclaw-egress.service` |
| Service sandbox | [`config/openclaw-gateway.service`](../config/openclaw-gateway.service) installed byte for byte; every `ReadOnlyPaths` directory created empty and owned by the agent user |
| No DNS for the agent | Model API host pinned in `/etc/hosts`; cloud-init told not to rewrite that file. The pinned address must sit inside the range the nft file allows, or plan fails |
| Control plane | VM extensions off (no Custom Script or Run Command); Trusted Launch (Secure Boot, vTPM); boot diagnostics on for the serial console |

### What the VM does not do yet

Installing and configuring OpenClaw is out of scope for #32. After apply, the gateway unit is installed but **not enabled**, because the runtime isn't there to start. To reach the documented `probe.sh` baseline on the new VM:

1. Install Node.js 24 and OpenClaw at the versions in the [case study](../../../docs/case-studies/openclaw-agent-hardening.md)'s current baseline.
2. Write `~/.openclaw/openclaw.json` for the `openclaw` user with the hardened policy, create the git surfaces the unit marks read-only (`.git/config`, `~/.gitconfig`), and store the model API key.
3. `sudo systemctl enable --now openclaw-gateway.service`, then `sudo ./probe.sh` from a copy of the whole `labs/openclaw` folder (the probe reads its profile from `agents/`), and compare with the documented baseline.

Never put GitHub credentials on the VM.

## Run it

Not yet run against Azure. Every command below works from this folder, with the [inputs](#inputs) and `ARM_SUBSCRIPTION_ID` set in the shell.

### Plan

```bash
terraform init -lockfile=readonly
terraform plan -out=tfplan
```

`init` downloads azurerm 5.14.0 and checks it against [`.terraform.lock.hcl`](.terraform.lock.hcl), which holds checksums for Linux and macOS (amd64 and arm64) and Windows amd64. On another platform, run `terraform init` without `-lockfile=readonly` once and commit the lines it adds to the lock file.

Read the plan before applying. Expect one resource group, one VNet, one subnet, one NSG and its subnet association, one public IP, one NIC and one VM: eight resources to add, nothing to change or destroy. The plan file is gitignored.

### Apply

```bash
terraform apply tfplan
terraform output ssh_tunnel_command
```

Then sign in with the command from the output and check that cloud-init finished and the egress allowlist is loaded:

```bash
cloud-init status --wait
systemctl is-active openclaw-egress.service
sudo nft list table inet openclaw_egress
```

OpenClaw itself is not installed by this module. Follow [What the VM does not do yet](#what-the-vm-does-not-do-yet) to install it and run `probe.sh`.

If your public address changes, update `TF_VAR_admin_source_address` and apply again. Only the NSG is updated in place.

### Destroy

```bash
terraform destroy
```

This deletes every resource in the module, including the OS disk and the VM's managed identity. Keep `terraform.tfstate` until `destroy` finishes; without it Terraform can't find what it built, and you'd have to delete the resource group by hand.

## Expected cost

The VM is most of the bill. Pay-as-you-go list prices, checked December 3, 2026:

| Resource | Size | Billed | Approximate cost |
| --- | --- | --- | --- |
| Agent VM | `Standard_B2s` (Linux) | Per hour while running | About $0.042 an hour, or about $30 a month left on, in East US and East US 2. Other regions cost more |
| Public IP | Standard, static | Per hour from creation until it's deleted, running or not | A few dollars a month |
| OS disk | Standard SSD, image default size (about 30 GiB) | Per month from creation until it's deleted | A few dollars a month |
| VNet, subnet, NSG | n/a | No charge | n/a |

The VM figure comes from a published price list for the region; check the [Azure pricing calculator](https://azure.microsoft.com/pricing/calculator/) for your region before applying. Stopping the VM from the portal (deallocating) stops the compute charge, but the public IP and the disk keep billing. `terraform destroy` stops all of it. Outbound data is billed separately and is small for this lab, because the agent can only reach the model API.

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

`-lockfile=readonly` makes `init` fail if the downloaded provider doesn't match the committed checksums. `terraform test` plans against a mocked provider: no credentials, no Azure calls. It checks that the NSG holds only the two intended rules, that nothing allows the Control UI port, and that wide admin sources are rejected. For the VM it decodes the rendered cloud-init and checks that password login is off, the agent user is locked with no sudo, the three config files land byte for byte, the firewall unit is enabled, the model API pin is in place and every read-only directory is created.

## CI

[`.github/workflows/terraform.yml`](../../../.github/workflows/terraform.yml) runs on every pull request and push to `main`. It never plans against or applies to Azure, and holds no cloud credentials.

| Job | What it checks |
| --- | --- |
| Terraform fmt, validate, test | Terraform 1.17.2 from HashiCorp's release site, checksum pinned; `fmt -check`, `init -backend=false -lockfile=readonly`, `validate`, `test` |
| Checkov security scan | Checkov 3.4.5, container image pinned by digest, run with no network on a read-only copy of the repo; Terraform and secrets checks fail the job on any finding |

Every finding is fixed or suppressed in the code with a written reason, and CI rejects a suppression with no reason. To run the scan locally:

```bash
pip install checkov==3.4.5
checkov -d labs/openclaw/terraform --framework terraform secrets --skip-download
```

Current suppressions:

| Check | Resource | Reason |
| --- | --- | --- |
| `CKV_AZURE_119` (NIC has a public IP) | `azurerm_network_interface.agent` | The lab's admin path is SSH to this address. The NSG allows only TCP 22 from one /32 and denies all other inbound; Bastion is out of scope for the lab |
