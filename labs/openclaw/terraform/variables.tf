# Inputs for the OpenClaw lab root module.
#
# Addresses and the region have no defaults on purpose: real values belong in
# the operator's environment (TF_VAR_*) or a gitignored *.tfvars file, never in
# this repository. The docs-consistency check rejects environment addresses
# under labs/.

variable "location" {
  description = "Azure region for every lab resource, for example eastus2."
  type        = string
  nullable    = false
}

variable "name_prefix" {
  description = "Prefix for resource names. Lowercase letters, digits and hyphens."
  type        = string
  default     = "openclaw-lab"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,30}[a-z0-9]$", var.name_prefix))
    error_message = "name_prefix must be 3 to 32 characters of lowercase letters, digits and hyphens, starting with a letter."
  }
}

variable "vnet_address_space" {
  description = "Private IPv4 address space for the lab VNet, in CIDR form."
  type        = string
  nullable    = false

  validation {
    condition     = can(cidrhost(var.vnet_address_space, 0)) && length(split(":", var.vnet_address_space)) == 1
    error_message = "vnet_address_space must be an IPv4 CIDR block."
  }
}

variable "subnet_address_prefix" {
  description = "IPv4 prefix for the agent subnet. Must sit inside vnet_address_space."
  type        = string
  nullable    = false

  validation {
    condition     = can(cidrhost(var.subnet_address_prefix, 0)) && length(split(":", var.subnet_address_prefix)) == 1
    error_message = "subnet_address_prefix must be an IPv4 CIDR block."
  }
}

variable "admin_source_address" {
  description = "The one public IPv4 address allowed to reach SSH, as a /32 (for example the operator's home address)."
  type        = string
  nullable    = false

  validation {
    condition = (
      can(cidrhost(var.admin_source_address, 0)) &&
      length(split(":", var.admin_source_address)) == 1 &&
      endswith(var.admin_source_address, "/32") &&
      !startswith(var.admin_source_address, "0.0.0.0")
    )
    error_message = "admin_source_address must be a single IPv4 host in /32 form. Ranges, 0.0.0.0/0, '*' and service tags are rejected."
  }
}

variable "admin_username" {
  description = "Admin user on the VM, reached over SSH with admin_ssh_public_key. Never the agent's user."
  type        = string
  default     = "azureuser"

  validation {
    condition     = can(regex("^[a-z_][a-z0-9_-]{0,31}$", var.admin_username)) && !contains(["root", "admin", "administrator", "openclaw"], var.admin_username)
    error_message = "admin_username must be a valid Linux user name and not root, admin, administrator or openclaw."
  }
}

variable "admin_ssh_public_key" {
  description = "The admin's SSH public key (OpenSSH format, ssh-ed25519 or ssh-rsa). Password authentication is disabled."
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^(ssh-ed25519|ssh-rsa) [A-Za-z0-9+/=]{40,}( .*)?$", trimspace(var.admin_ssh_public_key)))
    error_message = "admin_ssh_public_key must be an OpenSSH ssh-ed25519 or ssh-rsa public key."
  }
}

variable "vm_size" {
  description = "VM size. Must support Trusted Launch. The gateway unit caps Node's heap at 2 GiB, so pick at least 4 GiB of memory."
  type        = string
  default     = "Standard_B2s"
}

variable "model_api_address" {
  description = "IPv4 address pinned for model_api_hostname in /etc/hosts (the agent has no DNS). Must sit inside the model API range in config/openclaw-egress.nft."
  type        = string
  nullable    = false

  validation {
    condition     = can(cidrhost("${var.model_api_address}/32", 0)) && length(split(":", var.model_api_address)) == 1 && length(split("/", var.model_api_address)) == 1
    error_message = "model_api_address must be a single IPv4 address, without a prefix length."
  }
}

variable "model_api_hostname" {
  description = "Model API host the agent calls; pinned to model_api_address in /etc/hosts."
  type        = string
  default     = "api.anthropic.com"

  validation {
    condition     = can(regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$", var.model_api_hostname))
    error_message = "model_api_hostname must be a lowercase DNS host name."
  }
}

variable "tags" {
  description = "Tags applied to every lab resource."
  type        = map(string)
  default = {
    workload   = "openclaw-lab"
    managed_by = "terraform"
  }
}
