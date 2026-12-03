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

variable "tags" {
  description = "Tags applied to every lab resource."
  type        = map(string)
  default = {
    workload   = "openclaw-lab"
    managed_by = "terraform"
  }
}
