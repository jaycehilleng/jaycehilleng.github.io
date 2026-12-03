# Agent VM: Ubuntu 24.04 on the lab subnet, key-only SSH, a managed identity
# with no role assignments, and host hardening applied by cloud-init from the
# reference files in labs/openclaw/config/.
#
# Single sources of truth:
#   - The agent user's UID is read from the nft file's `meta skuid` rule.
#   - The model API range the pinned address must sit in is read from the nft
#     file's IPv4 accept rule.
# Changing either in config/ changes what the VM gets; nothing is copied here.

locals {
  config_dir = "${path.module}/../config"

  egress_nft   = file("${local.config_dir}/openclaw-egress.nft")
  egress_unit  = file("${local.config_dir}/openclaw-egress.service")
  gateway_unit = file("${local.config_dir}/openclaw-gateway.service")

  agent_uid       = tonumber(regex("meta skuid ([0-9]+)", local.egress_nft)[0])
  model_api_range = regex("ip daddr ([0-9./]+) tcp dport 443 accept", local.egress_nft)[0]

  # Mirrors the ReadOnlyPaths directories in openclaw-gateway.service and probe.sh.
  agent_home = "/home/openclaw"
  readonly_dirs = [
    "${local.agent_home}/.openclaw/workspace/skills",
    "${local.agent_home}/.openclaw/workspace/.agents/skills",
    "${local.agent_home}/.agents/skills",
    "${local.agent_home}/.openclaw/skills",
    "${local.agent_home}/.openclaw/agents/main/agent/workshop-skills",
    "${local.agent_home}/.openclaw/workspace/.git/hooks",
    "${local.agent_home}/.config/git",
  ]

  hosts_pin = "${var.model_api_address} ${var.model_api_hostname}"

  cloud_init = templatefile("${path.module}/cloud-init.yaml.tftpl", {
    admin_username   = var.admin_username
    agent_uid        = local.agent_uid
    egress_nft_b64   = base64encode(local.egress_nft)
    egress_unit_b64  = base64encode(local.egress_unit)
    gateway_unit_b64 = base64encode(local.gateway_unit)
    readonly_dirs    = join(" ", local.readonly_dirs)
    hosts_pin        = local.hosts_pin
  })
}

resource "azurerm_public_ip" "agent" {
  name                = "pip-${var.name_prefix}-agent"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  allocation_method   = "Static"
  sku                 = "Standard" # Standard public IPs are closed to inbound until an NSG allows it
  tags                = var.tags
}

resource "azurerm_network_interface" "agent" {
  #checkov:skip=CKV_AZURE_119:Lab admin path is SSH to this public IP, NSG allows only TCP 22 from one /32; Bastion is out of scope for the lab
  name                = "nic-${var.name_prefix}-agent"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = var.tags

  ip_configuration {
    name                          = "primary"
    subnet_id                     = azurerm_subnet.agent.id
    private_ip_address_allocation = "Dynamic"
    public_ip_address_id          = azurerm_public_ip.agent.id
  }

  # The subnet's NSG must be attached before the VM gets a public address.
  depends_on = [azurerm_subnet_network_security_group_association.agent]
}

resource "azurerm_linux_virtual_machine" "agent" {
  name                  = "vm-${var.name_prefix}"
  location              = azurerm_resource_group.lab.location
  resource_group_name   = azurerm_resource_group.lab.name
  size                  = var.vm_size
  network_interface_ids = [azurerm_network_interface.agent.id]
  tags                  = var.tags

  # Key-only access for the admin user. No password is set anywhere.
  admin_username                  = var.admin_username
  disable_password_authentication = true

  admin_ssh_key {
    username   = var.admin_username
    public_key = var.admin_ssh_public_key
  }

  # A system-assigned identity, deleted with the VM. This module grants it no
  # role, and the agent's UID can't reach the instance metadata service (where
  # identity tokens are issued) because the nftables allowlist only permits
  # loopback and the model API.
  identity {
    type = "SystemAssigned"
  }

  # No VM extensions (including Custom Script and Run Command): host changes go
  # through this module and cloud-init, not the control plane.
  allow_extension_operations = false

  # Trusted Launch: Secure Boot and a virtual TPM.
  secure_boot_enabled = true
  vtpm_enabled        = true

  custom_data = base64encode(local.cloud_init)

  os_disk {
    name                 = "osdisk-${var.name_prefix}-agent"
    caching              = "ReadWrite"
    storage_account_type = "StandardSSD_LRS"
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = "ubuntu-24_04-lts"
    sku       = "server"
    version   = "latest"
  }

  # Managed storage for boot diagnostics, so the serial console works for recovery.
  boot_diagnostics {}

  lifecycle {
    precondition {
      condition     = local.agent_uid >= 1000
      error_message = "The nft file's meta skuid must be a regular user's UID (1000 or above)."
    }

    precondition {
      condition     = length(regexall("(?m)^User=openclaw$", local.gateway_unit)) == 1 && length(regexall("(?m)^Requires=openclaw-egress\\.service$", local.gateway_unit)) == 1
      error_message = "openclaw-gateway.service must run as User=openclaw and Requires=openclaw-egress.service."
    }

    precondition {
      # The pinned address sits inside the range the agent's UID is allowed to reach.
      condition     = cidrhost(format("%s/%s", var.model_api_address, split("/", local.model_api_range)[1]), 0) == cidrhost(local.model_api_range, 0)
      error_message = "model_api_address must sit inside the model API range allowed in config/openclaw-egress.nft."
    }
  }
}
