# Lab network: resource group, VNet, one agent subnet and a deny-by-default NSG.
#
# Inbound exposure is exactly one rule: SSH from var.admin_source_address.
# The agent's Control UI (gateway port 18789) listens on loopback only and is
# reached through an SSH tunnel, so no rule opens it. Rules are declared inline,
# which makes this NSG authoritative: a rule added in the portal shows up as
# drift in the next plan and is removed on apply.
#
# Outbound is left to Azure's default rules. Egress control for the agent is
# the UID-scoped nftables allowlist on the host (config/openclaw-egress.nft),
# which arrives with the VM in #32.

locals {
  ssh_port          = "22"
  deny_all_priority = 4096 # lowest custom priority; sits above Azure's AllowVnetInBound and AllowAzureLoadBalancerInBound defaults
}

resource "azurerm_resource_group" "lab" {
  name     = "rg-${var.name_prefix}"
  location = var.location
  tags     = var.tags
}

resource "azurerm_virtual_network" "lab" {
  name                = "vnet-${var.name_prefix}"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  address_space       = [var.vnet_address_space]
  tags                = var.tags
}

resource "azurerm_subnet" "agent" {
  name                 = "snet-${var.name_prefix}-agent"
  resource_group_name  = azurerm_resource_group.lab.name
  virtual_network_name = azurerm_virtual_network.lab.name
  address_prefixes     = [var.subnet_address_prefix]

  lifecycle {
    precondition {
      # The subnet is inside the VNet when masking its network address with the
      # VNet's prefix length gives the VNet's network address.
      condition = (
        tonumber(split("/", var.subnet_address_prefix)[1]) >= tonumber(split("/", var.vnet_address_space)[1]) &&
        cidrhost(format("%s/%s", cidrhost(var.subnet_address_prefix, 0), split("/", var.vnet_address_space)[1]), 0) == cidrhost(var.vnet_address_space, 0)
      )
      error_message = "subnet_address_prefix must sit inside vnet_address_space."
    }
  }
}

resource "azurerm_network_security_group" "agent" {
  name                = "nsg-${var.name_prefix}-agent"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = var.tags

  security_rule {
    name                       = "AllowSshFromAdmin"
    description                = "SSH from the operator's address only. The Control UI is reached through this tunnel."
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_address_prefix      = var.admin_source_address
    source_port_range          = "*"
    destination_address_prefix = var.subnet_address_prefix
    destination_port_range     = local.ssh_port
  }

  security_rule {
    name                       = "DenyAllInbound"
    description                = "Deny every other inbound flow, including the Control UI port, VNet and load balancer traffic."
    priority                   = local.deny_all_priority
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_address_prefix      = "*"
    source_port_range          = "*"
    destination_address_prefix = "*"
    destination_port_range     = "*"
  }
}

resource "azurerm_subnet_network_security_group_association" "agent" {
  subnet_id                 = azurerm_subnet.agent.id
  network_security_group_id = azurerm_network_security_group.agent.id
}
