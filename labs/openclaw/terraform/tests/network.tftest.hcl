# Plan-only tests for the lab network. A mocked azurerm provider means no
# Azure credentials, no API calls and nothing created. Run from the module
# folder with `terraform test`.
#
# Addresses are RFC 5737 documentation ranges so no real addressing lands in
# the repository.

mock_provider "azurerm" {}

variables {
  location              = "eastus2"
  vnet_address_space    = "192.0.2.0/24"
  subnet_address_prefix = "192.0.2.0/26"
  admin_source_address  = "203.0.113.10/32"
  admin_ssh_public_key  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA test-only-all-zero-key"
  model_api_address     = "160.79.104.10"
}

run "nsg_has_only_the_intended_rules" {
  command = plan

  assert {
    condition     = length(azurerm_network_security_group.agent.security_rule) == 2
    error_message = "The NSG must hold exactly two rules: SSH from the admin address and deny-all inbound."
  }

  assert {
    condition = alltrue([
      for r in azurerm_network_security_group.agent.security_rule : r.direction == "Inbound"
    ])
    error_message = "This module declares no outbound rules; egress is enforced on the host."
  }
}

run "ssh_is_the_only_allow_and_comes_from_the_admin_address" {
  command = plan

  assert {
    condition = length([
      for r in azurerm_network_security_group.agent.security_rule : r if r.access == "Allow"
    ]) == 1
    error_message = "Exactly one allow rule is expected."
  }

  assert {
    condition = alltrue([
      for r in azurerm_network_security_group.agent.security_rule :
      r.protocol == "Tcp" && r.destination_port_range == "22" && r.source_address_prefix == "203.0.113.10/32"
      if r.access == "Allow"
    ])
    error_message = "The allow rule must be TCP 22 from admin_source_address only."
  }
}

run "control_ui_port_is_never_allowed" {
  command = plan

  assert {
    condition = alltrue([
      for r in azurerm_network_security_group.agent.security_rule :
      !(r.access == "Allow" && (r.destination_port_range == "18789" || r.destination_port_range == "*" || contains(coalesce(r.destination_port_ranges, []), "18789")))
    ])
    error_message = "No rule may allow inbound to the Control UI port or to all ports."
  }
}

run "everything_else_inbound_is_denied" {
  command = plan

  assert {
    condition = anytrue([
      for r in azurerm_network_security_group.agent.security_rule :
      r.access == "Deny" && r.direction == "Inbound" && r.priority == 4096 &&
      r.protocol == "*" && r.source_address_prefix == "*" && r.destination_port_range == "*"
    ])
    error_message = "A deny-all inbound rule at priority 4096 must override Azure's default VNet and load balancer allows."
  }
}

run "rejects_open_admin_source" {
  command = plan

  variables {
    admin_source_address = "0.0.0.0/0"
  }

  expect_failures = [var.admin_source_address]
}

run "rejects_service_tag_admin_source" {
  command = plan

  variables {
    admin_source_address = "Internet"
  }

  expect_failures = [var.admin_source_address]
}

run "rejects_admin_range" {
  command = plan

  variables {
    admin_source_address = "203.0.113.0/24"
  }

  expect_failures = [var.admin_source_address]
}

run "rejects_subnet_outside_vnet" {
  command = plan

  variables {
    subnet_address_prefix = "198.51.100.0/26"
  }

  expect_failures = [azurerm_subnet.agent]
}
