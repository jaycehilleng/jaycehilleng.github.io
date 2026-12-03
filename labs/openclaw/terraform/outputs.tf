# Network IDs and the agent VM's address and identity.

output "resource_group_name" {
  description = "Lab resource group."
  value       = azurerm_resource_group.lab.name
}

output "subnet_id" {
  description = "Agent subnet, with the NSG attached."
  value       = azurerm_subnet.agent.id
}

output "network_security_group_id" {
  description = "Deny-by-default NSG on the agent subnet."
  value       = azurerm_network_security_group.agent.id
}

output "vm_public_ip" {
  description = "Public address of the agent VM. Only admin_source_address can reach SSH on it."
  value       = azurerm_public_ip.agent.ip_address
}

output "ssh_tunnel_command" {
  description = "SSH in as the admin user with the Control UI tunneled to localhost:18789."
  value       = "ssh -L 18789:127.0.0.1:18789 ${var.admin_username}@${azurerm_public_ip.agent.ip_address}"
}

output "vm_identity_principal_id" {
  description = "Principal of the VM's system-assigned identity. This module grants it no role."
  value       = azurerm_linux_virtual_machine.agent.identity[0].principal_id
}
