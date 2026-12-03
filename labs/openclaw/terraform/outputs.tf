# Outputs the VM (#32) builds on.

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
