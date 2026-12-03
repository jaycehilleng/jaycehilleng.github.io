# Plan-only tests for the agent VM and its cloud-init. A mocked azurerm
# provider means no Azure credentials, no API calls and nothing created.
#
# The cloud-init document is decoded from the VM's custom_data and checked
# against the reference files in labs/openclaw/config/, so a change to either
# side that breaks the hardening fails here.

mock_provider "azurerm" {}

variables {
  location              = "eastus2"
  vnet_address_space    = "192.0.2.0/24"
  subnet_address_prefix = "192.0.2.0/26"
  admin_source_address  = "203.0.113.10/32"
  admin_ssh_public_key  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA test-only-all-zero-key"
  model_api_address     = "160.79.104.10"
}

run "password_authentication_is_off" {
  command = plan

  assert {
    condition     = azurerm_linux_virtual_machine.agent.disable_password_authentication == true && azurerm_linux_virtual_machine.agent.admin_password == null
    error_message = "The VM must disable password authentication and set no admin password."
  }

  assert {
    condition     = length(azurerm_linux_virtual_machine.agent.admin_ssh_key) == 1
    error_message = "Exactly one admin SSH key is expected."
  }

  assert {
    condition = alltrue([
      for line in ["PasswordAuthentication no", "KbdInteractiveAuthentication no", "PermitRootLogin no", "AllowUsers azureuser"] :
      strcontains(one([for f in yamldecode(base64decode(azurerm_linux_virtual_machine.agent.custom_data)).write_files : f.content if f.path == "/etc/ssh/sshd_config.d/10-openclaw-lab.conf"]), line)
    ])
    error_message = "The sshd drop-in must turn off password and keyboard-interactive login, deny root and allow only the admin user."
  }
}

run "identity_is_system_assigned_only" {
  command = plan

  assert {
    condition     = azurerm_linux_virtual_machine.agent.identity[0].type == "SystemAssigned" && length(coalesce(azurerm_linux_virtual_machine.agent.identity[0].identity_ids, [])) == 0
    error_message = "The VM gets one system-assigned identity and no user-assigned identities."
  }

  assert {
    condition     = azurerm_linux_virtual_machine.agent.allow_extension_operations == false
    error_message = "VM extensions (Custom Script, Run Command) must stay off."
  }

  assert {
    condition     = azurerm_linux_virtual_machine.agent.secure_boot_enabled && azurerm_linux_virtual_machine.agent.vtpm_enabled
    error_message = "Trusted Launch (Secure Boot and vTPM) must be on."
  }
}

run "agent_user_is_locked_and_non_sudo" {
  command = plan

  assert {
    condition = anytrue([
      for u in yamldecode(base64decode(azurerm_linux_virtual_machine.agent.custom_data)).users :
      try(u.name == "openclaw" && u.uid == 1001 && u.lock_passwd == true && !contains(keys(u), "sudo") && !contains(keys(u), "groups") && !contains(keys(u), "ssh_authorized_keys"), false)
    ])
    error_message = "cloud-init must create openclaw with the nft file's UID, a locked password, no sudo, no extra groups and no SSH keys."
  }

  assert {
    condition     = contains(yamldecode(base64decode(azurerm_linux_virtual_machine.agent.custom_data)).users, "default")
    error_message = "The image's default admin user must be kept."
  }
}

run "config_files_install_verbatim" {
  command = plan

  assert {
    condition = alltrue([
      for path, src in {
        "/etc/nftables.d/openclaw-egress.nft"          = "../config/openclaw-egress.nft"
        "/etc/systemd/system/openclaw-egress.service"  = "../config/openclaw-egress.service"
        "/etc/systemd/system/openclaw-gateway.service" = "../config/openclaw-gateway.service"
      } :
      one([for f in yamldecode(base64decode(azurerm_linux_virtual_machine.agent.custom_data)).write_files : base64decode(f.content) if f.path == path]) == file(src)
    ])
    error_message = "The nft allowlist and both units must be written byte for byte from labs/openclaw/config/."
  }
}

run "firewall_is_enabled_and_dns_is_pinned" {
  command = plan

  assert {
    condition     = contains(yamldecode(base64decode(azurerm_linux_virtual_machine.agent.custom_data)).runcmd, ["systemctl", "enable", "--now", "openclaw-egress.service"])
    error_message = "The egress firewall unit must be enabled and started."
  }

  assert {
    condition     = strcontains(base64decode(azurerm_linux_virtual_machine.agent.custom_data), "echo '160.79.104.10 api.anthropic.com' >> /etc/hosts")
    error_message = "The model API host must be pinned in /etc/hosts."
  }

  assert {
    condition     = yamldecode(base64decode(azurerm_linux_virtual_machine.agent.custom_data)).manage_etc_hosts == false
    error_message = "cloud-init must not rewrite /etc/hosts, or the pin is lost."
  }

  assert {
    condition     = !strcontains(base64decode(one([for f in yamldecode(base64decode(azurerm_linux_virtual_machine.agent.custom_data)).write_files : f.content if f.path == "/etc/nftables.d/openclaw-egress.nft"])), "169.254.")
    error_message = "The agent's allowlist must not open the instance metadata endpoint (managed identity tokens)."
  }
}

run "readonly_paths_exist_before_the_gateway" {
  command = plan

  assert {
    condition = alltrue([
      for d in regexall("(?m)^ReadOnlyPaths=(/home/openclaw/\\S+)$", file("../config/openclaw-gateway.service")) :
      strcontains(base64decode(azurerm_linux_virtual_machine.agent.custom_data), d[0]) if !strcontains(d[0], ".json") && !endswith(d[0], "/config") && !endswith(d[0], ".gitconfig")
    ])
    error_message = "cloud-init must create every ReadOnlyPaths directory in the gateway unit."
  }
}

run "rejects_pin_outside_the_allowlist" {
  command = plan

  variables {
    model_api_address = "198.51.100.10"
  }

  expect_failures = [azurerm_linux_virtual_machine.agent]
}

run "rejects_a_password_as_the_key" {
  command = plan

  variables {
    admin_ssh_public_key = "correct horse battery staple"
  }

  expect_failures = [var.admin_ssh_public_key]
}

run "rejects_the_agent_user_as_admin" {
  command = plan

  variables {
    admin_username = "openclaw"
  }

  expect_failures = [var.admin_username]
}
