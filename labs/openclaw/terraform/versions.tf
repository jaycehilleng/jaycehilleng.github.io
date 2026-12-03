# Version pins for the OpenClaw lab root module.
#
# Terraform is held to the 1.17 line. The azurerm provider is pinned to one
# exact release, and .terraform.lock.hcl records its checksums, so a provider
# upgrade is always a reviewed change to this file and the lock file.
terraform {
  required_version = "~> 1.17.2"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "5.14.0"
    }
  }

  # Local state for the lab. See "State" in README.md for the decision and
  # when to move to an Azure Storage backend. State files are gitignored.
  backend "local" {
    path = "terraform.tfstate"
  }
}
