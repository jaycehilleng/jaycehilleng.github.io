# The subscription and tenant come from the operator's environment
# (ARM_SUBSCRIPTION_ID, ARM_TENANT_ID, or an `az login` session), never from
# this repository.
provider "azurerm" {
  features {}
}
