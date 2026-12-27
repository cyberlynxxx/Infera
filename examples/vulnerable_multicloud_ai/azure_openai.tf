resource "azurerm_cognitive_account" "openai" {
  name                          = "acme-openai-prod"
  location                      = "eastus"
  resource_group_name           = "rg-acme-ai"
  kind                          = "OpenAI"
  sku_name                      = "S0"
  public_network_access_enabled = true
}

resource "azurerm_machine_learning_workspace" "ml_ws" {
  name                          = "acme-aml-workspace"
  location                      = "eastus"
  resource_group_name           = "rg-acme-ai"
  public_network_access_enabled = true
  high_business_impact          = false
}
