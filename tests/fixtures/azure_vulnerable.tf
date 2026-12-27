resource "azurerm_cognitive_account" "vuln_openai" {
  name                          = "vuln-openai-account"
  location                      = "eastus"
  resource_group_name           = "rg-ai"
  kind                          = "OpenAI"
  sku_name                      = "S0"
  public_network_access_enabled = true
}

resource "azurerm_machine_learning_workspace" "vuln_ml" {
  name                          = "vuln-aml-ws"
  location                      = "eastus"
  resource_group_name           = "rg-ai"
  public_network_access_enabled = true
  high_business_impact          = false
}
