resource "azurerm_cognitive_account" "openai_approved" {
  name                = "ai-approved"
  location            = "eastus"
  resource_group_name = "rg-ai"
  kind                = "OpenAI"
  sku_name            = "S0"
}
