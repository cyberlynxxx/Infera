resource "azurerm_cognitive_account" "openai_unapproved" {
  name                = "ai-unapproved"
  location            = "southeastasia"
  resource_group_name = "rg-ai"
  kind                = "OpenAI"
  sku_name            = "S0"
}
