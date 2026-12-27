resource "azurerm_cognitive_account" "secure_openai" {
  name                               = "secure-openai-account"
  location                           = "eastus"
  resource_group_name                = "rg-ai"
  kind                               = "OpenAI"
  sku_name                           = "S0"
  public_network_access_enabled      = false
  local_auth_enabled                 = false
  outbound_network_access_restricted = true
  network_acls {
    default_action = "Deny"
  }
  customer_managed_key {
    key_vault_key_id   = azurerm_key_vault_key.ai.id
    identity_client_id = azurerm_user_assigned_identity.ai.client_id
  }
}

resource "azurerm_machine_learning_workspace" "secure_ml" {
  name                          = "secure-aml-ws"
  location                      = "eastus"
  resource_group_name           = "rg-ai"
  public_network_access_enabled = false
  high_business_impact          = true
  image_build_compute_name      = "private-build-compute"
  encryption {
    key_vault_id = azurerm_key_vault.ai.id
    key_id       = azurerm_key_vault_key.ai.id
  }
}
