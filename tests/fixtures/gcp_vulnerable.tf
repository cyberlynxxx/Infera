resource "google_service_account" "ml_sa" {
  account_id = "vertex-workbench-sa"
  email      = "vertex-workbench-sa@my-proj.iam.gserviceaccount.com"
}

resource "google_workbench_instance" "vuln_wb" {
  name     = "vuln-workbench"
  location = "us-central1-a"
  gce_setup {
    disable_public_ip = false
    service_accounts {
      email = "123456789-compute@developer.gserviceaccount.com"
    }
  }
}

resource "google_notebooks_instance" "vuln_chain_nb" {
  name            = "vuln-chain-notebook"
  location        = "us-central1-a"
  service_account = google_service_account.ml_sa.email
}

resource "google_vertex_ai_endpoint" "vuln_endpoint" {
  display_name = "vuln-llm-endpoint"
  location     = "us-central1"
}

resource "google_vertex_ai_index" "vuln_index" {
  display_name = "vuln-rag-index"
  region       = "us-central1"
}

resource "google_storage_bucket" "vuln_rag_bucket" {
  name                        = "prod-rag-model-weights"
  location                    = "US"
  uniform_bucket_level_access = false
}

resource "google_storage_bucket_iam_member" "public_read" {
  bucket = google_storage_bucket.vuln_rag_bucket.name
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}

resource "google_storage_bucket_iam_member" "sa_access" {
  bucket = google_storage_bucket.vuln_rag_bucket.name
  role   = "roles/storage.objectAdmin"
  member = "serviceAccount:${google_service_account.ml_sa.email}"
}
