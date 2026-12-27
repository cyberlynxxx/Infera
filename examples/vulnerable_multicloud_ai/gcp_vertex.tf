resource "google_service_account" "vertex_sa" {
  account_id = "acme-vertex-sa"
  email      = "acme-vertex-sa@acme-ai.iam.gserviceaccount.com"
}

resource "google_workbench_instance" "data_science_wb" {
  name     = "acme-vertex-workbench"
  location = "us-central1-a"
  gce_setup {
    disable_public_ip = false
    service_accounts {
      email = google_service_account.vertex_sa.email
    }
  }
}

resource "google_vertex_ai_endpoint" "llm_endpoint" {
  display_name = "acme-llm-endpoint"
  location     = "us-central1"
}

resource "google_storage_bucket" "model_weights" {
  name                        = "acme-llm-model-weights"
  location                    = "US"
  uniform_bucket_level_access = false
}

resource "google_storage_bucket_iam_member" "public_weights" {
  bucket = google_storage_bucket.model_weights.name
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}

resource "google_storage_bucket_iam_member" "sa_weights" {
  bucket = google_storage_bucket.model_weights.name
  role   = "roles/storage.objectAdmin"
  member = "serviceAccount:${google_service_account.vertex_sa.email}"
}
