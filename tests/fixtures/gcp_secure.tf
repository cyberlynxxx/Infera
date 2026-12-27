resource "google_service_account" "ml_sa" {
  account_id = "vertex-secure-sa"
  email      = "vertex-secure-sa@my-proj.iam.gserviceaccount.com"
}

resource "google_workbench_instance" "secure_wb" {
  name     = "secure-workbench"
  location = "us-central1-a"
  gce_setup {
    disable_public_ip = true
    service_accounts {
      email = google_service_account.ml_sa.email
    }
    shielded_instance_config {
      enable_secure_boot          = true
      enable_vtpm                 = true
      enable_integrity_monitoring = true
    }
  }
}

resource "google_vertex_ai_endpoint" "secure_endpoint" {
  display_name = "secure-llm-endpoint"
  location     = "us-central1"
  network      = "projects/my-proj/global/networks/ai-vpc"
  encryption_spec {
    kms_key_name = "projects/my-proj/locations/us-central1/keyRings/ai/cryptoKeys/vertex"
  }
}

resource "google_storage_bucket" "secure_rag_bucket" {
  name                        = "secure-rag-dataset"
  location                    = "US"
  uniform_bucket_level_access = true
}

resource "google_storage_bucket_iam_member" "sa_read" {
  bucket = google_storage_bucket.secure_rag_bucket.name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.ml_sa.email}"
}
