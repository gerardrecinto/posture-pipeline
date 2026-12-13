# Secure defaults for GCP. Every resource here passes `posture scan`.
terraform {
  required_version = ">= 1.5"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

variable "project" {
  type    = string
  default = "example-project"
}

variable "name" {
  type    = string
  default = "posture-baseline"
}

resource "google_storage_bucket" "data" {
  name                        = "${var.name}-data"
  project                     = var.project
  location                    = "NORTHAMERICA-NORTHEAST1"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }
}

# SSH only through Identity-Aware Proxy, never from the open internet.
resource "google_compute_firewall" "iap_ssh" {
  name      = "${var.name}-iap-ssh"
  project   = var.project
  network   = "default"
  direction = "INGRESS"

  source_ranges = ["35.235.240.0/20"]

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
