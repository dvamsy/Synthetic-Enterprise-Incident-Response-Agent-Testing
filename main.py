# Rubric 5.2: Infrastructure as Code (Terraform)
terraform {
  required_version = ">= 1.5.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

variable "project_id" {
  type        = string
  description = "The synthetic Google Cloud project ID"
  default     = "synthetic-agent-eval-project"
}

variable "region" {
  type        = string
  description = "Deployment region"
  default     = "us-central1"
}

# Secret Manager for secure credential storage (Rubric 5.3)
resource "google_secret_manager_secret" "gemini_api_key" {
  secret_id = "GEMINI_API_KEY"

  replication {
    auto {}
  }
}

# Cloud Run deployment configuration for agent server
resource "google_cloud_run_v2_service" "agent_service" {
  name     = "synthetic-incident-agent"
  location = var.region

  template {
    containers {
      image = "us-central1-docker.pkg.dev/${var.project_id}/agents/incident-agent:latest"

      resources {
        limits = {
          cpu    = "2"
          memory = "2Gi"
        }
      }

      env {
        name = "GOOGLE_CLOUD_PROJECT"
        value = var.project_id
      }
    }
  }
}

output "service_uri" {
  value       = google_cloud_run_v2_service.agent_service.uri
  description = "Deployed Cloud Run endpoint URL"
}
