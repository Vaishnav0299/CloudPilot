# Fixture for src/iac-runner-live.test.ts. It is only ever planned, never applied.
terraform {
  required_providers {
    local = {
      source  = "hashicorp/local"
      version = "2.5.3"
    }
  }
}

variable "app_version" {
  type = string
}

resource "local_file" "existing" {
  filename = "${path.module}/existing.txt"
  content  = "existing"
}

resource "local_file" "replaced" {
  filename = "${path.module}/replaced.txt"
  content  = "new"
}

# In state, but its file does not exist: drift that only a real provider refresh can find.
resource "local_file" "vanished" {
  filename = "${path.module}/vanished.txt"
  content  = "vanished"
}

resource "local_file" "added" {
  filename = "${path.module}/added.txt"
  content  = "added"
}

resource "terraform_data" "app" {
  input = var.app_version
}
