# Terraform state for the lab lives in the S3 bucket created by ../bootstrap.
# Both the MacBook and the desktop read and write this one copy.
terraform {
  required_version = ">= 1.10"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }

  backend "s3" {
    bucket       = "cloudsec-lab-tfstate-554133592745"
    key          = "lab/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true # S3-native lock: stops two machines applying at once
  }
}
