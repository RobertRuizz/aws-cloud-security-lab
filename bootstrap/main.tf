# Bootstrap: creates the S3 bucket that stores Terraform state for the lab.
# The bucket must exist before Terraform can store state in it, so THIS
# folder keeps its own state locally. Run it once, then leave it.

terraform {
  required_version = ">= 1.10" # needed for S3 native state locking

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region = var.region

  # Every resource gets these tags automatically (cost tracking + audit evidence)
  default_tags {
    tags = {
      Project   = "aws-cloud-security-lab"
      ManagedBy = "terraform"
      Owner     = "robertruizz"
    }
  }
}

variable "region" {
  description = "AWS Region for the lab"
  type        = string
  default     = "us-east-1"
}

# Look up the account ID so the bucket name is globally unique
data "aws_caller_identity" "current" {}

resource "aws_s3_bucket" "tf_state" {
  bucket = "cloudsec-lab-tfstate-${data.aws_caller_identity.current.account_id}"

  # Stops terraform destroy from deleting the bucket that holds all state
  lifecycle {
    prevent_destroy = true
  }
}

# Versioning: every state change is kept, so a bad apply can be rolled back
resource "aws_s3_bucket_versioning" "tf_state" {
  bucket = aws_s3_bucket.tf_state.id
  versioning_configuration {
    status = "Enabled"
  }
}

# Encryption at rest with S3-managed keys (free; a KMS key costs $1/month)
resource "aws_s3_bucket_server_side_encryption_configuration" "tf_state" {
  bucket = aws_s3_bucket.tf_state.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# State can hold sensitive values, so this bucket must never be public
resource "aws_s3_bucket_public_access_block" "tf_state" {
  bucket                  = aws_s3_bucket.tf_state.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Disable ACLs; access is controlled only by IAM and the bucket policy
resource "aws_s3_bucket_ownership_controls" "tf_state" {
  bucket = aws_s3_bucket.tf_state.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

# Refuse any request that isn't over HTTPS (encryption in transit)
resource "aws_s3_bucket_policy" "tf_state" {
  bucket = aws_s3_bucket.tf_state.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource = [
        aws_s3_bucket.tf_state.arn,
        "${aws_s3_bucket.tf_state.arn}/*",
      ]
      Condition = {
        Bool = { "aws:SecureTransport" = "false" }
      }
    }]
  })

  # Apply the public access block first so the policy is never briefly exposed
  depends_on = [aws_s3_bucket_public_access_block.tf_state]
}

output "state_bucket_name" {
  description = "Paste this into the backend block of the main lab config"
  value       = aws_s3_bucket.tf_state.bucket
}
