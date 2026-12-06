# ---------------------------------------------------------------------------
# Bootstrap: creates the S3 bucket that stores Terraform state for the lab.
#
# Chicken-and-egg: the bucket must exist before Terraform can store state in
# it, so THIS folder keeps its own state locally. Run it once, then leave it.
# ---------------------------------------------------------------------------

terraform {
  required_version = ">= 1.10" # needed for S3 native state locking (use_lockfile)

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region = var.region

  # Every resource gets these tags automatically - useful for cost tracking
  # and for proving in an audit which resources belong to this project.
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
  # Accepted risks - see docs/risk-acceptance.md
  #checkov:skip=CKV_AWS_18:RA-01 Access logging replaced by CloudTrail S3 data events (Stage 5)
  #checkov:skip=CKV_AWS_144:RA-02 Cross-region replication out of scope; versioning covers recovery
  #checkov:skip=CKV_AWS_145:RA-03 SSE-S3 (AES-256) accepted; customer KMS key costs $1/month
  #checkov:skip=CKV2_AWS_62:RA-04 No downstream consumer for S3 event notifications
  bucket = "cloudsec-lab-tfstate-${data.aws_caller_identity.current.account_id}"

  # Stops `terraform destroy` from deleting the bucket that holds all state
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

# Encryption at rest with S3-managed keys (free; a KMS key would cost $1/month)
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

# Disable ACLs entirely; access is controlled only by IAM and bucket policy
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

# Lifecycle: expire old state versions after 90 days and clean up failed uploads
resource "aws_s3_bucket_lifecycle_configuration" "tf_state" {
  bucket = aws_s3_bucket.tf_state.id

  rule {
    id     = "expire-old-state-versions"
    status = "Enabled"
    filter {}

    noncurrent_version_expiration {
      noncurrent_days = 90
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.tf_state]
}

output "state_bucket_name" {
  description = "Paste this into the backend block of the main lab config"
  value       = aws_s3_bucket.tf_state.bucket
}
