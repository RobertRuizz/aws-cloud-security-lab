# ---------------------------------------------------------------------------
# Storage: a hardened "app data" bucket.
# ---------------------------------------------------------------------------

resource "aws_s3_bucket" "data" {
  # Accepted risks - see docs/risk-acceptance.md (RA-01 to RA-04)
  #checkov:skip=CKV_AWS_18:RA-01 Access logging replaced by CloudTrail S3 data events (Stage 5)
  #checkov:skip=CKV_AWS_144:RA-02 Cross-region replication out of scope; versioning covers recovery
  #checkov:skip=CKV_AWS_145:RA-03 SSE-S3 (AES-256) accepted; customer KMS key costs $1/month
  #checkov:skip=CKV2_AWS_62:RA-04 No downstream consumer for S3 event notifications
  bucket = "cloudsec-lab-data-${data.aws_caller_identity.current.account_id}"

  # Lab only: lets `terraform destroy` remove the bucket even if it has files.
  force_destroy = true
}

resource "aws_s3_bucket_versioning" "data" {
  bucket = aws_s3_bucket.data.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "data" {
  bucket = aws_s3_bucket.data.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "data" {
  bucket = aws_s3_bucket.data.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_policy" "data" {
  bucket = aws_s3_bucket.data.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.data.arn, "${aws_s3_bucket.data.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
  depends_on = [aws_s3_bucket_public_access_block.data]
}

# Lifecycle: clean up old versions and failed uploads so storage (and cost)
# can't grow forever. Fixes Checkov CKV2_AWS_61 and CKV_AWS_300.
resource "aws_s3_bucket_lifecycle_configuration" "data" {
  bucket = aws_s3_bucket.data.id

  rule {
    id     = "expire-old-versions"
    status = "Enabled"
    filter {}

    noncurrent_version_expiration {
      noncurrent_days = 90
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.data]
}
