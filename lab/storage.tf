# ---------------------------------------------------------------------------
# Storage: a hardened "app data" bucket, and (optionally) an insecure one.
# ---------------------------------------------------------------------------

resource "aws_s3_bucket" "data" {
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

# ---- INSECURE (only when create_insecure_resources = true) -----------------
# Public access block switched OFF, no versioning, no HTTPS-only policy.
# It stays EMPTY and has no public policy, so nothing is actually readable.
resource "aws_s3_bucket" "insecure" {
  count         = var.create_insecure_resources ? 1 : 0
  bucket        = "cloudsec-lab-insecure-${data.aws_caller_identity.current.account_id}"
  force_destroy = true

  tags = { Insecure = "true" }
}

resource "aws_s3_bucket_public_access_block" "insecure" {
  count                   = var.create_insecure_resources ? 1 : 0
  bucket                  = aws_s3_bucket.insecure[0].id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}
