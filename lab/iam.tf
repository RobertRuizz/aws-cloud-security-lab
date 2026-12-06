# ---------------------------------------------------------------------------
# IAM: a least-privilege app role, and (optionally) an over-privileged one.
# Both can only be assumed by EC2, and no EC2 instances exist, so neither
# can actually be used. They exist to be scanned.
# ---------------------------------------------------------------------------

data "aws_iam_policy_document" "ec2_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "app" {
  name               = "cloudsec-lab-app-role"
  assume_role_policy = data.aws_iam_policy_document.ec2_trust.json
}

# Least privilege: read and write objects in the data bucket only.
data "aws_iam_policy_document" "app_data_access" {
  statement {
    sid       = "ListDataBucket"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.data.arn]
  }
  statement {
    sid       = "ReadWriteDataObjects"
    actions   = ["s3:GetObject", "s3:PutObject"]
    resources = ["${aws_s3_bucket.data.arn}/*"]
  }
}

resource "aws_iam_role_policy" "app_data_access" {
  name   = "data-bucket-access"
  role   = aws_iam_role.app.id
  policy = data.aws_iam_policy_document.app_data_access.json
}

# ---- INSECURE (only when create_insecure_resources = true) -----------------
# Wildcard admin: "Action": "*" on "Resource": "*". The classic finding.
resource "aws_iam_role" "insecure_admin" {
  count              = var.create_insecure_resources ? 1 : 0
  name               = "cloudsec-lab-INSECURE-wildcard-role"
  assume_role_policy = data.aws_iam_policy_document.ec2_trust.json
  tags               = { Insecure = "true" }
}

resource "aws_iam_role_policy" "insecure_admin" {
  count = var.create_insecure_resources ? 1 : 0
  name  = "INSECURE-full-admin"
  role  = aws_iam_role.insecure_admin[0].id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}
