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
