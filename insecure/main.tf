# ===========================================================================
# INTENTIONALLY INSECURE - test targets for the lab's security tooling.
#
# This folder is added through a pull request so the Checkov pipeline can
# block it (Stage 3). It is later applied locally, bypassing the pipeline,
# to simulate an out-of-band change the posture scanner must catch (Stage 4).
#
# Nothing here exposes data: no instances use the security group, the bucket
# is empty with no public policy, and only EC2 (none exist) can use the role.
# ===========================================================================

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
    key          = "insecure/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = "us-east-1"

  default_tags {
    tags = {
      Project   = "aws-cloud-security-lab"
      ManagedBy = "terraform"
      Owner     = "robertruizz"
      Insecure  = "true"
    }
  }
}

data "aws_caller_identity" "current" {}

# Find the lab VPC by its Name tag instead of hard-coding its ID
data "aws_vpc" "lab" {
  tags = { Name = "cloudsec-lab-vpc" }
}

# --- 1. SSH and RDP open to the entire internet (CIS AWS 5.2 / 5.3) --------
resource "aws_security_group" "open_admin" {
  name        = "cloudsec-lab-INSECURE-open-admin"
  description = "INTENTIONALLY INSECURE - test target for security tooling"
  vpc_id      = data.aws_vpc.lab.id
}

resource "aws_vpc_security_group_ingress_rule" "ssh_world" {
  security_group_id = aws_security_group.open_admin.id
  description       = "INSECURE: SSH from anywhere"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
}

resource "aws_vpc_security_group_ingress_rule" "rdp_world" {
  security_group_id = aws_security_group.open_admin.id
  description       = "INSECURE: RDP from anywhere"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 3389
  to_port           = 3389
}

# --- 2. S3 bucket with public access protection switched off ---------------
resource "aws_s3_bucket" "public_risk" {
  bucket        = "cloudsec-lab-insecure-${data.aws_caller_identity.current.account_id}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "public_risk" {
  bucket                  = aws_s3_bucket.public_risk.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

# --- 3. IAM role with "Action": "*" on "Resource": "*" ---------------------
data "aws_iam_policy_document" "ec2_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "wildcard_admin" {
  name               = "cloudsec-lab-INSECURE-wildcard-role"
  assume_role_policy = data.aws_iam_policy_document.ec2_trust.json
}

resource "aws_iam_role_policy" "wildcard_admin" {
  name = "INSECURE-full-admin"
  role = aws_iam_role.wildcard_admin.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}
