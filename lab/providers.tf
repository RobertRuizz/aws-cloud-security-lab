provider "aws" {
  region = var.region

  default_tags {
    tags = {
      Project   = "aws-cloud-security-lab"
      ManagedBy = "terraform"
      Owner     = "robertruizz"
    }
  }
}

data "aws_caller_identity" "current" {}
data "aws_availability_zones" "available" {
  state = "available"
}
