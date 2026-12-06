# ---------------------------------------------------------------------------
# Network: one VPC with a private subnet. No internet gateway and no NAT
# gateway (a NAT gateway costs ~$32/month), so nothing here can reach or be
# reached from the internet.
# ---------------------------------------------------------------------------

resource "aws_vpc" "lab" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = "cloudsec-lab-vpc" }
}

resource "aws_subnet" "private" {
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, 1) # 10.20.1.0/24
  availability_zone       = data.aws_availability_zones.available.names[0]
  map_public_ip_on_launch = false

  tags = { Name = "cloudsec-lab-private-a" }
}

# CIS AWS Foundations 5.x: the default security group must allow NO traffic.
# Declaring it with no rules makes Terraform strip AWS's default allow rules.
resource "aws_default_security_group" "lab" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = "cloudsec-lab-default-locked" }
}

# Hardened security group: SSH only from admin_cidr, HTTPS out only.
resource "aws_security_group" "app" {
  name        = "cloudsec-lab-app"
  description = "Least-privilege app security group"
  vpc_id      = aws_vpc.lab.id

  tags = { Name = "cloudsec-lab-app" }
}

resource "aws_vpc_security_group_ingress_rule" "app_ssh_admin" {
  security_group_id = aws_security_group.app.id
  description       = "SSH from the admin range only"
  cidr_ipv4         = var.admin_cidr
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
}

resource "aws_vpc_security_group_egress_rule" "app_https_out" {
  security_group_id = aws_security_group.app.id
  description       = "HTTPS out for updates and AWS APIs"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

# ---- INSECURE (only when create_insecure_resources = true) -----------------
# SSH and RDP open to the entire internet: CIS 5.2 / 5.3 violations.
# No instance is attached to it, so nothing is actually exposed.
resource "aws_security_group" "insecure_open_admin" {
  count       = var.create_insecure_resources ? 1 : 0
  name        = "cloudsec-lab-INSECURE-open-admin"
  description = "INTENTIONALLY INSECURE - test target for security tooling"
  vpc_id      = aws_vpc.lab.id

  tags = { Name = "cloudsec-lab-INSECURE-open-admin", Insecure = "true" }
}

resource "aws_vpc_security_group_ingress_rule" "insecure_ssh_world" {
  count             = var.create_insecure_resources ? 1 : 0
  security_group_id = aws_security_group.insecure_open_admin[0].id
  description       = "INSECURE: SSH from anywhere"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
}

resource "aws_vpc_security_group_ingress_rule" "insecure_rdp_world" {
  count             = var.create_insecure_resources ? 1 : 0
  security_group_id = aws_security_group.insecure_open_admin[0].id
  description       = "INSECURE: RDP from anywhere"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 3389
  to_port           = 3389
}
