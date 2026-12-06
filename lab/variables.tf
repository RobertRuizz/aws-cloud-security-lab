variable "region" {
  description = "AWS Region for the lab"
  type        = string
  default     = "us-east-1"
}

variable "vpc_cidr" {
  description = "Private IP range for the lab network"
  type        = string
  default     = "10.20.0.0/16"
}

variable "admin_cidr" {
  description = "The ONLY IP range allowed to reach admin ports. Set to your own IP as x.x.x.x/32."
  type        = string
  default     = "10.20.0.0/16" # inside the VPC only, until you choose otherwise

  validation {
    condition     = var.admin_cidr != "0.0.0.0/0"
    error_message = "admin_cidr must never be the whole internet (0.0.0.0/0)."
  }
}

# ---------------------------------------------------------------------------
# Deliberately insecure resources.
# OFF by default. Turned on later so the Checkov pipeline (Stage 3), the
# posture scanner (Stage 4) and the detections (Stage 5) have real targets.
# None of them expose data: there are no instances and no files.
# ---------------------------------------------------------------------------
variable "create_insecure_resources" {
  description = "Create intentionally misconfigured resources for testing the security tooling"
  type        = bool
  default     = false
}
