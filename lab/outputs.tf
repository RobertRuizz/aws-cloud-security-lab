output "vpc_id" {
  value = aws_vpc.lab.id
}

output "data_bucket" {
  value = aws_s3_bucket.data.bucket
}

output "app_role_arn" {
  value = aws_iam_role.app.arn
}

output "insecure_resources_enabled" {
  value = var.create_insecure_resources
}
