output "s3_bucket_arns" {
  description = "ARNs of all S3 buckets"
  value = [
    aws_s3_bucket.prod_data.arn,
    aws_s3_bucket.marketing.arn,
    aws_s3_bucket.reports.arn,
    aws_s3_bucket.logs.arn,
    aws_s3_bucket.backups.arn,
    aws_s3_bucket.static_web.arn,
    aws_s3_bucket.analytics.arn,
    aws_s3_bucket.archive.arn,
  ]
}

output "iam_user_arns" {
  description = "ARNs of all IAM users"
  value = [
    aws_iam_user.dev_bob.arn,
    aws_iam_user.ops_alice.arn,
    aws_iam_user.contractor_eve.arn,
    aws_iam_user.analyst_carol.arn,
    aws_iam_user.svc_deploy.arn,
  ]
}

output "iam_role_arns" {
  description = "ARNs of all IAM roles"
  value = [
    aws_iam_role.lambda_exec.arn,
    aws_iam_role.cross_account.arn,
    aws_iam_role.ec2_admin.arn,
    aws_iam_role.api_gateway.arn,
    aws_iam_role.readonly.arn,
  ]
}

output "security_group_ids" {
  description = "IDs of all security groups"
  value = [
    aws_security_group.web_public.id,
    aws_security_group.admin_access.id,
    aws_security_group.database.id,
    aws_security_group.all_traffic.id,
    aws_security_group.dev_open.id,
    aws_security_group.monitoring.id,
    aws_security_group.bastion.id,
    aws_security_group.internal.id,
  ]
}

output "rds_endpoints" {
  description = "RDS instance endpoints"
  value = {
    prod      = aws_db_instance.prod.endpoint
    staging   = aws_db_instance.staging.endpoint
    analytics = aws_db_instance.analytics.endpoint
    dev       = aws_db_instance.dev.endpoint
    reporting = aws_db_instance.reporting.endpoint
  }
}

output "cloudtrail_arns" {
  description = "CloudTrail trail ARNs"
  value = [
    aws_cloudtrail.main.arn,
    aws_cloudtrail.audit.arn,
    aws_cloudtrail.compliance.arn,
  ]
}
