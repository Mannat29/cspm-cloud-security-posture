# ──────────────────────────────────────────────────────────────────────────────
# CloudTrail — 2 of 3 findings fixed, 1 accepted risk remains
#
#  Trail       | multi_region | log_validation | Fails
#  ----------- | ------------ | -------------- | -----
#  main        |    FIXED     |     FIXED      |   0
#  audit       |    ACCEPT    |                |   1  ← single-region audit
#  compliance  |              |                |   0
# ──────────────────────────────────────────────────────────────────────────────

resource "aws_s3_bucket" "trail_logs" {
  bucket        = "${var.project}-trail-logs-${local.account_id}"
  force_destroy = true
  tags          = { Purpose = "cloudtrail-logs" }
}

resource "aws_s3_bucket_public_access_block" "trail_logs" {
  bucket                  = aws_s3_bucket.trail_logs.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "trail_logs" {
  bucket = aws_s3_bucket.trail_logs.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" }
  }
}

resource "aws_s3_bucket_policy" "trail_logs" {
  bucket = aws_s3_bucket.trail_logs.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AWSCloudTrailAclCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.trail_logs.arn
      },
      {
        Sid       = "AWSCloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.trail_logs.arn}/*"
        Condition = {
          StringEquals = { "s3:x-amz-acl" = "bucket-owner-full-control" }
        }
      },
    ]
  })
}

# 1 — main  FIXED: multi-region + log validation enabled
resource "aws_cloudtrail" "main" {
  name                       = "${var.project}-main"
  s3_bucket_name             = aws_s3_bucket.trail_logs.id
  is_multi_region_trail      = true # FIXED
  enable_log_file_validation = true # FIXED
  depends_on                 = [aws_s3_bucket_policy.trail_logs]
  tags                       = { Name = "${var.project}-main" }
}

# 2 — audit  ACCEPTED RISK: single-region by design
resource "aws_cloudtrail" "audit" {
  name                       = "${var.project}-audit"
  s3_bucket_name             = aws_s3_bucket.trail_logs.id
  is_multi_region_trail      = false # ACCEPTED RISK: regional compliance audit
  enable_log_file_validation = true
  depends_on                 = [aws_s3_bucket_policy.trail_logs]
  tags                       = { Name = "${var.project}-audit" }
}

# 3 — compliance  (secure — no change)
resource "aws_cloudtrail" "compliance" {
  name                       = "${var.project}-compliance"
  s3_bucket_name             = aws_s3_bucket.trail_logs.id
  is_multi_region_trail      = true
  enable_log_file_validation = true
  depends_on                 = [aws_s3_bucket_policy.trail_logs]
  tags                       = { Name = "${var.project}-compliance" }
}
