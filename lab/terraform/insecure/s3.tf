# ──────────────────────────────────────────────────────────────────────────────
# S3 Buckets — 12 misconfigurations across 8 application buckets
#
#  Bucket       | pub_block | encrypt | acl_pub | policy_wild | Fails
#  ------------ | --------- | ------- | ------- | ----------- | -----
#  prod-data    |     ✗     |    ✗    |         |             |   2
#  marketing    |           |    ✗    |    ✗    |             |   2
#  reports      |     ✗     |         |         |      ✗      |   2
#  logs         |           |    ✗    |         |             |   1
#  backups      |     ✗     |    ✗    |         |             |   2
#  static-web   |     ✗     |         |    ✗    |             |   2
#  analytics    |           |    ✗    |         |             |   1
#  archive      |           |         |         |             |   0
# ──────────────────────────────────────────────────────────────────────────────

locals {
  account_id = data.aws_caller_identity.current.account_id
}

# 1 — prod-data  ✗ public_access_block  ✗ encryption ─────────────────────────

resource "aws_s3_bucket" "prod_data" {
  bucket = "${var.project}-prod-data-${local.account_id}"
  tags   = { Environment = "production", Name = "prod-data" }
}
# INSECURE: no aws_s3_bucket_public_access_block
# INSECURE: no aws_s3_bucket_server_side_encryption_configuration

# 2 — marketing  ✗ encryption  ✗ public-read ACL ─────────────────────────────

resource "aws_s3_bucket" "marketing" {
  bucket = "${var.project}-marketing-${local.account_id}"
  tags   = { Department = "marketing", Name = "marketing" }
}

resource "aws_s3_bucket_public_access_block" "marketing" {
  bucket                  = aws_s3_bucket.marketing.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "marketing" {
  bucket = aws_s3_bucket.marketing.id
  rule { object_ownership = "BucketOwnerPreferred" }
}

resource "aws_s3_bucket_acl" "marketing" {
  depends_on = [
    aws_s3_bucket_public_access_block.marketing,
    aws_s3_bucket_ownership_controls.marketing,
  ]
  bucket = aws_s3_bucket.marketing.id
  acl    = "public-read" # INSECURE: grants public read via ACL
}
# INSECURE: no encryption

# 3 — reports  ✗ public_access_block  ✗ wildcard policy ──────────────────────

resource "aws_s3_bucket" "reports" {
  bucket = "${var.project}-reports-${local.account_id}"
  tags   = { Environment = "analytics", Name = "reports" }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "reports" {
  bucket = aws_s3_bucket.reports.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" }
  }
}

resource "aws_s3_bucket_policy" "reports" {
  bucket = aws_s3_bucket.reports.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "PublicRead"
      Effect    = "Allow"
      Principal = "*" # INSECURE: wildcard principal without condition
      Action    = "s3:GetObject"
      Resource  = "${aws_s3_bucket.reports.arn}/*"
    }]
  })
}
# INSECURE: no public_access_block

# 4 — logs  ✗ encryption ─────────────────────────────────────────────────────

resource "aws_s3_bucket" "logs" {
  bucket = "${var.project}-logs-${local.account_id}"
  tags   = { Purpose = "logging", Name = "logs" }
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}
# INSECURE: no encryption

# 5 — backups  ✗ public_access_block  ✗ encryption ───────────────────────────

resource "aws_s3_bucket" "backups" {
  bucket = "${var.project}-backups-${local.account_id}"
  tags   = { Purpose = "backups", Name = "backups" }
}
# INSECURE: no public_access_block
# INSECURE: no encryption

# 6 — static-web  ✗ public_access_block  ✗ public-read ACL ──────────────────

resource "aws_s3_bucket" "static_web" {
  bucket = "${var.project}-static-web-${local.account_id}"
  tags   = { Purpose = "website", Name = "static-web" }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "static_web" {
  bucket = aws_s3_bucket.static_web.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" }
  }
}

resource "aws_s3_bucket_ownership_controls" "static_web" {
  bucket = aws_s3_bucket.static_web.id
  rule { object_ownership = "BucketOwnerPreferred" }
}

resource "aws_s3_bucket_acl" "static_web" {
  depends_on = [aws_s3_bucket_ownership_controls.static_web]
  bucket     = aws_s3_bucket.static_web.id
  acl        = "public-read" # INSECURE: grants public read via ACL
}
# INSECURE: no public_access_block

# 7 — analytics  ✗ encryption ────────────────────────────────────────────────

resource "aws_s3_bucket" "analytics" {
  bucket = "${var.project}-analytics-${local.account_id}"
  tags   = { Purpose = "analytics", Name = "analytics" }
}

resource "aws_s3_bucket_public_access_block" "analytics" {
  bucket                  = aws_s3_bucket.analytics.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}
# INSECURE: no encryption

# 8 — archive  (secure) ──────────────────────────────────────────────────────

resource "aws_s3_bucket" "archive" {
  bucket = "${var.project}-archive-${local.account_id}"
  tags   = { Purpose = "archive", Name = "archive" }
}

resource "aws_s3_bucket_public_access_block" "archive" {
  bucket                  = aws_s3_bucket.archive.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "archive" {
  bucket = aws_s3_bucket.archive.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" }
  }
}
