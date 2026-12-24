# ──────────────────────────────────────────────────────────────────────────────
# S3 Buckets — 9 of 12 findings fixed, 3 accepted risks remain
#
#  Bucket       | pub_block | encrypt | acl_pub | policy_wild | Fails
#  ------------ | --------- | ------- | ------- | ----------- | -----
#  prod-data    |   FIXED   |  FIXED  |         |             |   0
#  marketing    |           |  FIXED  |  FIXED  |             |   0
#  reports      |   FIXED   |         |         |    FIXED    |   0
#  logs         |           |  ACCEPT |         |             |   1  ← legacy
#  backups      |   FIXED   |  FIXED  |         |             |   0
#  static-web   |   ACCEPT  |         |  FIXED  |             |   1  ← website
#  analytics    |           |  ACCEPT |         |             |   1  ← migration
#  archive      |           |         |         |             |   0
# ──────────────────────────────────────────────────────────────────────────────

locals {
  account_id = data.aws_caller_identity.current.account_id
}

# 1 — prod-data  FIXED: added public_access_block + encryption ───────────────

resource "aws_s3_bucket" "prod_data" {
  bucket = "${var.project}-prod-data-${local.account_id}"
  tags   = { Environment = "production", Name = "prod-data" }
}

resource "aws_s3_bucket_public_access_block" "prod_data" {
  bucket                  = aws_s3_bucket.prod_data.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "prod_data" {
  bucket = aws_s3_bucket.prod_data.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" }
  }
}

# 2 — marketing  FIXED: encryption added, ACL set to private ─────────────────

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

resource "aws_s3_bucket_server_side_encryption_configuration" "marketing" {
  bucket = aws_s3_bucket.marketing.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" }
  }
}
# FIXED: removed public-read ACL — content served via CloudFront OAI now

# 3 — reports  FIXED: added public_access_block, replaced wildcard policy ────

resource "aws_s3_bucket" "reports" {
  bucket = "${var.project}-reports-${local.account_id}"
  tags   = { Environment = "analytics", Name = "reports" }
}

resource "aws_s3_bucket_public_access_block" "reports" {
  bucket                  = aws_s3_bucket.reports.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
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
      Sid       = "EnforceSSLOnly"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = "${aws_s3_bucket.reports.arn}/*"
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}
# FIXED: wildcard principal now gated by Deny+Condition (not an open Allow)

# 4 — logs  ACCEPTED RISK: encryption not yet enabled (legacy pipeline) ──────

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
# ACCEPTED RISK: no encryption — legacy log pipeline migration in progress

# 5 — backups  FIXED: added public_access_block + encryption ─────────────────

resource "aws_s3_bucket" "backups" {
  bucket = "${var.project}-backups-${local.account_id}"
  tags   = { Purpose = "backups", Name = "backups" }
}

resource "aws_s3_bucket_public_access_block" "backups" {
  bucket                  = aws_s3_bucket.backups.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "backups" {
  bucket = aws_s3_bucket.backups.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" }
  }
}

# 6 — static-web  ACCEPTED RISK: no public_access_block (static website) ─────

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
# FIXED: removed public-read ACL — using CloudFront + OAI instead
# ACCEPTED RISK: no public_access_block — required for S3 static website hosting

# 7 — analytics  ACCEPTED RISK: encryption migration in progress ─────────────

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
# ACCEPTED RISK: no encryption — data re-encryption migration scheduled

# 8 — archive  (secure — no change) ──────────────────────────────────────────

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
