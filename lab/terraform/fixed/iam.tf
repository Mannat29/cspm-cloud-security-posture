# ──────────────────────────────────────────────────────────────────────────────
# IAM Users — 4 of 6 user findings fixed, 2 accepted risks remain
# IAM Roles — 2 of 3 role findings fixed, 1 accepted risk remains
#
#  User             | admin | mfa_disabled | Fails
#  ---------------- | ----- | ------------ | -----
#  dev-bob          | FIXED |    FIXED     |   0
#  ops-alice        | FIXED |    FIXED     |   0
#  contractor-eve   | ACCEPT|              |   1  ← pending review
#  analyst-carol    |       |    ACCEPT    |   1  ← pending enrollment
#  svc-deploy       |       |              |   0
#
#  Role             | wildcard_principal | Fails
#  ---------------- | ------------------ | -----
#  lambda-exec      |      ACCEPT        |   1  ← legacy integration
#  cross-account    |      FIXED         |   0
#  ec2-admin        |      FIXED         |   0
#  api-gateway      |                    |   0
#  readonly         |                    |   0
# ──────────────────────────────────────────────────────────────────────────────

# ── MFA enforcement policy ───────────────────────────────────────────────────

resource "aws_iam_policy" "enforce_mfa" {
  name        = "${var.project}-enforce-mfa"
  description = "Deny all actions except MFA setup when MFA is not present"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "DenyAllUnlessMFA"
      Effect = "Deny"
      NotAction = [
        "iam:CreateVirtualMFADevice",
        "iam:EnableMFADevice",
        "iam:GetUser",
        "iam:ListMFADevices",
        "iam:ResyncMFADevice",
        "sts:GetSessionToken",
      ]
      Resource  = "*"
      Condition = { BoolIfExists = { "aws:MultiFactorAuthPresent" = "false" } }
    }]
  })
}

# ── Users ────────────────────────────────────────────────────────────────────

# 1 — dev-bob  FIXED: least-privilege + MFA enforcement
resource "aws_iam_user" "dev_bob" {
  name = "${var.project}-dev-bob"
  tags = { Team = "engineering" }
}

resource "aws_iam_user_policy_attachment" "dev_bob_dev" {
  user       = aws_iam_user.dev_bob.name
  policy_arn = "arn:aws:iam::aws:policy/PowerUserAccess"
}
# FIXED: replaced AdministratorAccess with PowerUserAccess

resource "aws_iam_user_policy_attachment" "dev_bob_mfa" {
  user       = aws_iam_user.dev_bob.name
  policy_arn = aws_iam_policy.enforce_mfa.arn
}
# FIXED: MFA enforcement policy attached

# 2 — ops-alice  FIXED: least-privilege + MFA enforcement
resource "aws_iam_user" "ops_alice" {
  name = "${var.project}-ops-alice"
  tags = { Team = "operations" }
}

resource "aws_iam_user_policy_attachment" "ops_alice_ops" {
  user       = aws_iam_user.ops_alice.name
  policy_arn = "arn:aws:iam::aws:policy/job-function/SystemAdministrator"
}
# FIXED: replaced AdministratorAccess with SystemAdministrator

resource "aws_iam_user_policy_attachment" "ops_alice_mfa" {
  user       = aws_iam_user.ops_alice.name
  policy_arn = aws_iam_policy.enforce_mfa.arn
}
# FIXED: MFA enforcement policy attached

# 3 — contractor-eve  ACCEPTED RISK: admin pending access review
resource "aws_iam_user" "contractor_eve" {
  name = "${var.project}-contractor-eve"
  tags = { Type = "external" }
}

resource "aws_iam_user_policy_attachment" "contractor_eve_admin" {
  user       = aws_iam_user.contractor_eve.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
# ACCEPTED RISK: admin policy — access review ticket JIRA-4521 pending

resource "aws_iam_user_policy_attachment" "contractor_eve_mfa" {
  user       = aws_iam_user.contractor_eve.name
  policy_arn = aws_iam_policy.enforce_mfa.arn
}

# 4 — analyst-carol  ACCEPTED RISK: MFA enrollment pending
resource "aws_iam_user" "analyst_carol" {
  name = "${var.project}-analyst-carol"
  tags = { Team = "analytics" }
}

resource "aws_iam_user_policy_attachment" "analyst_carol_readonly" {
  user       = aws_iam_user.analyst_carol.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}
# ACCEPTED RISK: no MFA enforcement — user MFA enrollment scheduled

# 5 — svc-deploy  (secure — no change)
resource "aws_iam_user" "svc_deploy" {
  name = "${var.project}-svc-deploy"
  tags = { Type = "service" }
}

resource "aws_iam_user_policy_attachment" "svc_deploy_ecr" {
  user       = aws_iam_user.svc_deploy.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryPowerUser"
}

resource "aws_iam_user_policy_attachment" "svc_deploy_mfa" {
  user       = aws_iam_user.svc_deploy.name
  policy_arn = aws_iam_policy.enforce_mfa.arn
}

# ── Roles ────────────────────────────────────────────────────────────────────

# 1 — lambda-exec  ACCEPTED RISK: wildcard principal (legacy integration)
resource "aws_iam_role" "lambda_exec" {
  name = "${var.project}-lambda-exec"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "*" } # ACCEPTED RISK: legacy cross-account integration
      Action    = "sts:AssumeRole"
    }]
  })
  tags = { Service = "lambda" }
}

# 2 — cross-account  FIXED: explicit trusted account
resource "aws_iam_role" "cross_account" {
  name = "${var.project}-cross-account"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${local.account_id}:root" }
      Action    = "sts:AssumeRole"
      Condition = { Bool = { "aws:MultiFactorAuthPresent" = "true" } }
    }]
  })
  tags = { Purpose = "cross-account" }
}
# FIXED: restricted to own account + MFA required

# 3 — ec2-admin  FIXED: explicit EC2 service principal
resource "aws_iam_role" "ec2_admin" {
  name = "${var.project}-ec2-admin"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = { Service = "ec2" }
}
# FIXED: replaced wildcard with ec2.amazonaws.com service principal

# 4 — api-gateway  (secure — no change)
resource "aws_iam_role" "api_gateway" {
  name = "${var.project}-api-gateway"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "apigateway.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = { Service = "apigateway" }
}

# 5 — readonly  (secure — no change)
resource "aws_iam_role" "readonly" {
  name = "${var.project}-readonly"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${local.account_id}:root" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = { Purpose = "audit" }
}
