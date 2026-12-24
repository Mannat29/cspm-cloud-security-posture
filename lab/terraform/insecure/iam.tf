# ──────────────────────────────────────────────────────────────────────────────
# IAM Users — 6 misconfigurations across 5 users
# IAM Roles — 3 misconfigurations across 5 roles
#
#  User             | admin | mfa_disabled | Fails
#  ---------------- | ----- | ------------ | -----
#  dev-bob          |   ✗   |      ✗       |   2
#  ops-alice        |   ✗   |      ✗       |   2
#  contractor-eve   |   ✗   |              |   1
#  analyst-carol    |       |      ✗       |   1
#  svc-deploy       |       |              |   0
#
#  Role             | wildcard_principal | Fails
#  ---------------- | ------------------ | -----
#  lambda-exec      |         ✗          |   1
#  cross-account    |         ✗          |   1
#  ec2-admin        |         ✗          |   1
#  api-gateway      |                    |   0
#  readonly         |                    |   0
#
# NOTE: MFA device enrollment requires AWS Console action after deploy.
#       Users without an MFA device will trigger iam-user-mfa-disabled.
#       The MFA enforcement policy below blocks API calls without MFA
#       but does not create the device itself.
# ──────────────────────────────────────────────────────────────────────────────

# ── Users ────────────────────────────────────────────────────────────────────

# 1 — dev-bob  ✗ admin_policy  ✗ mfa_disabled
resource "aws_iam_user" "dev_bob" {
  name = "${var.project}-dev-bob"
  tags = { Team = "engineering" }
}

resource "aws_iam_user_policy_attachment" "dev_bob_admin" {
  user       = aws_iam_user.dev_bob.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess" # INSECURE
}
# INSECURE: no MFA enforcement policy

# 2 — ops-alice  ✗ admin_policy  ✗ mfa_disabled
resource "aws_iam_user" "ops_alice" {
  name = "${var.project}-ops-alice"
  tags = { Team = "operations" }
}

resource "aws_iam_user_policy_attachment" "ops_alice_admin" {
  user       = aws_iam_user.ops_alice.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess" # INSECURE
}
# INSECURE: no MFA enforcement policy

# 3 — contractor-eve  ✗ admin_policy
resource "aws_iam_user" "contractor_eve" {
  name = "${var.project}-contractor-eve"
  tags = { Type = "external" }
}

resource "aws_iam_user_policy_attachment" "contractor_eve_admin" {
  user       = aws_iam_user.contractor_eve.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess" # INSECURE
}

# 4 — analyst-carol  ✗ mfa_disabled
resource "aws_iam_user" "analyst_carol" {
  name = "${var.project}-analyst-carol"
  tags = { Team = "analytics" }
}

resource "aws_iam_user_policy_attachment" "analyst_carol_readonly" {
  user       = aws_iam_user.analyst_carol.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}
# INSECURE: no MFA enforcement policy

# 5 — svc-deploy  (secure)
resource "aws_iam_user" "svc_deploy" {
  name = "${var.project}-svc-deploy"
  tags = { Type = "service" }
}

resource "aws_iam_user_policy_attachment" "svc_deploy_ecr" {
  user       = aws_iam_user.svc_deploy.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryPowerUser"
}

# ── Roles ────────────────────────────────────────────────────────────────────

# 1 — lambda-exec  ✗ wildcard principal
resource "aws_iam_role" "lambda_exec" {
  name = "${var.project}-lambda-exec"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "*" } # INSECURE: wildcard trust
      Action    = "sts:AssumeRole"
    }]
  })
  tags = { Service = "lambda" }
}

# 2 — cross-account  ✗ wildcard principal
resource "aws_iam_role" "cross_account" {
  name = "${var.project}-cross-account"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "*" } # INSECURE: wildcard trust
      Action    = "sts:AssumeRole"
    }]
  })
  tags = { Purpose = "cross-account" }
}

# 3 — ec2-admin  ✗ wildcard principal
resource "aws_iam_role" "ec2_admin" {
  name = "${var.project}-ec2-admin"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "*" } # INSECURE: wildcard trust
      Action    = "sts:AssumeRole"
    }]
  })
  tags = { Service = "ec2" }
}

# 4 — api-gateway  (secure)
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

# 5 — readonly  (secure)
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
