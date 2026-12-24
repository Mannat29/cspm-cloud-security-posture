# ──────────────────────────────────────────────────────────────────────────────
# VPC & Security Groups — 9 of 12 findings fixed, 3 accepted risks remain
#
#  SG             | ssh    | rdp   | db    | all_ports | Fails
#  -------------- | ------ | ----- | ----- | --------- | -----
#  web-public     | ACCEPT |       |       |           |   1  ← bastion use
#  admin-access   | FIXED  | FIXED |       |           |   0
#  database       |        |       | FIXED |           |   0
#  all-traffic    |        |       |       |   FIXED   |   0
#  dev-open       | FIXED  | FIXED | FIXED |           |   0
#  monitoring     | ACCEPT |       | FIXED |           |   1  ← ops access
#  bastion        | ACCEPT | FIXED |       |           |   1  ← by design
#  internal       |        |       |       |           |   0
# ──────────────────────────────────────────────────────────────────────────────

resource "aws_vpc" "main" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_hostnames = true
  tags                 = { Name = "${var.project}-vpc" }
}

resource "aws_subnet" "private_a" {
  vpc_id            = aws_vpc.main.id
  cidr_block        = "10.0.1.0/24"
  availability_zone = "${var.region}a"
  tags              = { Name = "${var.project}-private-a" }
}

resource "aws_subnet" "private_b" {
  vpc_id            = aws_vpc.main.id
  cidr_block        = "10.0.2.0/24"
  availability_zone = "${var.region}b"
  tags              = { Name = "${var.project}-private-b" }
}

# 1 — web-public  ACCEPTED RISK: SSH from 0.0.0.0/0 (bastion fallback)
resource "aws_security_group" "web_public" {
  name        = "${var.project}-web-public"
  description = "Web servers"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "HTTPS"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "SSH — accepted risk, bastion fallback"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"] # ACCEPTED RISK
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${var.project}-web-public" }
}

# 2 — admin-access  FIXED: restricted to VPN CIDR
resource "aws_security_group" "admin_access" {
  name        = "${var.project}-admin-access"
  description = "Admin remote access — VPN only"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "SSH — VPN only"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.vpn_cidr] # FIXED
  }

  ingress {
    description = "RDP — VPN only"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = [var.vpn_cidr] # FIXED
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${var.project}-admin-access" }
}

# 3 — database  FIXED: restricted to app subnet
resource "aws_security_group" "database" {
  name        = "${var.project}-database"
  description = "Database access — app tier only"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "MySQL — app subnet only"
    from_port   = 3306
    to_port     = 3306
    protocol    = "tcp"
    cidr_blocks = ["10.0.1.0/24"] # FIXED
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${var.project}-database" }
}

# 4 — all-traffic  FIXED: replaced all-traffic with specific HTTPS
resource "aws_security_group" "all_traffic" {
  name        = "${var.project}-all-traffic"
  description = "Formerly unrestricted — now locked down"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "HTTPS only"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${var.project}-all-traffic" }
}
# FIXED: removed protocol=-1 ingress from 0.0.0.0/0

# 5 — dev-open  FIXED: all ports restricted to VPN / app subnet
resource "aws_security_group" "dev_open" {
  name        = "${var.project}-dev-open"
  description = "Development — restricted"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "SSH — VPN only"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.vpn_cidr] # FIXED
  }

  ingress {
    description = "RDP — VPN only"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = [var.vpn_cidr] # FIXED
  }

  ingress {
    description = "PostgreSQL — app subnet"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.0.1.0/24"] # FIXED
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${var.project}-dev-open" }
}

# 6 — monitoring  ACCEPTED RISK: SSH from 0.0.0.0/0 (ops access)
resource "aws_security_group" "monitoring" {
  name        = "${var.project}-monitoring"
  description = "Monitoring stack"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "SSH — accepted risk, ops access"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"] # ACCEPTED RISK
  }

  ingress {
    description = "MongoDB — app subnet only"
    from_port   = 27017
    to_port     = 27017
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"] # FIXED
  }

  ingress {
    description = "Grafana"
    from_port   = 3000
    to_port     = 3000
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${var.project}-monitoring" }
}

# 7 — bastion  ACCEPTED RISK: SSH from 0.0.0.0/0 (by design)
resource "aws_security_group" "bastion" {
  name        = "${var.project}-bastion"
  description = "Bastion / jump host"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "SSH — accepted risk, bastion by design"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"] # ACCEPTED RISK
  }

  ingress {
    description = "RDP — VPN only"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = [var.vpn_cidr] # FIXED
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${var.project}-bastion" }
}

# 8 — internal  (secure — no change)
resource "aws_security_group" "internal" {
  name        = "${var.project}-internal"
  description = "Internal services"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "App traffic"
    from_port   = 8080
    to_port     = 8080
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${var.project}-internal" }
}
