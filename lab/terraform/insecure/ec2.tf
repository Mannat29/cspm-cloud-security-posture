# ──────────────────────────────────────────────────────────────────────────────
# VPC & Security Groups — 12 misconfigurations across 8 groups
#
#  SG             | ssh | rdp | db  | all_ports | Fails
#  -------------- | --- | --- | --- | --------- | -----
#  web-public     |  ✗  |     |     |           |   1
#  admin-access   |  ✗  |  ✗  |     |           |   2
#  database       |     |     |  ✗  |           |   1
#  all-traffic    |     |     |     |     ✗     |   1
#  dev-open       |  ✗  |  ✗  |  ✗  |           |   3
#  monitoring     |  ✗  |     |  ✗  |           |   2
#  bastion        |  ✗  |  ✗  |     |           |   2
#  internal       |     |     |     |           |   0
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

# 1 — web-public  ✗ SSH open to 0.0.0.0/0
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
    description = "SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"] # INSECURE
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${var.project}-web-public" }
}

# 2 — admin-access  ✗ SSH open  ✗ RDP open
resource "aws_security_group" "admin_access" {
  name        = "${var.project}-admin-access"
  description = "Admin remote access"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"] # INSECURE
  }

  ingress {
    description = "RDP"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"] # INSECURE
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${var.project}-admin-access" }
}

# 3 — database  ✗ MySQL port open to 0.0.0.0/0
resource "aws_security_group" "database" {
  name        = "${var.project}-database"
  description = "Database access"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "MySQL"
    from_port   = 3306
    to_port     = 3306
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"] # INSECURE
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${var.project}-database" }
}

# 4 — all-traffic  ✗ all ports open to 0.0.0.0/0
resource "aws_security_group" "all_traffic" {
  name        = "${var.project}-all-traffic"
  description = "Unrestricted — legacy"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "All traffic"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"] # INSECURE
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${var.project}-all-traffic" }
}

# 5 — dev-open  ✗ SSH  ✗ RDP  ✗ PostgreSQL
resource "aws_security_group" "dev_open" {
  name        = "${var.project}-dev-open"
  description = "Development — overly permissive"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"] # INSECURE
  }

  ingress {
    description = "RDP"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"] # INSECURE
  }

  ingress {
    description = "PostgreSQL"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"] # INSECURE
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${var.project}-dev-open" }
}

# 6 — monitoring  ✗ SSH  ✗ MongoDB
resource "aws_security_group" "monitoring" {
  name        = "${var.project}-monitoring"
  description = "Monitoring stack"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"] # INSECURE
  }

  ingress {
    description = "MongoDB"
    from_port   = 27017
    to_port     = 27017
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"] # INSECURE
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

# 7 — bastion  ✗ SSH  ✗ RDP
resource "aws_security_group" "bastion" {
  name        = "${var.project}-bastion"
  description = "Bastion / jump host"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"] # INSECURE
  }

  ingress {
    description = "RDP"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"] # INSECURE
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${var.project}-bastion" }
}

# 8 — internal  (secure)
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
