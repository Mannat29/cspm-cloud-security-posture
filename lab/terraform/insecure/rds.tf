# ──────────────────────────────────────────────────────────────────────────────
# RDS Instances — 4 misconfigurations across 5 instances
#
#  Instance    | public | unencrypted | Fails
#  ----------- | ------ | ----------- | -----
#  prod        |   ✗    |      ✗      |   2
#  staging     |   ✗    |             |   1
#  analytics   |        |      ✗      |   1
#  dev         |        |             |   0
#  reporting   |        |             |   0
# ──────────────────────────────────────────────────────────────────────────────

resource "aws_db_subnet_group" "main" {
  name       = "${var.project}-db-subnet"
  subnet_ids = [aws_subnet.private_a.id, aws_subnet.private_b.id]
  tags       = { Name = "${var.project}-db-subnet" }
}

# 1 — prod  ✗ publicly_accessible  ✗ storage_unencrypted
resource "aws_db_instance" "prod" {
  identifier             = "${var.project}-prod"
  engine                 = "mysql"
  engine_version         = "8.0"
  instance_class         = "db.t3.micro"
  allocated_storage      = 20
  username               = "admin"
  password               = var.db_password
  db_subnet_group_name   = aws_db_subnet_group.main.name
  vpc_security_group_ids = [aws_security_group.database.id]
  publicly_accessible    = true  # INSECURE
  storage_encrypted      = false # INSECURE
  skip_final_snapshot    = true
  tags                   = { Environment = "production", Name = "${var.project}-prod" }
}

# 2 — staging  ✗ publicly_accessible
resource "aws_db_instance" "staging" {
  identifier             = "${var.project}-staging"
  engine                 = "postgres"
  engine_version         = "15"
  instance_class         = "db.t3.micro"
  allocated_storage      = 20
  username               = "admin"
  password               = var.db_password
  db_subnet_group_name   = aws_db_subnet_group.main.name
  vpc_security_group_ids = [aws_security_group.database.id]
  publicly_accessible    = true  # INSECURE
  storage_encrypted      = true
  skip_final_snapshot    = true
  tags                   = { Environment = "staging", Name = "${var.project}-staging" }
}

# 3 — analytics  ✗ storage_unencrypted
resource "aws_db_instance" "analytics" {
  identifier             = "${var.project}-analytics"
  engine                 = "mysql"
  engine_version         = "8.0"
  instance_class         = "db.t3.micro"
  allocated_storage      = 50
  username               = "admin"
  password               = var.db_password
  db_subnet_group_name   = aws_db_subnet_group.main.name
  vpc_security_group_ids = [aws_security_group.database.id]
  publicly_accessible    = false
  storage_encrypted      = false # INSECURE
  skip_final_snapshot    = true
  tags                   = { Purpose = "analytics", Name = "${var.project}-analytics" }
}

# 4 — dev  (secure)
resource "aws_db_instance" "dev" {
  identifier             = "${var.project}-dev"
  engine                 = "postgres"
  engine_version         = "15"
  instance_class         = "db.t3.micro"
  allocated_storage      = 10
  username               = "admin"
  password               = var.db_password
  db_subnet_group_name   = aws_db_subnet_group.main.name
  vpc_security_group_ids = [aws_security_group.internal.id]
  publicly_accessible    = false
  storage_encrypted      = true
  skip_final_snapshot    = true
  tags                   = { Environment = "development", Name = "${var.project}-dev" }
}

# 5 — reporting  (secure)
resource "aws_db_instance" "reporting" {
  identifier             = "${var.project}-reporting"
  engine                 = "mysql"
  engine_version         = "8.0"
  instance_class         = "db.t3.micro"
  allocated_storage      = 20
  username               = "admin"
  password               = var.db_password
  db_subnet_group_name   = aws_db_subnet_group.main.name
  vpc_security_group_ids = [aws_security_group.internal.id]
  publicly_accessible    = false
  storage_encrypted      = true
  skip_final_snapshot    = true
  tags                   = { Purpose = "reporting", Name = "${var.project}-reporting" }
}
