# ──────────────────────────────────────────────────────────────────────────────
# RDS Instances — 3 of 4 findings fixed, 1 accepted risk remains
#
#  Instance    | public | unencrypted | Fails
#  ----------- | ------ | ----------- | -----
#  prod        | FIXED  |    FIXED    |   0
#  staging     | FIXED  |             |   0
#  analytics   |        |   ACCEPT    |   1  ← re-encryption planned
#  dev         |        |             |   0
#  reporting   |        |             |   0
# ──────────────────────────────────────────────────────────────────────────────

resource "aws_db_subnet_group" "main" {
  name       = "${var.project}-db-subnet"
  subnet_ids = [aws_subnet.private_a.id, aws_subnet.private_b.id]
  tags       = { Name = "${var.project}-db-subnet" }
}

# 1 — prod  FIXED: private + encrypted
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
  publicly_accessible    = false # FIXED
  storage_encrypted      = true  # FIXED
  skip_final_snapshot    = true
  tags                   = { Environment = "production", Name = "${var.project}-prod" }
}

# 2 — staging  FIXED: private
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
  publicly_accessible    = false # FIXED
  storage_encrypted      = true
  skip_final_snapshot    = true
  tags                   = { Environment = "staging", Name = "${var.project}-staging" }
}

# 3 — analytics  ACCEPTED RISK: unencrypted (re-encryption migration planned)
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
  storage_encrypted      = false # ACCEPTED RISK: re-encryption migration planned
  skip_final_snapshot    = true
  tags                   = { Purpose = "analytics", Name = "${var.project}-analytics" }
}

# 4 — dev  (secure — no change)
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

# 5 — reporting  (secure — no change)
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
