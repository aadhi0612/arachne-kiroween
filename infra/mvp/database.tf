# Aurora Serverless v2 PostgreSQL with scale-to-zero (min 0 ACU + auto-pause).
# It only pauses with ZERO connections: a running worker (2s poll) or API connection pool keeps it at >= 0.5 ACU.
data "aws_rds_engine_version" "pg" {
  engine  = "aurora-postgresql"
  version = var.db_engine_major
  latest  = true
}

resource "aws_db_subnet_group" "this" {
  name       = "${local.p}-db"
  subnet_ids = aws_subnet.private[*].id
}

resource "aws_rds_cluster" "pg" {
  cluster_identifier          = "${local.p}-pg"
  engine                      = "aurora-postgresql"
  engine_mode                 = "provisioned"
  engine_version              = data.aws_rds_engine_version.pg.version
  database_name               = "remediation"
  master_username             = "rem_admin"
  manage_master_user_password = true # RDS-managed secret; master password never enters TF state
  db_subnet_group_name        = aws_db_subnet_group.this.name
  vpc_security_group_ids      = [aws_security_group.db.id]
  storage_encrypted           = true
  enable_http_endpoint        = true # RDS Data API: lets the operator create rem_owner/rem_app without a bastion
  backup_retention_period     = 7
  deletion_protection         = true
  skip_final_snapshot         = false
  final_snapshot_identifier   = "${local.p}-pg-final"

  lifecycle { ignore_changes = [engine_version] } # latest-minor lookup must not trigger surprise upgrades

  serverlessv2_scaling_configuration {
    min_capacity             = var.db_min_acu
    max_capacity             = var.db_max_acu
    seconds_until_auto_pause = var.db_min_acu == 0 ? var.db_auto_pause_seconds : null
  }
}

resource "aws_rds_cluster_instance" "writer" {
  identifier           = "${local.p}-pg-1"
  cluster_identifier   = aws_rds_cluster.pg.id
  instance_class       = "db.serverless"
  engine               = aws_rds_cluster.pg.engine
  engine_version       = aws_rds_cluster.pg.engine_version
  db_subnet_group_name = aws_db_subnet_group.this.name
  publicly_accessible  = false
  lifecycle { ignore_changes = [engine_version] }
}
