# Intentionally insecure Terraform fixture for the Guardrail Auditor demo.
# DO NOT apply this configuration.

resource "aws_s3_bucket" "public_logs" {
  bucket = "corp-public-logs-demo"
  acl    = "public-read"
  tags = {
    Name = "public-logs"
  }
}

resource "aws_s3_bucket_public_access_block" "public_logs" {
  bucket                  = aws_s3_bucket.public_logs.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket" "data" {
  bucket = "corp-data-demo"
  tags = {
    Name = "data"
  }
}

resource "aws_security_group" "bastion" {
  name        = "bastion-open"
  description = "Intentionally open SSH / RDP / MySQL"
  ingress {
    description = "SSH from the world"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    description = "RDP from the world"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    description = "MySQL from the world"
    from_port   = 3306
    to_port     = 3306
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
  tags = {
    Name = "bastion"
  }
}

resource "aws_db_instance" "app" {
  identifier           = "app-db"
  engine               = "postgres"
  instance_class       = "db.t3.micro"
  allocated_storage    = 20
  username             = "admin"
  password             = "HardcodedPassword123!"
  publicly_accessible  = true
  storage_encrypted    = false
  skip_final_snapshot  = true
  tags = {
    Name = "app-db"
  }
}

resource "aws_ebs_volume" "data" {
  availability_zone = "us-east-1a"
  size              = 40
  encrypted         = false
  tags = {
    Name = "data"
  }
}

resource "aws_iam_policy" "admin" {
  name = "god-mode"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

resource "aws_cloudtrail" "audit" {
  name           = "single-region"
  s3_bucket_name = aws_s3_bucket.data.id
  enable_logging = false
}
