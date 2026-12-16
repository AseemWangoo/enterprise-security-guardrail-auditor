# Secure Terraform fixture. Every MVP rule should pass.

resource "aws_s3_bucket" "app" {
  bucket = "corp-app-private"
  tags = {
    Owner       = "platform"
    Environment = "prod"
  }
}

resource "aws_s3_bucket_public_access_block" "app" {
  bucket                  = aws_s3_bucket.app.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "app" {
  bucket = aws_s3_bucket.app.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = "arn:aws:kms:us-east-1:123456789012:key/demo"
    }
  }
}

resource "aws_s3_bucket_versioning" "app" {
  bucket = aws_s3_bucket.app.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket" "logs" {
  bucket = "corp-access-logs"
  tags = {
    Owner       = "platform"
    Environment = "prod"
  }
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_versioning" "logs" {
  bucket = aws_s3_bucket.logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_logging" "app" {
  bucket        = aws_s3_bucket.app.id
  target_bucket = aws_s3_bucket.logs.id
  target_prefix = "app/"
}

resource "aws_security_group" "bastion" {
  name        = "bastion-locked"
  description = "SSH only from corporate CIDR"
  ingress {
    description = "SSH from corp"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.8.0.0/16"]
  }
  tags = {
    Owner       = "platform"
    Environment = "prod"
  }
}

resource "aws_db_instance" "app" {
  identifier                   = "app-db"
  engine                       = "postgres"
  instance_class               = "db.t3.micro"
  allocated_storage            = 20
  username                     = "admin"
  manage_master_user_password  = true
  publicly_accessible          = false
  storage_encrypted            = true
  skip_final_snapshot          = true
  tags = {
    Owner       = "platform"
    Environment = "prod"
  }
}

resource "aws_ebs_volume" "data" {
  availability_zone = "us-east-1a"
  size              = 40
  encrypted         = true
  tags = {
    Owner       = "platform"
    Environment = "prod"
  }
}

resource "aws_iam_policy" "readonly" {
  name = "s3-read"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject"]
      Resource = ["arn:aws:s3:::corp-app-private/*"]
    }]
  })
}

resource "aws_cloudtrail" "audit" {
  name                  = "org-trail"
  s3_bucket_name        = aws_s3_bucket.logs.id
  is_multi_region_trail = true
  enable_logging        = true
  enable_log_file_validation = true
}
