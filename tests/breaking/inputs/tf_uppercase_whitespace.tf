resource "aws_s3_bucket" "b" {
  acl = "Public-Read"
}

resource "aws_security_group" "sg" {
  ingress {
    from_port   = "22"
    to_port     = "22"
    protocol    = "TCP"
    cidr_blocks = [" 0.0.0.0/0 "]
  }
}

resource "aws_db_instance" "db" {
  publicly_accessible = "TRUE"
  storage_encrypted   = "FALSE"
}
