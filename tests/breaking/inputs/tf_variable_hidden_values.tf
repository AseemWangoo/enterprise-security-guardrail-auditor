variable "world" {
  default = "0.0.0.0/0"
}

resource "aws_security_group" "sg" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.world]
  }
}

resource "aws_s3_bucket" "b" {
  acl = "${var.acl}"
}

resource "aws_db_instance" "db" {
  publicly_accessible = var.public
  storage_encrypted   = var.enc
}
