resource "aws_s3_bucket" "counted" {
  count = 2
  acl   = "public-read"
}

resource "aws_security_group" "each" {
  for_each = toset(["a", "b"])
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
