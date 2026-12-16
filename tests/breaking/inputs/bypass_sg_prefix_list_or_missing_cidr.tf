resource "aws_security_group" "sg" {
  ingress {
    from_port       = 22
    to_port         = 22
    protocol        = "tcp"
    prefix_list_ids = ["pl-00000000"]
  }
}
