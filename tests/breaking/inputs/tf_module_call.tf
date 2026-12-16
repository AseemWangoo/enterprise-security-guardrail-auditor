module "bucket" {
  source = "./modules/bucket"
  acl    = "public-read"
}

module "sg" {
  source      = "terraform-aws-modules/security-group/aws"
  cidr_blocks = ["0.0.0.0/0"]
  ssh_port    = 22
}
