/* header comment */
resource "aws_iam_policy" "admin" {
  name = "heredoc" # trailing comment
  policy = <<POLICY
{
  "Version": "2012-10-17",
  "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
}
POLICY
}

// slash comment
resource "aws_s3_bucket" "b" {
  acl = "public-read" /* inline */
}
