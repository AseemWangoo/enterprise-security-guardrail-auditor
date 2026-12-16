resource "aws_db_instance" "db" {
  password = base64decode("U3VwZXJTZWNyZXQxMjMh")
}

resource "aws_instance" "i" {
  user_data = <<-EOF
    #!/bin/bash
    export DB_PASSWORD=SuperSecret123!
  EOF
}
