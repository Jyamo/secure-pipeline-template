# FINDING (Checkov): SSH open to the whole internet (CKV_AWS_24).
resource "aws_security_group" "demo" {
  name        = "demo-sg"
  description = "Demo security group"

  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
