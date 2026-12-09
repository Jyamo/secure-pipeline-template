# FIX (was SSH open to 0.0.0.0/0): SSH only from a named admin network, supplied by the caller.
variable "admin_cidr" {
  description = "Network allowed to reach SSH, for example your VPN range"
  type        = string

  validation {
    condition     = var.admin_cidr != "0.0.0.0/0"
    error_message = "admin_cidr must not be the whole internet."
  }
}

resource "aws_security_group" "demo" {
  name        = "demo-sg"
  description = "Demo security group"

  ingress {
    description = "SSH from the admin network only"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }
}
