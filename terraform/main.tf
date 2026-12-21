resource "aws_security_group" "assignment" {
  name        = "assignment-restricted-ssh"
  description = "Reusable SSH access restricted to the private network"

  ingress {
    description = "SSH only from the private network"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }

  egress {
    description = "Egress only to the private network"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
