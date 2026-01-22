terraform {
  required_version = ">= 1.0.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

# Get latest Ubuntu 22.04 AMI
data "aws_ami" "ubuntu" {
  most_recent = true
  owners      = ["099720109477"] # Canonical

  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd/ubuntu-jammy-22.04-amd64-server-*"]
  }

  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }
}

# Security Group
resource "aws_security_group" "sast_scanner" {
  name        = "sast-scanner-sg"
  description = "Security group for SAST scanner instance"

  # SSH access (restricted)
  ingress {
    description = "SSH access"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.allowed_ssh_cidr]
  }

  # All outbound traffic (for cloning repos and uploading to Cortex)
  egress {
    description = "All outbound traffic"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "sast-scanner-sg"
  }
}

# EC2 Instance
resource "aws_instance" "sast_scanner" {
  ami                    = data.aws_ami.ubuntu.id
  instance_type          = var.instance_type
  key_name               = var.key_name
  vpc_security_group_ids = [aws_security_group.sast_scanner.id]

  # User data for initial system setup
  user_data = <<-EOF
              #!/bin/bash
              set -e

              # Log all output
              exec > >(tee /var/log/user-data.log) 2>&1

              echo "Starting SAST Scanner setup..."

              # Update system packages
              apt-get update
              apt-get upgrade -y

              # Install Python 3, pip, and Git
              apt-get install -y python3 python3-pip python3-venv git

              # Create application directory with proper permissions
              mkdir -p /opt/sast-scanner
              chown -R ubuntu:ubuntu /opt/sast-scanner

              echo "System setup complete. Waiting for application files..."
              EOF

  tags = {
    Name = "sast-scanner"
  }
}

# Null resource for provisioning files after instance is ready
resource "null_resource" "provision_app" {
  depends_on = [aws_instance.sast_scanner]

  # Re-provision if any source files change
  triggers = {
    instance_id      = aws_instance.sast_scanner.id
    requirements     = filemd5("${path.module}/../requirements.txt")
    generate_sarif   = filemd5("${path.module}/../src/generate_sarif.py")
    upload_findings  = filemd5("${path.module}/../src/upload_findings.py")
    run_scan         = filemd5("${path.module}/../run_scan.sh")
  }

  connection {
    type        = "ssh"
    user        = "ubuntu"
    private_key = file(var.private_key_path)
    host        = aws_instance.sast_scanner.public_ip
    timeout     = "5m"
  }

  # Wait for instance to be ready
  provisioner "remote-exec" {
    inline = [
      "echo 'Waiting for cloud-init to complete...'",
      "cloud-init status --wait",
      "echo 'Cloud-init complete.'"
    ]
  }

  # Create directory structure
  provisioner "remote-exec" {
    inline = [
      "mkdir -p /opt/sast-scanner/src",
      "mkdir -p /opt/sast-scanner/tests"
    ]
  }

  # Copy requirements.txt
  provisioner "file" {
    source      = "${path.module}/../requirements.txt"
    destination = "/opt/sast-scanner/requirements.txt"
  }

  # Copy source files
  provisioner "file" {
    source      = "${path.module}/../src/generate_sarif.py"
    destination = "/opt/sast-scanner/src/generate_sarif.py"
  }

  provisioner "file" {
    source      = "${path.module}/../src/upload_findings.py"
    destination = "/opt/sast-scanner/src/upload_findings.py"
  }

  # Copy orchestration script
  provisioner "file" {
    source      = "${path.module}/../run_scan.sh"
    destination = "/opt/sast-scanner/run_scan.sh"
  }

  # Set up the application
  provisioner "remote-exec" {
    inline = [
      "cd /opt/sast-scanner",
      "python3 -m venv venv",
      ". venv/bin/activate",
      "pip install --upgrade pip",
      "pip install -r requirements.txt",
      "chmod +x run_scan.sh",
      "echo 'Application setup complete!'"
    ]
  }

  # Configure environment variables for Cortex Cloud (if provided)
  provisioner "remote-exec" {
    inline = [
      "echo '' >> /home/ubuntu/.bashrc",
      "echo '# SAST Scanner Configuration' >> /home/ubuntu/.bashrc",
      "echo 'export PATH=\"/opt/sast-scanner/venv/bin:$PATH\"' >> /home/ubuntu/.bashrc",
      "echo 'alias sast-scan=\"cd /opt/sast-scanner && ./run_scan.sh\"' >> /home/ubuntu/.bashrc",
      var.cortex_api_url != "" ? "echo 'export CORTEX_API_URL=\"${var.cortex_api_url}\"' >> /home/ubuntu/.bashrc" : "echo '# CORTEX_API_URL not configured'",
      var.cortex_api_key_id != "" ? "echo 'export CORTEX_API_KEY_ID=\"${var.cortex_api_key_id}\"' >> /home/ubuntu/.bashrc" : "echo '# CORTEX_API_KEY_ID not configured'",
      var.cortex_api_key != "" ? "echo 'export CORTEX_API_KEY=\"${var.cortex_api_key}\"' >> /home/ubuntu/.bashrc" : "echo '# CORTEX_API_KEY not configured'",
      var.cortex_repository_id != "" ? "echo 'export CORTEX_REPOSITORY_ID=\"${var.cortex_repository_id}\"' >> /home/ubuntu/.bashrc" : "echo '# CORTEX_REPOSITORY_ID not configured'",
      var.cortex_branch != "" ? "echo 'export CORTEX_BRANCH=\"${var.cortex_branch}\"' >> /home/ubuntu/.bashrc" : "echo '# CORTEX_BRANCH not configured'",
      "echo 'Environment configuration complete!'"
    ]
  }
}

# Outputs
output "instance_public_ip" {
  description = "Public IP address of the SAST scanner instance"
  value       = aws_instance.sast_scanner.public_ip
}

output "instance_id" {
  description = "Instance ID of the SAST scanner"
  value       = aws_instance.sast_scanner.id
}

output "ssh_command" {
  description = "SSH command to connect to the instance"
  value       = "ssh -i ${var.private_key_path} ubuntu@${aws_instance.sast_scanner.public_ip}"
}

output "scan_command" {
  description = "Command to run a scan after SSH'ing into the instance"
  value       = "cd /opt/sast-scanner && ./run_scan.sh <repository-url>"
}

output "app_directory" {
  description = "Application installation directory on the EC2 instance"
  value       = "/opt/sast-scanner"
}

output "cortex_configured" {
  description = "Whether Cortex Cloud credentials were configured"
  value       = var.cortex_api_url != "" && var.cortex_api_key_id != "" && var.cortex_api_key != "" && var.cortex_repository_id != ""
}
