variable "aws_region" {
  description = "AWS region to deploy resources"
  type        = string
  default     = "us-east-1"
}

variable "instance_type" {
  description = "EC2 instance type"
  type        = string
  default     = "t2.micro"
}

variable "allowed_ssh_cidr" {
  description = "CIDR block allowed to SSH into the instance"
  type        = string
  default     = "0.0.0.0/0"
}

variable "key_name" {
  description = "Name of the SSH key pair for EC2 access (required for file provisioning)"
  type        = string
}

variable "private_key_path" {
  description = "Path to the private key file for SSH access (required for file provisioning)"
  type        = string
}

variable "cortex_api_url" {
  description = "Cortex Cloud API URL for the 3rd Party AppSec Collector"
  type        = string
  default     = ""
}

variable "cortex_api_key_id" {
  description = "Cortex Cloud API Key ID"
  type        = string
  default     = ""
  sensitive   = true
}

variable "cortex_api_key" {
  description = "Cortex Cloud API Key Secret"
  type        = string
  default     = ""
  sensitive   = true
}

variable "cortex_repository_id" {
  description = "Cortex Cloud Repository Asset ID"
  type        = string
  default     = ""
}

variable "cortex_branch" {
  description = "Repository branch name (optional)"
  type        = string
  default     = ""
}
