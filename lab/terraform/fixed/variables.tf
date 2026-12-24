variable "region" {
  description = "AWS region"
  type        = string
  default     = "us-east-1"
}

variable "project" {
  description = "Project name prefix"
  type        = string
  default     = "cspm-lab"
}

variable "db_password" {
  description = "Master password for RDS instances"
  type        = string
  sensitive   = true
  default     = "Ch4ng3M3N0w!"
}

variable "vpn_cidr" {
  description = "Corporate VPN CIDR for restricted access"
  type        = string
  default     = "10.10.0.0/16"
}
