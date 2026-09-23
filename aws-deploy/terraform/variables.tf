variable "workshop_name" {
  description = "Short identifier for this workshop run — used in all resource names and tags"
  type        = string
  default     = "asi04-lab"

  validation {
    condition     = can(regex("^[a-z0-9-]{3,32}$", var.workshop_name))
    error_message = "workshop_name must be 3-32 lowercase alphanumeric characters or hyphens."
  }
}

variable "participant_count" {
  description = "Number of isolated EC2 instances to provision (one per participant)"
  type        = number
  default     = 1

  validation {
    condition     = var.participant_count >= 1 && var.participant_count <= 200
    error_message = "participant_count must be between 1 and 200."
  }
}

variable "ami_id" {
  description = "Golden AMI ID built by Packer (run: cd aws-deploy/packer && packer build asi04-lab.pkr.hcl)"
  type        = string
}

variable "instance_type" {
  description = "EC2 instance type. t3.xlarge (4vCPU/16GB) is the minimum for all containers + LLM"
  type        = string
  default     = "t3.xlarge"
}

variable "aws_region" {
  description = "AWS region to deploy into"
  type        = string
  default     = "us-east-1"
}

variable "alert_email" {
  description = "Email address for budget alerts and lifecycle notifications"
  type        = string
}

variable "budget_alert_usd" {
  description = "Monthly spend threshold (USD) — triggers a budget alert at 80% and 100%"
  type        = number
  default     = 200
}

variable "auto_teardown_hours" {
  description = "Hours after Terraform apply before the auto-teardown Lambda terminates all instances (safety net, min 2)"
  type        = number
  default     = 10

  validation {
    condition     = var.auto_teardown_hours >= 2
    error_message = "auto_teardown_hours must be at least 2 to allow workshop time."
  }
}
