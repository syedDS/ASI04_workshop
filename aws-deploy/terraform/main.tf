terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
  default_tags {
    tags = {
      Project   = "asi04-lab"
      Workshop  = var.workshop_name
      ManagedBy = "terraform"
    }
  }
}

# ── Data Sources ───────────────────────────────────────────────────────────────

data "aws_availability_zones" "available" {
  state = "available"
}

data "aws_caller_identity" "current" {}

# ── VPC ───────────────────────────────────────────────────────────────────────

resource "aws_vpc" "lab" {
  cidr_block           = "10.42.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = "${var.workshop_name}-vpc" }
}

# Private subnets — one per participant, no public IP assignment
resource "aws_subnet" "participant" {
  count      = var.participant_count
  vpc_id     = aws_vpc.lab.id
  cidr_block = cidrsubnet("10.42.0.0/16", 8, count.index + 1)
  availability_zone = data.aws_availability_zones.available.names[
    count.index % length(data.aws_availability_zones.available.names)
  ]
  map_public_ip_on_launch = false
  tags = {
    Name          = "${var.workshop_name}-participant-${count.index + 1}"
    ParticipantId = tostring(count.index + 1)
  }
}

# ── VPC Interface Endpoints for SSM (no NAT gateway needed) ──────────────────
# These allow SSM Session Manager to reach instances with NO inbound internet.

resource "aws_vpc_endpoint" "ssm" {
  vpc_id              = aws_vpc.lab.id
  service_name        = "com.amazonaws.${var.aws_region}.ssm"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = aws_subnet.participant[*].id
  security_group_ids  = [aws_security_group.endpoints.id]
  private_dns_enabled = true
  tags                = { Name = "${var.workshop_name}-ssm" }
}

resource "aws_vpc_endpoint" "ssmmessages" {
  vpc_id              = aws_vpc.lab.id
  service_name        = "com.amazonaws.${var.aws_region}.ssmmessages"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = aws_subnet.participant[*].id
  security_group_ids  = [aws_security_group.endpoints.id]
  private_dns_enabled = true
  tags                = { Name = "${var.workshop_name}-ssmmessages" }
}

resource "aws_vpc_endpoint" "ec2messages" {
  vpc_id              = aws_vpc.lab.id
  service_name        = "com.amazonaws.${var.aws_region}.ec2messages"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = aws_subnet.participant[*].id
  security_group_ids  = [aws_security_group.endpoints.id]
  private_dns_enabled = true
  tags                = { Name = "${var.workshop_name}-ec2messages" }
}

# ── Security Groups ───────────────────────────────────────────────────────────

# Per-participant SG: NO inbound rules — SSM port-forward only
resource "aws_security_group" "participant" {
  count       = var.participant_count
  vpc_id      = aws_vpc.lab.id
  name        = "${var.workshop_name}-p${count.index + 1}"
  description = "Participant ${count.index + 1} — no public inbound ports; SSM port-forward only"

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
    description = "All outbound (SSM traffic stays intra-VPC via endpoints)"
  }

  tags = { Name = "${var.workshop_name}-participant-${count.index + 1}" }
}

# SG for VPC interface endpoints — accepts HTTPS only from participant instances
resource "aws_security_group" "endpoints" {
  vpc_id      = aws_vpc.lab.id
  name        = "${var.workshop_name}-endpoints"
  description = "SSM VPC endpoint — inbound HTTPS from participant SGs only"

  ingress {
    from_port       = 443
    to_port         = 443
    protocol        = "tcp"
    security_groups = aws_security_group.participant[*].id
    description     = "SSM endpoint HTTPS from participant instances"
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${var.workshop_name}-endpoints" }
}

# ── EC2 Instances (one per participant) ───────────────────────────────────────

resource "aws_instance" "participant" {
  count = var.participant_count

  ami                    = var.ami_id
  instance_type          = var.instance_type
  subnet_id              = aws_subnet.participant[count.index].id
  vpc_security_group_ids = [aws_security_group.participant[count.index].id]
  iam_instance_profile   = aws_iam_instance_profile.lab.name

  root_block_device {
    volume_type           = "gp3"
    volume_size           = 30
    delete_on_termination = true
    encrypted             = true
  }

  user_data = templatefile("${path.module}/user_data.sh", {
    participant_id = count.index + 1
    workshop_name  = var.workshop_name
  })

  # IMDSv2 only — defence-in-depth against SSRF attacks hitting the metadata endpoint
  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  tags = {
    Name          = "${var.workshop_name}-participant-${count.index + 1}"
    ParticipantId = tostring(count.index + 1)
  }
}

# ── CloudWatch Log Group (SSM session audit trail) ────────────────────────────

resource "aws_cloudwatch_log_group" "ssm_sessions" {
  name              = "/aws/ssm/${var.workshop_name}/sessions"
  retention_in_days = 14
}
