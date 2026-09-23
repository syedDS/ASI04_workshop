packer {
  required_version = ">= 1.10"
  required_plugins {
    amazon = {
      version = ">= 1.3.0"
      source  = "github.com/hashicorp/amazon"
    }
  }
}

# ── Variables ──────────────────────────────────────────────────────────────────

variable "aws_region" {
  type        = string
  default     = "us-east-1"
  description = "Region to build and publish the AMI in"
}

variable "build_instance_type" {
  type        = string
  default     = "t3.xlarge"
  description = "Instance type for the Packer build (needs 16GB RAM for docker compose build)"
}

variable "repo_url" {
  type        = string
  description = "Git clone URL for this lab repository"
  # Set via: packer build -var 'repo_url=https://github.com/your-org/asi04-lab.git'
}

variable "git_ref" {
  type        = string
  default     = "main"
  description = "Branch, tag, or commit SHA to check out"
}

variable "ami_name_prefix" {
  type    = string
  default = "asi04-lab"
}

# ── Source ─────────────────────────────────────────────────────────────────────

source "amazon-ebs" "ubuntu" {
  region        = var.aws_region
  instance_type = var.build_instance_type

  # Latest Ubuntu 24.04 LTS (Noble) — Canonical's official AMI
  source_ami_filter {
    filters = {
      name                = "ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"
      root-device-type    = "ebs"
      virtualization-type = "hvm"
    }
    most_recent = true
    owners      = ["099720109477"] # Canonical
  }

  ami_name        = "${var.ami_name_prefix}-{{timestamp}}"
  ami_description = "ASI04 Supply Chain Vulnerabilities Lab — Docker images + Ollama model baked in. Git ref: ${var.git_ref}"

  launch_block_device_mappings {
    device_name           = "/dev/sda1"
    volume_size           = 30  # 20GB images + 10GB headroom
    volume_type           = "gp3"
    iops                  = 3000
    throughput            = 125
    delete_on_termination = true
    encrypted             = true
  }

  ssh_username = "ubuntu"

  # Copy AMI to participant regions if needed
  # ami_regions = ["us-west-2", "eu-west-1"]

  tags = {
    Project   = "asi04-lab"
    GitRef    = var.git_ref
    BuildTime = "{{timestamp}}"
    ManagedBy = "packer"
  }

  # Encrypt with default KMS key
  encrypt_boot = true
}

# ── Build ──────────────────────────────────────────────────────────────────────

build {
  name    = "asi04-lab"
  sources = ["source.amazon-ebs.ubuntu"]

  # Step 1: Install Docker + Docker Compose plugin
  provisioner "shell" {
    inline = [
      "set -euo pipefail",
      "sudo apt-get update -y",
      "sudo apt-get install -y ca-certificates curl gnupg git python3 jq",
      "sudo install -m 0755 -d /etc/apt/keyrings",
      "curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg",
      "sudo chmod a+r /etc/apt/keyrings/docker.gpg",
      "echo \"deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo $VERSION_CODENAME) stable\" | sudo tee /etc/apt/sources.list.d/docker.list",
      "sudo apt-get update -y",
      "sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin",
      "sudo systemctl enable docker",
      "sudo usermod -aG docker ubuntu",
      "echo 'Docker installed successfully'",
    ]
  }

  # Step 2: Clone repo and build all Docker images
  provisioner "shell" {
    environment_vars = [
      "REPO_URL=${var.repo_url}",
      "GIT_REF=${var.git_ref}",
    ]
    script = "scripts/build_images.sh"
  }

  # Step 3: Pull Ollama model into the baked volume (avoids per-participant model download)
  provisioner "shell" {
    script = "scripts/pull_model.sh"
  }

  # Step 4: Stop containers and prune build artifacts to shrink AMI
  provisioner "shell" {
    inline = [
      "set -euo pipefail",
      "cd /opt/asi04-lab",
      "sudo -u ubuntu docker compose down",
      "sudo -u ubuntu docker system prune --volumes -f",
      "sudo apt-get clean",
      "sudo rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/*",
      "echo 'AMI cleanup complete'",
    ]
  }

  # Emit AMI ID to manifest.json so CI can read it without parsing console output
  post-processor "manifest" {
    output     = "manifest.json"
    strip_path = true
  }
}
