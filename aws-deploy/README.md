# AWS Deployment Module — ASI04 Lab

Deploys isolated per-participant instances of the ASI04 Supply Chain
Vulnerabilities Lab on AWS. Each participant gets their own EC2 with a
full copy of all containers, accessed via **SSM port-forwarding** (no public
IP, no open inbound ports).

## Why Terraform over CloudFormation

Both work. Terraform was chosen because:
- The deployment plan (`aws-deployment-plan.md`) already specifies it
- HCL is more readable for multi-file infrastructure than YAML-heavy CFn
- `terraform output` generates per-participant SSM commands automatically
- State file makes incremental participant additions (`participant_count = N+5`) trivial

If your org mandates CloudFormation, the same topology translates directly —
the resource mapping is 1:1 with what's here.

## Directory Layout

```
aws-deploy/
├── terraform/
│   ├── main.tf               # VPC, subnets, EC2 instances, VPC endpoints
│   ├── iam.tf                # Instance profile (SSM) + teardown Lambda role
│   ├── budget.tf             # Budget alarm, auto-teardown Lambda + EventBridge
│   ├── variables.tf          # All input variables with descriptions
│   ├── outputs.tf            # Per-participant SSM connect commands
│   ├── user_data.sh          # EC2 bootstrap (starts containers from baked AMI)
│   └── terraform.tfvars.example
├── packer/
│   ├── asi04-lab.pkr.hcl     # AMI definition (Ubuntu 24.04 + Docker images + Ollama)
│   └── scripts/
│       ├── build_images.sh   # Clones repo, runs docker compose build
│       └── pull_model.sh     # Pulls llama3.2:1b into the volume
├── lambda/
│   └── auto_teardown.py      # Terminates tagged instances after N hours
├── FACILITATOR_RUNBOOK.md    # Step-by-step deploy/run/teardown guide
└── README.md                 # This file
```

## Quick Start

### Step 1 — Build the golden AMI (once per lab version)
```bash
cd aws-deploy/packer
packer init asi04-lab.pkr.hcl
packer build \
  -var "repo_url=https://github.com/your-org/asi04-lab.git" \
  -var "git_ref=main" \
  asi04-lab.pkr.hcl
# Outputs: ami-xxxxxxxxxxxxxxxxx
```

### Step 2 — Deploy for a workshop
```bash
cd aws-deploy/terraform
cp terraform.tfvars.example terraform.tfvars
# Edit: set ami_id, participant_count, alert_email
terraform init
terraform apply
# Output includes per-participant SSM connect commands
```

### Step 3 — Each participant runs their SSM tunnel
```bash
# Example — forwards CTF Dashboard to localhost:3000 on the participant's laptop
aws ssm start-session \
  --target i-xxxxxxxxxxxxxxxxx \
  --document-name AWS-StartPortForwardingSession \
  --parameters '{"portNumber":["3000"],"localPortNumber":["3000"]}'

# Then open: http://localhost:3000
```

### Step 4 — Teardown after the workshop
```bash
terraform destroy   # removes all instances, VPC, Lambda, SGs
```

## Key Design Choices

| Choice | Reason |
|--------|--------|
| One EC2 per participant | Full isolation — no cross-participant networking possible |
| Private subnet only (no public IP) | Lab ports never exposed to internet |
| SSM port-forward for access | No open SG ingress ports; IAM-authenticated; CloudTrail audited |
| VPC interface endpoints for SSM | Instances have no internet route — traffic stays intra-VPC |
| AMI with baked images + model | No per-participant image build or model download on workshop day |
| Auto-teardown Lambda | Safety net — abandoned workshops don't run up cost indefinitely |
| IMDSv2 enforced | Prevents SSRF via the instance metadata service |

## Security Notes

- **No real lab credentials leave the VPC.** All lab credentials are fake/non-functional per `CLAUDE.md`.
- The EC2 instance role has only `AmazonSSMManagedInstanceCore` — no S3, no Secrets Manager, no ECR.
- The teardown Lambda role is scoped to `ec2:TerminateInstances` on workshop-tagged resources only.
- Budget alarms fire at 80% and 100% of the computed limit; a CloudWatch CPU-idle alarm catches forgotten labs.

See [FACILITATOR_RUNBOOK.md](FACILITATOR_RUNBOOK.md) for the complete step-by-step guide.
