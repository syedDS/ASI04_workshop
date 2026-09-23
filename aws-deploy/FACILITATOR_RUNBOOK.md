# Facilitator Runbook — ASI04 Lab on AWS

Step-by-step guide for deploying, running, and tearing down an isolated
per-participant workshop on AWS.

---

## Prerequisites (one-time setup)

### Local tools
```bash
# Install AWS CLI v2
curl "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip" -o awscliv2.zip
unzip awscliv2.zip && sudo ./aws/install

# Install Terraform >= 1.5
brew install terraform    # macOS
# or: https://developer.hashicorp.com/terraform/install

# Install Packer >= 1.10
brew install packer       # macOS
# or: https://developer.hashicorp.com/packer/install

# Install SSM Session Manager plugin (needed for port-forwarding)
# https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html
```

### AWS account setup (do once per org)
1. Create a **dedicated AWS account** for workshops (never share with production).
2. Apply an SCP via AWS Organizations that prevents EC2 instance types larger than `t3.2xlarge`.
3. Set up an OIDC identity provider for GitHub Actions (see `.github/workflows/build-ami.yml`).
4. Create a `WorkshopDeployer` IAM role the Terraform runs assume:
   - EC2 full access (scoped to the workshop account)
   - VPC full access
   - IAM limited (pass role to instance profile only)
   - Lambda + EventBridge + Budgets + CloudWatch

---

## Phase 1 — Build the Golden AMI (once per lab version)

> Run this once when the lab is updated, not before every workshop.
> CI/CD does this automatically on `main` pushes (see `.github/workflows/build-ami.yml`).
> Skip to Phase 2 if the AMI from CI is already up-to-date.

```bash
cd aws-deploy/packer

# Initialize Packer plugins
packer init asi04-lab.pkr.hcl

# Build the AMI (~20-25 minutes — downloads Docker images + Ollama model)
packer build \
  -var "aws_region=us-east-1" \
  -var "repo_url=https://github.com/your-org/asi04-lab.git" \
  -var "git_ref=main" \
  asi04-lab.pkr.hcl

# Note the AMI ID from the output, e.g.: ami-0abc1234567890def
# Or read it from manifest.json:
cat manifest.json | python3 -c "import sys,json; m=json.load(sys.stdin); print(m['builds'][-1]['artifact_id'].split(':')[-1])"
```

---

## Phase 2 — Deploy Workshop Instances

### 1. Configure

```bash
cd aws-deploy/terraform
cp terraform.tfvars.example terraform.tfvars
```

Edit `terraform.tfvars`:
```hcl
workshop_name       = "asi04-oct2025"     # unique per run — used in all resource names
participant_count   = 15                   # one EC2 per participant
ami_id              = "ami-0abc1234..."    # from Packer output above
instance_type       = "t3.xlarge"          # 4 vCPU / 16 GB
aws_region          = "us-east-1"
alert_email         = "you@yourorg.com"
auto_teardown_hours = 10                   # instances auto-terminate after 10h
```

### 2. Deploy

```bash
terraform init
terraform plan    # review — should show ~N instances + VPC + SGs + Lambda
terraform apply   # confirm with 'yes'
```

Terraform prints per-participant SSM commands in the output. Save the output:
```bash
terraform output -json > workshop-output.json
```

### 3. Distribute participant assignments

Extract and send each participant their SSM commands:
```bash
# Example: get commands for participant 1
terraform output -json ssm_connect_commands | \
  python3 -c "import sys,json; d=json.load(sys.stdin); [print(k+': '+v) for k,v in d['participant-1'].items()]"
```

Participants run these commands on **their own laptop** — each tunnels a
different EC2 instance, so there is no cross-participant access.

---

## Phase 3 — During the Workshop

### Connect to a participant instance for debugging

```bash
# Shell access via SSM (no SSH key needed)
aws ssm start-session --region us-east-1 --target i-xxxxxxxxxxxxxxxxx

# Check container status on that instance
docker compose -f /opt/asi04-lab/docker-compose.yml ps

# View startup log
cat /var/log/lab-startup.log
```

### Restart a container that died

```bash
aws ssm start-session --target i-xxxxxxxxx
# Inside the SSM session:
cd /opt/asi04-lab
docker compose restart deputy-agent
```

### Monitor exfil/flag captures across all participants

There is no shared dashboard by design (each participant has their own
isolated attacker server on their instance). For a shared leaderboard,
consider deploying an additional "aggregator" service — see
`aws-deployment-plan.md` §5 for the ALB option.

---

## Phase 4 — Teardown

### Option A — Manual teardown (recommended)
```bash
cd aws-deploy/terraform
terraform destroy   # destroys all instances, VPC, SGs, Lambda, endpoints
```

### Option B — Auto-teardown Lambda (safety net)
The Lambda fires automatically after `auto_teardown_hours`. To trigger it
immediately without waiting:
```bash
aws lambda invoke \
  --function-name "$(terraform output -raw workshop_summary | python3 -c "import sys,json; print(json.loads(sys.stdin.read())['workshop_name'])")-auto-teardown" \
  --payload '{}' \
  /dev/stdout
```

### Verify all resources are gone
```bash
# Should return empty
aws ec2 describe-instances \
  --filters "Name=tag:Workshop,Values=$(terraform output -json workshop_summary | python3 -c "import sys,json; print(json.load(sys.stdin)['workshop_name'])")" \
  --query "Reservations[].Instances[].InstanceId" \
  --output text
```

---

## Cost Reference

| Scenario | Instances | Duration | Approx Cost |
|----------|-----------|----------|-------------|
| Solo test run | 1 | 2 hours | $0.33 |
| Small workshop | 10 | 8 hours | $13 |
| Standard workshop | 30 | 8 hours | $40 |
| Large workshop | 100 | 8 hours | $134 |

> Costs based on t3.xlarge at $0.167/hr (us-east-1, on-demand). EBS and
> VPC endpoint costs are negligible. Budget alarm fires at 80% and 100% of
> the computed limit.

---

## Troubleshooting

| Symptom | Check |
|---------|-------|
| SSM port-forward fails | Verify SSM plugin installed; instance must be in `running` state; check IAM instance profile has `AmazonSSMManagedInstanceCore` |
| Containers not up | `aws ssm start-session --target i-xxx` → `cat /var/log/lab-startup.log` |
| Ollama not responding | `docker compose logs ollama` — model may still be loading (30-60s after start) |
| CTF Dashboard blank | Check `docker compose ps` — all services must be `Up` |
| AMI build fails at model pull | Packer instance lost internet — check VPC has route to S3/Ollama registry; use the VPC endpoint for S3 |
| `terraform apply` fails on VPC endpoints | Region may not support all three SSM endpoints — check AWS docs for your region |
