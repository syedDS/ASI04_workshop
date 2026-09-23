# AWS Deployment Plan — ASI04 Lab (+ Confused Deputy Module)

This plan moves the lab from local `docker-compose` to AWS while preserving
the "self-contained, boundary-respecting" design goals in `CLAUDE.md`. It is
written for a **multi-participant workshop** (each participant gets an
isolated copy) rather than a single shared instance, since a shared instance
would let one participant see another's exfiltrated flags.

---

## 1. Deployment Model Options

| Option | Isolation | Cost | Ops Effort | Recommended For |
|---|---|---|---|---|
| **A. Single EC2 per participant** (docker-compose as-is) | Full VM-level | $ | Low | Fastest path, ≤50 participants |
| **B. ECS Fargate, one task-set per participant namespace** | Container/network | $$ | Medium | Repeatable workshops, 50–500 participants |
| **C. EKS with per-participant namespace** | Container/network + k8s RBAC | $$$ | High | Ongoing platform, many concurrent cohorts |

**Recommendation:** Start with **Option A** for the next workshop (lowest
migration effort — it's the same docker-compose file), and treat **Option B**
as the target for anything recurring, since Fargate removes host patching and
scales participants horizontally without you managing EC2 fleets.

The rest of this plan describes both, since A is a subset of B's building
blocks (same images, same env vars, same network topology).

---

## 2. High-Level Architecture (Option A — EC2, per-participant)

```
                         Internet
                            |
                     [Route53 / ALB]  (optional — see §5)
                            |
                 +----------+-----------+
                 |   VPC (per workshop) |
                 |  10.42.0.0/16        |
                 |                      |
                 |  Public Subnet        |
                 |  +----------------+   |
                 |  | Bastion / SSM  |   |
                 |  +----------------+   |
                 |                      |
                 |  Private Subnet (per participant, isolated SG)          |
                 |  +--------------------------------------------------+  |
                 |  | EC2 (t3.xlarge, 16GB)                            |  |
                 |  | - docker compose up -d (this repo, unmodified)   |  |
                 |  | - all 20+ containers run on this single host     |  |
                 |  | - Session Manager (SSM) for shell access          |  |
                 |  | - ports exposed ONLY via SSM port-forward, not    |  |
                 |  |   public IP (see §5)                              |  |
                 |  +--------------------------------------------------+  |
                 +----------------------------------------------------+
```

Each participant = one EC2 instance = one full copy of the lab, spun up from
an AMI baked with the images already pulled/built (see §3). No cross-
participant networking exists, which mirrors the local "everything on your
own machine" model.

---

## 3. Build Pipeline

1. **Golden AMI build (CI, on `main` push):**
   - `packer build` an Ubuntu 24.04 AMI that:
     - Installs Docker + Compose plugin
     - `git clone` this repo at build time (or `COPY`s it in)
     - Runs `docker compose build --no-cache` so all images are baked in
       (avoids every participant re-downloading ~2GB + pulling the Ollama
       model at workshop time)
     - Runs `docker exec asi04-ollama ollama pull llama3.2:1b` once, then
       commits the Ollama data volume into the AMI so participants skip the
       700MB model pull
   - Tag AMI `asi04-lab-<git-sha>`; keep last 5.
2. **Participant provisioning (Terraform, run per workshop):**
   - `terraform apply` with `participant_count` variable → creates N EC2
     instances from the golden AMI, one VPC (or one subnet per participant
     inside a shared VPC), one Security Group per participant.
   - `user_data` script runs `docker compose up -d` on first boot (idempotent
     — the AMI already has images, so this is fast).
3. **Teardown:** `terraform destroy` after the workshop. Nothing persists by
   design — this is a CTF, not a production system.

---

## 4. IAM for the Deployment Itself (not the lab content)

Keep this **separate** from the new ASI03 module's *simulated* IAM lab
(§ below / `asi03-aws-identity-lab/`) — this section is about the *real* AWS
account that hosts the lab, which must be locked down normally:

- Dedicated AWS account (or OU) for workshop infrastructure, isolated from
  any production account via AWS Organizations SCPs.
- Terraform/CI executes via an OIDC-federated role (GitHub Actions →
  `sts:AssumeRoleWithWebIdentity`) — no long-lived AWS access keys in CI.
- Deployment role scoped to exactly: EC2, VPC, SG, IAM (for the instance
  profile only), Route53 (if using DNS), CloudWatch Logs. No S3 write access
  to anything outside a workshop-tagged bucket.
- Budget alarm + auto-teardown Lambda (EventBridge scheduled rule) that force
  -destroys any workshop VPC still running >48h after creation, so an
  abandoned workshop doesn't leak spend.

---

## 5. Network Exposure — Do Not Expose Lab Ports Publicly

`WORKSHOP_INSTRUCTIONS.md` already states: *"do not expose any of these ports
to the public internet."* On AWS this must be enforced structurally, not just
documented:

- **No public IP / no public Security Group ingress** on the participant
  EC2 instances for lab ports (3000, 5050-5090, 8080-8099, 8666-8772, etc).
- Participants reach their instance via **AWS Systems Manager Session
  Manager port-forwarding**:
  ```bash
  aws ssm start-session \
    --target i-xxxxxxxx \
    --document-name AWS-StartPortForwardingSession \
    --parameters '{"portNumber":["5050"],"localPortNumber":["5050"]}'
  ```
  This gives each participant `localhost:5050` on their own laptop, mapped to
  their own isolated instance, with **zero open inbound ports** on the
  instance's Security Group and full IAM-based access control/audit trail via
  CloudTrail.
- Alternative for larger cohorts: an ALB + Cognito-authenticated path per
  participant (`/p/<participant-id>/*` → target group for that participant's
  instance), if SSM tooling is too heavy for the audience. Slower to build;
  only worth it above ~100 concurrent participants.

---

## 6. Cost Model (rough, Option A)

| Item | Spec | Hourly | 8-hr workshop, 30 participants |
|---|---|---|---|
| EC2 | t3.xlarge (4 vCPU/16GB, CPU-only Ollama) | ~$0.166/hr | 30 × 8 × $0.166 ≈ **$40** |
| EBS | 30GB gp3 per instance | ~$0.0033/hr | ~$0.80 |
| Data transfer | intra-VPC only (SSM tunnel) | ~$0 | ~$0 |
| **Total** | | | **≈ $41 / workshop** (+ AMI storage, negligible) |

Fargate (Option B) trades this for per-second billing and no host management,
at roughly similar per-participant compute cost plus a small ECS control-plane
overhead — worth revisiting once workshops become recurring.

---

## 7. Migration Steps (Checklist)

1. [ ] Containerize is already done (`docker-compose.yml` — no changes needed
       for Option A beyond the Confused Deputy services already added above).
2. [ ] Write `Dockerfile`s for the four new `confused-deputy-lab/` services
       (`deputy-agent`, `deputy-support-portal`, `helper-mcp`,
       `external-content-host`, `privileged-internal-api`), matching the
       existing services' Flask/Python pattern.
3. [ ] Packer template for the golden AMI (Docker + baked images + Ollama
       model committed into the volume).
4. [ ] Terraform module: VPC/subnet, per-participant SG, EC2 from AMI,
       instance profile with SSM (`AmazonSSMManagedInstanceCore`) — **no**
       inbound SG rules for lab ports.
5. [ ] CI: build AMI on merge to `main`; smoke-test by booting one instance
       and running `.claude/hooks/smoke_tests.py` against it over SSM
       port-forward before publishing the AMI tag.
6. [ ] Facilitator runbook: `terraform apply -var participant_count=N`,
       distribute `aws ssm start-session` command per participant, teardown
       command after.
7. [ ] Budget alarm + scheduled auto-destroy as a safety net.

---

## 8. What Stays the Same

Everything in `CLAUDE.md`'s "Core Principles" continues to hold on AWS:
no real credentials, no real external calls, all attacks stay inside each
participant's own `asi04-network` equivalent. AWS only changes *where* the
same containers run and *how* participants reach them — it does not change
the lab's threat model or content.
