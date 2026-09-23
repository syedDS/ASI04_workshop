#!/bin/bash
# Bootstrap script for participant EC2 instances.
# The AMI already has all Docker images and the Ollama model baked in.
# This script only starts the containers — it runs in seconds, not minutes.

set -euo pipefail
exec > /var/log/lab-startup.log 2>&1

PARTICIPANT_ID="${participant_id}"
WORKSHOP_NAME="${workshop_name}"

echo "[$(date '+%Y-%m-%d %H:%M:%S')] ASI04 lab startup — participant $PARTICIPANT_ID / workshop $WORKSHOP_NAME"

cd /opt/asi04-lab

# Start all containers. --no-build because images are baked into the AMI.
docker compose up -d --no-build

echo "[$(date '+%Y-%m-%d %H:%M:%S')] Containers launched. Polling health endpoints..."

# Poll each primary service until it responds (or timeout after 90s)
wait_for_port() {
  local port=$1
  local label=$2
  local attempts=0
  until curl -sf "http://localhost:$port" > /dev/null 2>&1; do
    attempts=$((attempts + 1))
    if [ $attempts -ge 30 ]; then
      echo "[$(date '+%Y-%m-%d %H:%M:%S')] WARN: $label ($port) did not become healthy in 90s"
      return
    fi
    sleep 3
  done
  echo "[$(date '+%Y-%m-%d %H:%M:%S')] OK: $label ($port) is healthy"
}

wait_for_port 3000  "CTF Dashboard"
wait_for_port 5050  "Vulnerable Agent"
wait_for_port 5060  "Deputy Agent"
wait_for_port 8666  "Attacker Dashboard"

echo "[$(date '+%Y-%m-%d %H:%M:%S')] Lab ready for participant $PARTICIPANT_ID"
echo "[$(date '+%Y-%m-%d %H:%M:%S')] All ports accessible via SSM port-forward from participant laptop"
