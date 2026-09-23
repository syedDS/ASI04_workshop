#!/bin/bash
# Start Ollama, pull the LLM models, then stop Ollama.
# The model data stays in the Docker volume that gets baked into the AMI.
# Participants skip the ~2.7GB download on workshop day.

set -euo pipefail
exec > /var/log/packer-pull-model.log 2>&1

cd /opt/asi04-lab

echo "=== Starting Ollama container ==="
sudo -u ubuntu docker compose up -d ollama

echo "=== Waiting for Ollama to be ready ==="
attempts=0
until curl -sf http://localhost:11434/api/tags > /dev/null 2>&1; do
  attempts=$((attempts + 1))
  if [ $attempts -ge 30 ]; then
    echo "ERROR: Ollama did not start after 90 seconds"
    sudo -u ubuntu docker compose logs ollama
    exit 1
  fi
  echo "  waiting... ($attempts/30)"
  sleep 3
done
echo "Ollama is ready"

echo "=== Pulling llama3.2:1b model (~700MB) ==="
sudo -u ubuntu docker exec asi04-ollama ollama pull llama3.2:1b
echo "Model pulled successfully"

echo "=== Pulling llama3.2:3b model (~2GB, deputy-agent tool-selection reasoning) ==="
sudo -u ubuntu docker exec asi04-ollama ollama pull llama3.2:3b
echo "Model pulled successfully"

echo "=== Verifying model is available ==="
sudo -u ubuntu docker exec asi04-ollama ollama list

echo "=== Stopping Ollama (user_data.sh will restart via docker compose up) ==="
sudo -u ubuntu docker compose stop ollama

echo "=== Model bake complete ==="
