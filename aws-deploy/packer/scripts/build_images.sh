#!/bin/bash
# Clone the lab repo and build all Docker images into the AMI.
# Runs as part of the Packer provisioner.

set -euo pipefail
exec > /var/log/packer-build-images.log 2>&1

echo "=== Cloning repo: $REPO_URL @ $GIT_REF ==="
sudo git clone "$REPO_URL" /opt/asi04-lab
cd /opt/asi04-lab
sudo git checkout "$GIT_REF"
sudo chown -R ubuntu:ubuntu /opt/asi04-lab

echo "=== Building Docker images (this takes ~10-15 min) ==="
cd /opt/asi04-lab
sudo -u ubuntu docker compose build --no-cache --parallel

echo "=== Verifying all images are present ==="
sudo -u ubuntu docker compose config --services | while read svc; do
  image=$(sudo -u ubuntu docker compose images "$svc" --format json 2>/dev/null | python3 -c "import sys,json; d=json.load(sys.stdin); print(d[0]['ID'] if d else 'MISSING')" 2>/dev/null || echo "MISSING")
  echo "  $svc: $image"
done

echo "=== Image build complete ==="
