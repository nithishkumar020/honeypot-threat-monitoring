#!/usr/bin/env bash
# Prepares a Kali Linux machine for the lab. Run as a normal user with sudo.
set -euo pipefail

echo "[*] Updating packages"
sudo apt update

echo "[*] Installing Docker, Compose, Python tooling"
sudo apt install -y docker.io docker-compose-v2 python3-venv python3-pip curl jq \
  || sudo apt install -y docker.io docker-compose python3-venv python3-pip curl jq

sudo systemctl enable --now docker
sudo usermod -aG docker "$USER" || true

echo "[*] OpenSearch needs a higher vm.max_map_count"
sudo sysctl -w vm.max_map_count=262144
echo "vm.max_map_count=262144" | sudo tee /etc/sysctl.d/99-opensearch.conf >/dev/null

echo "[*] Python virtualenv"
python3 -m venv venv
./venv/bin/pip install -r requirements.txt

mkdir -p data/logs reports
# Cowrie runs as a non-root user inside the container and must write here (lab only)
chmod 777 data/logs

[ -f .env ] || cp .env.example .env

echo
echo "[+] Done. Log out and back in (docker group), then run:  docker compose up -d"
