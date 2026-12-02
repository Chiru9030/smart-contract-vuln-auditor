#!/usr/bin/env bash
set -euo pipefail

# Provision Smart Contract Vuln Auditor v1.0.0 on Ubuntu 24.04 / Debian VM with systemd
APP_DIR="/opt/smart-contract-vuln-auditor"
sudo mkdir -p "${APP_DIR}/data"
sudo cp -r . "${APP_DIR}/app"
cd "${APP_DIR}/app"

npm ci --omit=dev --no-audit --no-fund
if [ ! -f "${APP_DIR}/.env" ]; then
  cp .env.example "${APP_DIR}/.env"
  sed -i "s|DATA_DIR=./data|DATA_DIR=${APP_DIR}/data|" "${APP_DIR}/.env"
fi

sudo tee /etc/systemd/system/smart-contract-vuln-auditor.service >/dev/null <<EOF
[Unit]
Description=Smart Contract Vuln Auditor v1.0.0
After=network.target

[Service]
Type=simple
WorkingDirectory=${APP_DIR}/app
EnvironmentFile=${APP_DIR}/.env
ExecStart=/usr/bin/node server.js
Restart=always
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=${APP_DIR}/data

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now smart-contract-vuln-auditor.service
echo "smart-contract-vuln-auditor active on port 8080"
