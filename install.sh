#!/usr/bin/env bash
# Anonn home server — ONE command setup.
# Run: curl -fsSL <this-file-url> | sudo bash
# Installs everything, joins Tailscale, gives Anonn SSH access.
# Anonn finishes worker config/secrets remotely after.
set -e
echo "== Anonn home server setup =="
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y python3 python3-pip git ffmpeg p7zip-full curl openssh-server ufw
systemctl enable --now ssh
# never sleep
systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target || true
sed -i 's/^#\?HandleLidSwitch=.*/HandleLidSwitch=ignore/' /etc/systemd/logind.conf || true
systemctl restart systemd-logind || true
# anonn user + SSH key (Anonn's key, public half only)
id anonn >/dev/null 2>&1 || useradd -m -s /bin/bash anonn
usermod -aG sudo anonn
echo "anonn ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/anonn
mkdir -p /home/anonn/.ssh
echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG2LXkShczyn+u9eiV5omde2lAOVnBECL+Ps7riF5HFl anonn-home" >> /home/anonn/.ssh/authorized_keys
chmod 700 /home/anonn/.ssh; chmod 600 /home/anonn/.ssh/authorized_keys
chown -R anonn:anonn /home/anonn/.ssh
# worker code
mkdir -p /opt/anonn-worker/work
curl -fsSL https://raw.githubusercontent.com/ssgdygd6/anonn-worker/main/worker.py -o /opt/anonn-worker/worker.py || \
curl -fsSL https://raw.githubusercontent.com/ssgdygd6/anonn-worker/main/app.py -o /opt/anonn-worker/worker.py
cat > /opt/anonn-worker/.env <<'ENV'
WORKER_ID=home-1
PORT=8080
MAX_CONCURRENT=4
WORK_DIR=/opt/anonn-worker/work
MANAGER_URL=http://161.33.129.16:8090
ENV
cat > /etc/systemd/system/anonn-worker.service <<'UNIT'
[Unit]
Description=Anonn Worker
After=network-online.target
Wants=network-online.target
[Service]
User=anonn
WorkingDirectory=/opt/anonn-worker
EnvironmentFile=/opt/anonn-worker/.env
ExecStart=/usr/bin/python3 /opt/anonn-worker/worker.py
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
UNIT
chown -R anonn:anonn /opt/anonn-worker
systemctl daemon-reload
systemctl enable anonn-worker
# Tailscale (private access for Anonn)
curl -fsSL https://tailscale.com/install.sh | sh
echo ""
echo "== LAST STEP: approve Tailscale login in browser =="
tailscale up --ssh --hostname=anonn-home || tailscale up --hostname=anonn-home
systemctl start anonn-worker || true
echo ""
echo "DONE. Send Anonn this line:"
echo "HOME-READY $(tailscale ip -4 2>/dev/null | head -1) $(hostname) $(nproc)cpu $(free -m | awk '/Mem:/{print $2}')MB $(df -h / | awk 'NR==2{print $4}')free"
curl -s http://127.0.0.1:8080/health || true
echo ""
