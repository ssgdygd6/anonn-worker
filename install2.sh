#!/usr/bin/env bash
set -u
echo "== Anonn server setup v2 (container-safe) =="
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y python3 git ffmpeg p7zip-full curl openssh-server sudo iproute2 procps
mkdir -p /run/sshd /opt/anonn-worker/work
id anonn >/dev/null 2>&1 || useradd -m -s /bin/bash anonn
usermod -aG sudo anonn || true
echo "anonn ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/anonn
mkdir -p /home/anonn/.ssh /root/.ssh
KEY="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG2LXkShczyn+u9eiV5omde2lAOVnBECL+Ps7riF5HFl anonn-home"
grep -qxF "$KEY" /home/anonn/.ssh/authorized_keys 2>/dev/null || echo "$KEY" >> /home/anonn/.ssh/authorized_keys
grep -qxF "$KEY" /root/.ssh/authorized_keys 2>/dev/null || echo "$KEY" >> /root/.ssh/authorized_keys
chmod 700 /home/anonn/.ssh /root/.ssh
chmod 600 /home/anonn/.ssh/authorized_keys /root/.ssh/authorized_keys
chown -R anonn:anonn /home/anonn/.ssh /opt/anonn-worker
ssh-keygen -A >/dev/null 2>&1 || true
sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config || true
sed -i 's/^#\?PubkeyAuthentication.*/PubkeyAuthentication yes/' /etc/ssh/sshd_config || true
curl -fsSL https://raw.githubusercontent.com/ssgdygd6/anonn-worker/main/app.py -o /opt/anonn-worker/worker.py
cat > /opt/anonn-worker/.env <<'ENV'
WORKER_ID=home-1
PORT=8080
MAX_CONCURRENT=4
WORK_DIR=/opt/anonn-worker/work
MANAGER_URL=http://161.33.129.16:8090
ENV
cat > /opt/anonn-worker/run.sh <<'RUN'
#!/bin/bash
cd /opt/anonn-worker
set -a; . ./.env; set +a
while true; do python3 worker.py >> /opt/anonn-worker/worker.log 2>&1; sleep 5; done
RUN
chmod +x /opt/anonn-worker/run.sh
chown -R anonn:anonn /opt/anonn-worker
if [ -d /run/systemd/system ]; then
  systemctl enable --now ssh || true
  systemctl mask sleep.target suspend.target hibernate.target || true
else
  echo "Container mode: no systemd, starting services directly"
  /usr/sbin/sshd || true
fi
curl -fsSL https://tailscale.com/install.sh | sh || true
if [ ! -d /run/systemd/system ]; then
  mkdir -p /var/lib/tailscale /var/run/tailscale
  nohup tailscaled --tun=userspace-networking --state=/var/lib/tailscale/tailscaled.state --socket=/var/run/tailscale/tailscaled.sock > /var/log/tailscaled.log 2>&1 &
  sleep 3
fi
echo "== Approve Tailscale login link below =="
tailscale up --ssh --hostname=anonn-home || tailscale up --hostname=anonn-home || true
nohup /opt/anonn-worker/run.sh > /opt/anonn-worker/run.log 2>&1 &
sleep 3
echo "DONE. Send Anonn:"
echo "HOME-READY $(tailscale ip -4 2>/dev/null | head -1) $(hostname) $(nproc)cpu $(free -m | awk '/Mem:/{print $2}')MB $(df -h / | awk 'NR==2{print $4}')free"
curl -s http://127.0.0.1:8080/health || echo "worker health pending"
echo ""
