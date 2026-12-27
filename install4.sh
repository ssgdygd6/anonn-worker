#!/usr/bin/env bash
set -u
mkdir -p /root/.ssh /run/sshd
[ -f /root/.ssh/oracle_tunnel ] || ssh-keygen -t ed25519 -f /root/.ssh/oracle_tunnel -N '' >/dev/null
ssh-keygen -A >/dev/null 2>&1 || true
KEY="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG2LXkShczyn+u9eiV5omde2lAOVnBECL+Ps7riF5HFl anonn-home"
mkdir -p /root/.ssh; grep -qxF "$KEY" /root/.ssh/authorized_keys 2>/dev/null || echo "$KEY" >> /root/.ssh/authorized_keys
chmod 700 /root/.ssh; chmod 600 /root/.ssh/authorized_keys
sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config || true
sed -i 's/^#\?Port .*/Port 22/' /etc/ssh/sshd_config || true
pkill sshd || true; /usr/sbin/sshd -p 22 || true
cat > /root/tunnel.sh <<'EOS'
#!/bin/bash
while true; do ssh -i /root/.ssh/oracle_tunnel -o StrictHostKeyChecking=accept-new -o ServerAliveInterval=30 -o ExitOnForwardFailure=yes -N -R 127.0.0.1:2222:127.0.0.1:22 ubuntu@161.33.129.16 >>/root/tunnel.log 2>&1; sleep 5; done
EOS
chmod +x /root/tunnel.sh
pkill -f /root/tunnel.sh || true
nohup /root/tunnel.sh >/dev/null 2>&1 &
echo "TUNNEL-KEY-BEGIN"
cat /root/.ssh/oracle_tunnel.pub
echo "TUNNEL-KEY-END"
curl -s http://127.0.0.1:8080/health; echo
