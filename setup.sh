#!/usr/bin/env bash
set -Eeuo pipefail
trap 'echo "ERROR at line $LINENO" >&2' ERR

(( EUID == 0 )) || { echo 'Run with sudo' >&2; exit 1; }
. /etc/os-release
[[ $ID == ubuntu || $ID == debian ]] || { echo 'Ubuntu/Debian required' >&2; exit 1; }

BACKUP=$(mktemp -d /root/vps-setup-backup.XXXXXXXX)
echo "Backups: $BACKUP"
echo '[1/6] Installing packages'
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y ufw curl openssh-server fail2ban python3-systemd
mkdir -p /run/sshd
sshd -t
mapfile -t OLD_PORTS < <(sshd -T | awk '$1 == "port" {print $2}')
read -r _ _ _ SESSION_PORT <<< "${SSH_CONNECTION:-}"

# Choose an unused random port from the dynamic/private range.
while :; do
    SSH_PORT=$(shuf -i 49152-65535 -n 1)
    if [[ -z $(ss -H -ltnu "sport = :$SSH_PORT") ]] &&
       [[ " ${OLD_PORTS[*]} " != *" $SSH_PORT "* ]]; then
        break
    fi
done

echo '[2/6] Allowing SSH before enabling firewall'
for port in 22 "$SSH_PORT" "${OLD_PORTS[@]}" ${SESSION_PORT:+"$SESSION_PORT"}; do
    ufw allow "$port/tcp"
done

echo '[3/6] Disabling IPv4 ping to the VPS'
RULES=/etc/ufw/before.rules
cp -a "$RULES" "$BACKUP/before.rules"
sed -i -E '/^-A ufw-before-input -p icmp --icmp-type echo-request -j ACCEPT[[:space:]]*$/s/ACCEPT/DROP/' "$RULES"
if ! grep -Eq '^-A ufw-before-input -p icmp --icmp-type echo-request -j DROP[[:space:]]*$' "$RULES"; then
    cp -a "$BACKUP/before.rules" "$RULES"
    echo 'Nonstandard UFW configuration; ping rule not changed' >&2
    exit 1
fi
if ! iptables-restore --test < "$RULES"; then
    cp -a "$BACKUP/before.rules" "$RULES"
    exit 1
fi
ufw --force enable
ufw reload

echo '[4/6] Replacing SSH port'
CONF=/etc/ssh/sshd_config
mkdir -p "$BACKUP/ssh"
cp -a "$CONF" "$BACKUP/ssh/sshd_config"
mkdir -p /etc/ssh/sshd_config.d
cp -a /etc/ssh/sshd_config.d "$BACKUP/ssh/"
restore_ssh() {
    cp -a "$BACKUP/ssh/sshd_config" "$CONF"
    rm -rf /etc/ssh/sshd_config.d
    cp -a "$BACKUP/ssh/sshd_config.d" /etc/ssh/
}
apply_ssh() {
    if systemctl is-active --quiet ssh.socket; then
        systemctl daemon-reload && systemctl restart ssh.socket && {
            if systemctl is-active --quiet ssh.service; then
                systemctl restart ssh.service
            fi
        }
    else
        systemctl reload ssh.service
    fi
}
# Remove active Port directives from the standard configuration files.
shopt -s nullglob
for file in "$CONF" /etc/ssh/sshd_config.d/*.conf; do
    sed -i -E '/^[[:space:]]*Port[[:space:]]+/Id' "$file"
done
# Put the new global directive before any Include or Match blocks.
sed -i "1i Port $SSH_PORT" "$CONF"
if ! sshd -t || [[ $(sshd -T | awk '$1 == "port" {print $2}') != "$SSH_PORT" ]]; then
    restore_ssh
    echo 'SSH configuration rejected; original configuration restored' >&2
    exit 1
fi
if ! apply_ssh || ! ss -H -ltnp "sport = :$SSH_PORT" | grep -Eq 'sshd|systemd'; then
    restore_ssh
    apply_ssh || true
    echo 'SSH listener check failed; original configuration restored' >&2
    exit 1
fi
# Check that no old SSH listener remains before removing firewall rules.
for port in "${OLD_PORTS[@]}"; do
    if ss -H -ltnp "sport = :$port" | grep -Eq 'sshd|systemd'; then
        restore_ssh
        apply_ssh || true
        echo 'Old SSH listener still active; original configuration restored' >&2
        exit 1
    fi
done
# Remove the standard SSH allowances only after the new listener is verified.
ufw --force delete allow OpenSSH || true
for port in $(printf '%s\n' 22 "${OLD_PORTS[@]}" ${SESSION_PORT:+"$SESSION_PORT"} | sort -u); do
    if [[ $port != "$SSH_PORT" ]]; then
        ufw --force delete allow "$port/tcp" || true
    fi
done
ufw reload

echo '[5/6] Configuring Fail2ban for SSH'
F2B_CONF=/etc/fail2ban/jail.d/99-vps-setup.local
mkdir -p /etc/fail2ban/jail.d
if [[ -f $F2B_CONF ]]; then
    cp -a "$F2B_CONF" "$BACKUP/fail2ban-sshd.local"
fi
cat > "$F2B_CONF" <<EOF
[sshd]
enabled = true
port = $SSH_PORT
backend = systemd
banaction = ufw
maxretry = 5
findtime = 10m
bantime = 1h
EOF
F2B_OK=0
if fail2ban-client -t && systemctl enable fail2ban &&
   systemctl restart fail2ban; then
    for attempt in {1..15}; do
        if fail2ban-client status sshd >/dev/null 2>&1; then
            F2B_OK=1
            break
        fi
        sleep 1
    done
fi
if (( F2B_OK )); then
    fail2ban-client status sshd || true
else
    echo 'WARNING: Fail2ban setup failed; check journalctl -u fail2ban.' >&2
    if [[ -f $BACKUP/fail2ban-sshd.local ]]; then
        cp -a "$BACKUP/fail2ban-sshd.local" "$F2B_CONF"
    else
        rm -f "$F2B_CONF"
    fi
    systemctl restart fail2ban || true
fi

echo '[6/6] Current configuration' 
ufw status verbose
ss -ltnp
printf '\n========================================\n'
printf 'NEW SSH PORT: %s\n' "$SSH_PORT"
printf 'Connect: ssh -p %s %s@SERVER_IP\n' "$SSH_PORT" "${SUDO_USER:-root}"
printf '========================================\n'
echo 'Keep this SSH session open and verify access from a second terminal.'

if (( ! F2B_OK )); then
    echo 'WARNING: SSH port changed, but Fail2ban setup needs attention.' >&2
    exit 1
fi
