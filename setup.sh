#!/usr/bin/env bash
set -Eeuo pipefail
trap 'echo "ERROR at line $LINENO" >&2' ERR

(( EUID == 0 )) || { echo 'Run with sudo' >&2; exit 1; }
. /etc/os-release
[[ $ID == ubuntu || $ID == debian ]] || { echo 'Ubuntu/Debian required' >&2; exit 1; }

BACKUP=$(mktemp -d /root/vps-setup-backup.XXXXXXXX)
echo "Backups: $BACKUP"
echo '[1/6] Installing packages'
# Fresh cloud instances may still be installing packages in the background.
if command -v cloud-init >/dev/null 2>&1; then
    echo 'Waiting for cloud-init (up to 600 seconds)...'
    cloud_rc=0
    timeout 600 cloud-init status --wait || cloud_rc=$?
    case "$cloud_rc" in
        0) ;;
        2) echo 'WARNING: cloud-init completed with recoverable errors; continuing.' >&2 ;;
        124) echo 'ERROR: cloud-init wait timed out after 600 seconds.' >&2; exit 1 ;;
        *) echo "ERROR: cloud-init failed (exit $cloud_rc); check cloud-init status --long." >&2; exit 1 ;;
    esac
fi

# Retry only lock contention; other APT errors must stop setup immediately.
apt_with_retry() {
    local deadline=$((SECONDS + 300)) output rc
    while :; do
        if output=$(LC_ALL=C DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=0 "$@" 2>&1); then
            printf '%s\n' "$output"
            return 0
        else
            rc=$?
        fi
        printf '%s\n' "$output" >&2
        if ! grep -Eq 'Could not get lock|Unable to (acquire|lock).*lock|Unable to lock directory' <<< "$output"; then
            return "$rc"
        fi
        if (( SECONDS >= deadline )); then
            echo 'APT lock still held after 300 seconds; retry setup later.' >&2
            return "$rc"
        fi
        echo 'APT is busy; retrying in 5 seconds...'
        sleep 5
    done
}
apt_with_retry update
apt_with_retry install -y ufw curl openssh-server fail2ban python3-systemd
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

echo '[3/6] Dropping IPv4 ICMP rules for INPUT and FORWARD'
RULES=/etc/ufw/before.rules
cp -a "$RULES" "$BACKUP/before.rules"
# Replace only the named ICMP blocks, preserving the rest of the file.
if ! python3 - "$RULES" <<'PYRULES'
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
content = path.read_text()
for chain, heading in (
    ("input", "# ok icmp codes for INPUT"),
    ("forward", "# ok icmp code for FORWARD"),
):
    types = ["destination-unreachable", "time-exceeded", "parameter-problem", "echo-request"]
    if chain == "input":
        types.append("source-quench")
    block = heading + "\n" + "\n".join(
        f"-A ufw-before-{chain} -p icmp --icmp-type {kind} -j DROP"
        for kind in types
    )
    pattern = (r"(?m)^" + re.escape(heading) + r"[ \t]*\n"
               + r"(?:[ \t]*-?A[ \t]+ufw-before-" + chain
               + r"[ \t]+-p[ \t]+icmp[ \t]+--icmp-type[^\n]*\n)*")
    content, count = re.subn(pattern, lambda _: block + "\n", content)
    if count != 1:
        raise SystemExit(f"Expected exactly one ICMP block for {chain}; found {count}")
path.write_text(content)
PYRULES
then
    cp -a "$BACKUP/before.rules" "$RULES"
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
