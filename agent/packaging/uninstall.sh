#!/usr/bin/env bash
# Remove the CloudGuard agent from this host:  sudo bash ./uninstall.sh
# Removes the service, sudoers rule, program files, configuration (including the agent
# key), state and the 'cloudguard' system user. Revoke the key in the dashboard as well.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }

read -r -p "Remove the CloudGuard agent, its configuration and key from this host? [y/N] " ok
[[ "$ok" == "y" || "$ok" == "Y" ]] || { echo "Cancelled."; exit 0; }

systemctl disable --now cloudguard-agent 2>/dev/null || true
rm -f /etc/systemd/system/cloudguard-agent.service
systemctl daemon-reload
rm -f /etc/sudoers.d/cloudguard-agent
rm -rf /opt/cloudguard-agent /etc/cloudguard /var/lib/cloudguard
if id cloudguard >/dev/null 2>&1; then userdel cloudguard; fi
echo "CloudGuard agent removed."
