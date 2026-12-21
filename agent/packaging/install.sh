#!/usr/bin/env bash
# CloudGuard agent installer for Ubuntu 24.04 LTS (least privilege).
#
#   sudo bash ./install.sh --server-url https://192.168.56.1:8443 --ca-cert ./caddy-root.crt
#
# The agent key is read from a hidden prompt (or --key-file), never from the command line.
# Re-running upgrades the agent in place and keeps the existing configuration and key.
set -euo pipefail

SERVER_URL=""
CA_CERT=""
KEY_FILE=""
FORCE_CONFIG=0
AGENT_USER="cloudguard"
PREFIX="/opt/cloudguard-agent"
CONF_DIR="/etc/cloudguard"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
  sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'
  echo "Options: --server-url URL  --ca-cert FILE  [--key-file FILE]  [--force-config]"
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server-url) SERVER_URL="${2:-}"; shift 2 ;;
    --ca-cert) CA_CERT="${2:-}"; shift 2 ;;
    --key-file) KEY_FILE="${2:-}"; shift 2 ;;
    --force-config) FORCE_CONFIG=1; shift ;;
    -h|--help) usage ;;
    *) echo "Unknown option: $1" >&2; usage ;;
  esac
done

say() { printf '\n==> %s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run with sudo"
. /etc/os-release
if [[ "${ID:-}" != "ubuntu" || "${VERSION_ID:-}" != "24.04" ]]; then
  echo "WARNING: tested on Ubuntu 24.04 LTS only; detected ${PRETTY_NAME:-unknown}."
  echo "Security checks will report 'unknown (unsupported_os)' on other systems."
fi

say "Checking prerequisites"
if ! python3 -c 'import venv, ensurepip' 2>/dev/null; then
  echo "Installing python3-venv (needed for an isolated agent environment)"
  apt-get update -qq && apt-get install -y -qq python3-venv
fi
command -v visudo >/dev/null || die "visudo not found (package sudo)"

say "Creating unprivileged user '$AGENT_USER'"
if ! id "$AGENT_USER" >/dev/null 2>&1; then
  useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$AGENT_USER"
fi
# Read-only access to the system journal (auth events); no other privileges.
usermod -aG adm,systemd-journal "$AGENT_USER"

say "Installing the agent into $PREFIX/venv"
install -d -m 0755 -o root -g root "$PREFIX"
[[ -x "$PREFIX/venv/bin/python" ]] || python3 -m venv "$PREFIX/venv"
"$PREFIX/venv/bin/pip" install --quiet --disable-pip-version-check --upgrade "$SRC_DIR"
chown -R root:root "$PREFIX"

say "Writing configuration to $CONF_DIR"
install -d -m 0750 -o root -g "$AGENT_USER" "$CONF_DIR"
if [[ ! -f "$CONF_DIR/agent.key" ]]; then
  if [[ -n "$KEY_FILE" ]]; then
    KEY="$(tr -d '[:space:]' < "$KEY_FILE")"
  else
    read -r -s -p "Paste the agent key from the dashboard (input hidden): " KEY; echo
  fi
  [[ "$KEY" == cgk_* ]] || die "that does not look like a CloudGuard agent key (cgk_...)"
  umask 077
  printf '%s\n' "$KEY" > "$CONF_DIR/agent.key"
  unset KEY
  chown root:"$AGENT_USER" "$CONF_DIR/agent.key"; chmod 0640 "$CONF_DIR/agent.key"
else
  echo "Keeping existing $CONF_DIR/agent.key"
fi
if [[ -n "$CA_CERT" ]]; then
  install -m 0644 -o root -g root "$CA_CERT" "$CONF_DIR/ca.crt"
fi
if [[ ! -f "$CONF_DIR/agent.toml" || $FORCE_CONFIG -eq 1 ]]; then
  [[ -n "$SERVER_URL" ]] || die "--server-url is required for a new installation"
  {
    echo "server_url = \"$SERVER_URL\""
    echo "api_key_file = \"$CONF_DIR/agent.key\""
    [[ -f "$CONF_DIR/ca.crt" ]] && echo "ca_cert = \"$CONF_DIR/ca.crt\""
    echo "interval = 30"
    echo "security_checks = true"
    echo "assessment_interval = 900"
    echo "collect_events = true"
    echo "state_dir = \"/var/lib/cloudguard\""
  } > "$CONF_DIR/agent.toml"
  chown root:"$AGENT_USER" "$CONF_DIR/agent.toml"; chmod 0640 "$CONF_DIR/agent.toml"
else
  echo "Keeping existing $CONF_DIR/agent.toml (use --force-config to rewrite)"
fi

say "Installing the narrow sudoers rule (validated before activation)"
TMP_SUDOERS="$(mktemp)"
install -m 0440 "$SRC_DIR/packaging/sudoers.cloudguard-agent" "$TMP_SUDOERS"
visudo -cf "$TMP_SUDOERS" >/dev/null || { rm -f "$TMP_SUDOERS"; die "sudoers rule failed validation"; }
install -m 0440 -o root -g root "$TMP_SUDOERS" /etc/sudoers.d/cloudguard-agent
rm -f "$TMP_SUDOERS"

say "Installing and starting the systemd service"
install -m 0644 -o root -g root "$SRC_DIR/packaging/cloudguard-agent.service" \
  /etc/systemd/system/cloudguard-agent.service
systemctl daemon-reload
systemctl enable --quiet cloudguard-agent
systemctl restart cloudguard-agent
sleep 3
systemctl --no-pager --lines=0 status cloudguard-agent || true

say "Done. Useful commands:"
cat <<'EOF'
  journalctl -u cloudguard-agent -f                    # agent log
  sudo -u cloudguard sudo -n /usr/sbin/sshd -T | head  # privileged check works?
  sudo -u cloudguard journalctl -n 5 SYSLOG_IDENTIFIER=sshd   # journal readable?
  systemd-analyze security cloudguard-agent            # sandboxing score
EOF
