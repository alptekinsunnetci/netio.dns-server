#!/bin/bash
# netio.dns-server Linux installation script
# Usage: make build && sudo bash deploy/install.sh
set -euo pipefail

APP=netio.dns-server
SVC_USER=netio-dns
BIN_PATH=/usr/local/bin/$APP
DATA_DIR=/var/lib/$APP
ZONES_DIR=/etc/$APP/zones
LOG_DIR=/var/log/$APP
SERVICE_FILE=/etc/systemd/system/$APP.service

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: run as root (sudo bash deploy/install.sh)" >&2
    exit 1
fi

echo "Installing $APP..."

# System user
if ! id -u "$SVC_USER" &>/dev/null; then
    useradd --system --no-create-home --shell /usr/sbin/nologin "$SVC_USER"
    echo "Created system user: $SVC_USER"
fi

# Directories
mkdir -p "$DATA_DIR" "$ZONES_DIR" "$LOG_DIR"
chown "$SVC_USER:$SVC_USER" "$DATA_DIR" "$ZONES_DIR" "$LOG_DIR"
chmod 750 "$DATA_DIR"

# Binary
if [ -f "bin/$APP" ]; then
    install -m 0755 "bin/$APP" "$BIN_PATH"
elif [ -f "$APP" ]; then
    install -m 0755 "$APP" "$BIN_PATH"
else
    echo "ERROR: binary not found. Run 'make build' first." >&2
    exit 1
fi

# systemd unit
install -m 0644 "deploy/$APP.service" "$SERVICE_FILE"
systemctl daemon-reload
systemctl enable "$APP"

cat <<MSG

Installation complete!
  Binary:  $BIN_PATH
  Data:    $DATA_DIR
  Zones:   $ZONES_DIR
  Logs:    $LOG_DIR

Start:   sudo systemctl start $APP
Status:  sudo systemctl status $APP
Logs:    sudo journalctl -u $APP -f

Web UI:  http://<server-ip>:8080  (first login: admin / admin — you will be asked to change it)
MSG
