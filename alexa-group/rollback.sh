#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run using sudo"; exit 1; }
base=/opt/homelab-alexa
case "${1:-}" in
  disable)
    for unit in homelab-alexa-bot.service homelab-alexa-audit.timer; do
      if [[ -f "/etc/systemd/system/$unit" ]]; then systemctl disable --now "$unit"; fi
    done
    systemctl stop homelab-alexa-audit.service
    echo "Disabled. Files, credentials and reports preserved."
    ;;
  previous)
    [[ -L "$base/previous" ]] || { echo "No previous release"; exit 1; }
    old="$(readlink "$base/previous")"
    [[ "$old" == "$base/releases/"* && -f "$old/alexa.py" ]] || exit 1
    ln -sfn "$old" "$base/current"
    if systemctl is-active --quiet homelab-alexa-bot.service; then
      systemctl restart homelab-alexa-bot.service
    fi
    systemctl start homelab-alexa-audit.service
    echo "Application code rolled back; unit files/configuration unchanged."
    ;;
  *) echo "Usage: sudo bash rollback.sh disable|previous"; exit 2;;
esac
