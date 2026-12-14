#!/usr/bin/env bash
set -euo pipefail
umask 022
[[ $EUID -eq 0 ]] || { echo "Run using sudo"; exit 1; }
case "${1:-}" in audit|controller) role="$1";; *) echo "Usage: sudo bash install.sh audit|controller"; exit 2;; esac
src="$(cd -- "$(dirname -- "$0")" && pwd)"
command -v python3 >/dev/null
command -v systemctl >/dev/null
command -v git >/dev/null
cd "$src"
# Reject dirty tracked source files; deploy a known Git revision only.
git diff --quiet HEAD -- . || { echo "Tracked files changed; abort"; exit 1; }
python3 -B -m unittest -v test_alexa
rev="$(git rev-parse HEAD)"
base=/opt/homelab-alexa
install -d -m 0755 "$base/releases"
install -d -m 0700 /etc/homelab-alexa
release="$base/releases/$rev"
if [[ ! -d "$release" ]]; then
    tmp="$(mktemp -d "$base/releases/.stage.XXXXXX")"
    trap 'rm -rf -- "$tmp"' EXIT
    install -m 0644 alexa.py "$tmp/alexa.py"
    chmod 0755 "$tmp"
    mv -T -- "$tmp" "$release"
    trap - EXIT
fi
# Store the previous link without touching existing user data or unrelated services.
if [[ -L "$base/current" ]] && [[ "$(readlink "$base/current")" != "$release" ]]; then
    ln -sfn "$(readlink "$base/current")" "$base/previous"
fi
ln -sfn "$release" "$base/current"
install -m 0644 systemd/homelab-alexa-audit.service /etc/systemd/system/
install -m 0644 systemd/homelab-alexa-audit.timer /etc/systemd/system/
if [[ "$role" == controller ]]; then
    install -m 0644 systemd/homelab-alexa-bot.service /etc/systemd/system/
fi
systemctl daemon-reload
systemctl enable --now homelab-alexa-audit.timer
systemctl start homelab-alexa-audit.service
if [[ "$role" == controller ]]; then
    echo "Controller installed but not started. Create local config/token first."
    echo "On update of an existing controller, restart the bot manually after checking config."
fi
echo "Installed $rev ($role). Reports: /var/lib/homelab-alexa-audit/latest.json"
