#!/usr/bin/env bash
set -euo pipefail
umask 077
if [[ $EUID -eq 0 ]]; then echo "Use a dedicated non-root user"; exit 1; fi
cd "$(dirname "$0")"
python3 -B -m unittest -v test_factory
install -d -m 0700 "$HOME/.local/share/software-factory/app" "$HOME/.config/systemd/user"
install -m 0600 factory.py fixtures.py "$HOME/.local/share/software-factory/app/"
install -m 0600 software-factory.service "$HOME/.config/systemd/user/"
systemctl --user daemon-reload
echo "Installed; configure role and TLS before enabling service."
