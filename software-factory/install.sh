#!/usr/bin/env bash
set -euo pipefail
umask 077
if [[ $EUID -eq 0 ]]; then echo "Use a dedicated non-root user"; exit 1; fi
cd "$(dirname "$0")"
python3 -B -m unittest -v test_factory test_feedback
install -d -m 0700 "$HOME/.local/share/software-factory/app" "$HOME/.config/systemd/user"
install -m 0600 factory.py fixtures.py doctor.py reporter.py "$HOME/.local/share/software-factory/app/"
install -m 0600 software-factory.service software-factory-report.service software-factory-report.timer "$HOME/.config/systemd/user/"
systemctl --user daemon-reload
echo "Installed. Configure role and TLS before enabling factory; configure private telemetry before enabling reporter."
