#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ $EUID -ne 0 ]] || exit 1
base="$HOME/.local/share/software-factory"
units="$HOME/.config/systemd/user"
case "${1:-}" in
  disable)
    systemctl --user disable --now software-factory-report.timer software-factory.service
    systemctl --user stop software-factory-report.service
    echo "Services stopped; all data preserved."
    ;;
  restore)
    backup="$(cat "$base/last-backup")"
    [[ "$backup" == "$base/backups/update."* && -d "$backup/app" && -d "$backup/units" ]] || exit 1
    systemctl --user stop software-factory-report.timer software-factory-report.service software-factory.service
    mv "$base/app" "$(mktemp -d "$base/backups/failed.XXXXXX")/app"
    cp -a "$backup/app" "$base/app"
    for name in software-factory.service software-factory-report.service software-factory-report.timer; do
        if [[ -f "$backup/units/$name" ]]; then
            cp -a "$backup/units/$name" "$units/"
        else
            systemctl --user disable "$name" 2>/dev/null || true
            rm -f "$units/$name"
        fi
    done
    systemctl --user daemon-reload
    while IFS= read -r unit; do
        case "$unit" in software-factory.service|software-factory-report.timer) systemctl --user start "$unit";; esac
    done < "$backup/active"
    echo "Application and service units restored; databases, configuration and worker image untouched."
    ;;
  *) echo "Usage: bash rollback.sh disable|restore"; exit 2;;
esac
