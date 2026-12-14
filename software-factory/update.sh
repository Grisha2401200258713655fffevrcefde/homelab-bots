#!/usr/bin/env bash
# Explicitly selected, reviewed Git commit. Never auto-pull or auto-enable services.
set -euo pipefail
umask 077
[[ $EUID -ne 0 ]] || { echo "Run as factory user"; exit 1; }
cd "$(dirname "$0")"
commit="${1:-}"
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || { echo "Usage: bash update.sh REVIEWED_40_CHARACTER_COMMIT"; exit 2; }
git cat-file -e "$commit^{commit}"
git merge-base --is-ancestor "$commit" HEAD || { echo "Fetch and review commit first"; exit 2; }
base="$HOME/.local/share/software-factory"
units="$HOME/.config/systemd/user"
install -d -m 0700 "$base/backups"
backup="$(mktemp -d "$base/backups/update.XXXXXX")"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
# Extract only explicitly allowed paths from reviewed commit (no archive traversal).
for path in factory.py fixtures.py doctor.py reporter.py software-factory.service software-factory-report.service software-factory-report.timer runner.py test_factory.py test_feedback.py install.sh; do
    git show "$commit:software-factory/$path" > "$stage/$path"
done
(cd "$stage" && python3 -B -m unittest -v test_factory test_feedback)
# Persist previous running state, app and units. Do not copy token/config.
for unit in software-factory.service software-factory-report.timer; do
    if systemctl --user is-active --quiet "$unit"; then echo "$unit" >> "$backup/active"; fi
done
touch "$backup/active"
cp -a "$base/app" "$backup/app"
mkdir "$backup/units"
for name in software-factory.service software-factory-report.service software-factory-report.timer; do
    if [[ -f "$units/$name" ]]; then cp -a "$units/$name" "$backup/units/"; fi
done
echo "$backup" > "$base/last-backup"
systemctl --user stop software-factory-report.timer software-factory-report.service software-factory.service
if ! (cd "$stage" && bash install.sh); then
    echo "Install failed. Run rollback.sh restore."
    exit 1
fi
while IFS= read -r unit; do systemctl --user start "$unit"; done < "$backup/active"
echo "Installed reviewed revision $commit. Run doctor.py; rollback available."
echo "Worker image not changed: rebuild and configure it separately when runner.py changes."
