# Feedback & controlled maintenance (v1.1)

## 1. Private telemetry repository (one-time, owner)
Create a new PRIVATE repository named homelab-telemetry at https://github.com/new, with README initialization. Do not use the public homelab-bots repository for telemetry. Grant the GitHub ChatGPT connection access to the new repository so the assistant can read it. Create a separate fine-grained GitHub PAT for each node, restricted to this repository only, with Contents read/write and Metadata read. Tokens are local and must not be sent in chat or committed. GitHub PATs are repository-scoped, not branch-scoped; each token can technically write other branches. Keep the repository private. Check expiration/rotate tokens. Do not publish host raw logs, secrets, configs or downloaded source.

## 2. Install and start
First follow README.md for the main service. All five nodes can download at once; start hub first, archive/development next, worker next, scout last. Use dedicated non-root factory user and isolated testing network. No production services are changed. Install.sh now includes doctor.py and reporter.py.

On each node after the main service is configured:
```bash
cd ~/factory-src/software-factory
python3 -B -m unittest -v test_factory test_feedback
bash install.sh
python3 doctor.py
```
Doctor exits 1 if any implemented health check fails. Do not ignore failures. Start the core service per README. The report is written locally to ~/.local/share/software-factory/doctor.json and only explicitly selected fields are sent to GitHub. It includes local memory/load/disk, service and TLS connectivity, queue and outcomes on hub, rootless Podman/image/fixture presence on worker, archive counts and most recent structured event. It does NOT send journal output, raw test logs, private addresses, token, config, command lines, source archives or arbitrary project output.

Then configure reporting:
```bash
python3 reporter.py configure
python3 reporter.py publish
systemctl --user enable --now software-factory-report.timer
```
Enter repository owner and node token. The reporter checks repository visibility before writes and creates server-100 ... server-104 branches from the private default branch as needed. One text file per branch: status.txt (JSON encoded UTF-8). Updates every 15 minutes with history in Git commits. Reports are snapshots and last-event only; not a complete log. Local factory data remains the authoritative source. If reporting fails, inspect journalctl --user -u software-factory-report.service -n 30 --no-pager locally; do not copy credentials. Only approved structured fields leave the server. GitHub outage does not stop the factory pipeline.

## 3. Controlled updates
No automatic deployment. On each server, fetch and inspect the new revision, test on pilot, then deliberately apply it.
```bash
cd ~/factory-src/software-factory
git fetch origin
git merge --ff-only origin/alexa/software-factory-v1
git log -3 --oneline
git rev-parse HEAD
```
After verifying the exact full commit, run bash update.sh FULL_REVIEWED_COMMIT_SHA. The script runs unit tests and backs up installed app/service units, then stops/reinstalls/restarts only previously active factory units. For first upgrade from v1 use bash install.sh manually if the old unit does not exist. Rebuild the worker image from reviewed code separately if runner changes, then manually update image ID in local worker configuration. No auto-upgrade of images, schemas, tokens or certificate. For database/schema changes, take a consistent database backup first. Review changes in code, not in untrusted project logs.

Rollback: bash rollback.sh restore (after an update backup), or bash rollback.sh disable to stop and disable services while preserving data. Restore app and units only; configuration, data, and image are not rolled back. Verify doctor after rollback. For an older release without doctor/reporter, recheck services manually.

## 4. Limits
The telemetry repo must be created/authorized by owner. No ongoing assistant monitoring is implied by installing these timers; it only publishes data. A separate scheduled review, or explicit request to read GitHub, is needed. A private repo still stores telemetry externally; do not enable reporting unless desired. Visibility checks reduce accidental disclosure but cannot prevent later visibility changes by repo admins. The system itself uses no AI.
