# Automated rollout v1.2

Run on a trusted Linux management computer, NOT the test server. Requires git, gh, python3, pre-existing trusted SSH access and passwordless sudo on all five nodes. No changes to SSH, sudo, firewall or router. SSH user is an argument; admin1 is an example, not confirmed. Target IPs are checked before provisioning. GitHub CLI requires a one-time login/approval if not already authenticated; its account must be able to create deploy keys for the private telemetry repository.

    gh auth status --hostname github.com || gh auth login --hostname github.com --web
    git clone -b alexa/software-factory-v1 https://github.com/Grisha2401200258713655fffevrcefde/homelab-bots.git factory-rollout
    cd factory-rollout/software-factory
    python3 rollout.py admin1

Installs targeted packages, creates dedicated factory user and user services, TLS/role configs, permanent fixtures and rootless image. Registers independent write deploy keys (repository-wide, not branch-specific), no PAT copied to nodes, host keys obtained via GitHub HTTPS meta. Starts hub, archive, development and reporting; scout/worker remain stopped. Before start, ensure .103 TCP 8443 restricted to the four clients and .101 isolated from production, with no production secrets. Rootless containers are not a perfect security boundary. Do not start unknown code without these controls.

After confirming isolation, run:

    python3 rollout.py admin1 --activate-only --start-pipeline

The initial install may instead use --start-pipeline if isolation is already confirmed. All reports use status.txt in each server branch. Git reporter uses anonymous 404 plus authenticated SSH; initial private visibility confirmed with gh. Keep telemetry private permanently; deploy keys cannot verify authenticated REST metadata. Keys do not expire automatically. Revoke them via repository settings if needed. No raw logs or secrets uploaded. Existing active installation is rejected; use controlled update. Rollout is not transactional across servers; on failure completed steps remain. Initial deployment code is not yet verified on actual hardware. For stop/rollback use existing instructions; no data deletion.
