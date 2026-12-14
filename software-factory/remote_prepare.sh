#!/usr/bin/env bash
set -euo pipefail
node="$1"
rev="$2"
case "$node" in 100|101|102|103|104) ;; *) exit 2;; esac
[[ "$rev" =~ ^[0-9a-f]{40}$ ]]
ip -o -4 addr show | awk '{print $4}' | cut -d/ -f1 | grep -Fxq "192.168.5.$node"
. /etc/os-release
case "$ID" in debian|ubuntu) ;; *) echo "Unsupported OS"; exit 2;; esac
export DEBIAN_FRONTEND=noninteractive
packages=(git python3 openssh-client ca-certificates)
[[ "$node" != 103 ]] || packages+=(openssl)
[[ "$node" != 101 ]] || packages+=(podman uidmap slirp4netns fuse-overlayfs)
# Only install explicitly needed packages, no dist-upgrade.
missing=()
for pkg in "${packages[@]}"; do
    if ! dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -Fxq 'install ok installed'; then
        missing+=("$pkg")
    fi
done
if ((${#missing[@]})); then
    apt-get -o Acquire::Retries=0 -o Acquire::http::Timeout=15 -o Acquire::https::Timeout=15 update -o APT::Update::Error-Mode=any
    apt-get -o Acquire::Retries=0 -o Acquire::http::Timeout=15 -o Acquire::https::Timeout=15 install -y --no-install-recommends --no-upgrade "${missing[@]}"
else
    echo "Required packages already installed; skipping APT."
fi

if ! id factory >/dev/null 2>&1; then useradd -m -s /bin/bash factory; fi
[[ "$(getent passwd factory | cut -d: -f6)" == /home/factory ]]
[[ "$(id -u factory)" -ge 1000 ]]
[[ "$(id -Gn factory)" == factory ]] || { echo "Unexpected factory groups"; exit 1; }
if sudo -l -U factory >/dev/null 2>&1; then echo "factory has sudo privileges"; exit 1; fi
loginctl enable-linger factory
uid="$(id -u factory)"
for _ in $(seq 1 20); do
    [[ -S "/run/user/$uid/bus" ]] && break
    sleep 1
done
[[ -S "/run/user/$uid/bus" ]]
runuser -u factory -- env HOME=/home/factory XDG_RUNTIME_DIR="/run/user/$uid" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" bash -c '
    set -euo pipefail
    umask 077
    cd "$HOME"
    if systemctl --user is-active --quiet software-factory.service; then
        echo "Existing active installation: use controlled update"; exit 1
    fi
    if [[ -d factory-src/.git ]]; then
        cd factory-src
        [[ "$(git remote get-url origin)" == "https://github.com/Grisha2401200258713655fffevrcefde/homelab-bots.git" ]]
        [[ -z "$(git status --porcelain)" ]]
        git fetch origin alexa/software-factory-v1
    else
        git clone -b alexa/software-factory-v1 --single-branch https://github.com/Grisha2401200258713655fffevrcefde/homelab-bots.git factory-src
        cd factory-src
    fi
    git merge-base --is-ancestor "$1" origin/alexa/software-factory-v1
    git checkout --detach "$1"
    cd software-factory
    python3 -c "import sys; assert sys.version_info >= (3,11)"
    bash install.sh
' _ "$rev"
