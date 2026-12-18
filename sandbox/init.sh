#!/bin/bash
# Build a new Debian/Ubuntu runtime with mmdebstrap. Never overwrites an existing root.
set -euo pipefail
export LC_ALL=C
umask 022
die() { printf 'sandbox init: %s\n' "$*" >&2; exit 1; }
[[ $# == 2 && $EUID == 0 ]] || die 'usage: sudo bash sandbox/init.sh /opt/NEW-ROOT /opt/PATH/claude-file-helper'
command -v mmdebstrap >/dev/null || die 'install mmdebstrap first (e.g. sudo apt-get install -y mmdebstrap)'
root=$1 helper=$2
[[ ! -e $root && ! -L $root ]] || die "target exists; choose a NEW path: $root"
[[ $root =~ ^(/[a-zA-Z0-9._-]+)+$ && -d $(dirname -- "$root") ]] || die "parent directory must exist and path must be canonical: $root"
[[ $helper =~ ^(/[a-zA-Z0-9._-]+)+$ && -f $helper && -x $helper ]] || die "missing executable: $helper"
case $helper in /tmp/*|/var/tmp/*|/run/*|/proc/*|/sys/*|/dev/*|/logs/*) die 'helper path would be hidden in the sandbox' ;; esac

mapfile -t packages < <(sed -e '/^[[:space:]]*#/d' -e '/^[[:space:]]*$/d' "$(dirname -- "$0")/packages.txt")
((${#packages[@]})) || die 'empty packages.txt'
include=$(IFS=,; printf '%s' "${packages[*]}")
. /etc/os-release
case ${ID:-} in
    ubuntu) mirror=http://archive.ubuntu.com/ubuntu components=main,universe ;;
    debian) mirror=http://deb.debian.org/debian components=main ;;
    *) die 'host must be Debian or Ubuntu' ;;
esac
suite=${VERSION_CODENAME:?missing VERSION_CODENAME}

stage=$(mktemp -d -- "$(dirname -- "$root")/.$(basename -- "$root").build.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
jail=$stage/root
mmdebstrap --variant=apt --components="$components" --include="$include" "$suite" "$jail" "$mirror"
install -D -m0755 -- "$helper" "$jail$helper"
mkdir -p "$jail"/{proc,dev/shm,run,sys/fs/cgroup,etc,var/lib,logs}
env -i PATH=/usr/bin:/bin LC_ALL=C /usr/sbin/chroot "$jail" /bin/sh -ec '
    for c in grep nproc free df head tail awk sed cat sort wc uname ls id find; do
        command -v "$c" >/dev/null || { echo "missing: $c" >&2; exit 1; }
    done
    printf "ok\n" | grep -qx ok
    free -V >/dev/null
    df --version >/dev/null
    python3 -I -c "import json, os, shutil, ssl"
    node -e "require(\"node:os\")"
'
/usr/sbin/chroot "$jail" "$helper" --protocol-v1 read /usr/bin/grep 0 1 0 0 >/dev/null
mv -Tn -- "$jail" "$root"
[[ ! -e $jail ]] || die "target appeared concurrently; nothing overwritten"
printf '# Helper SHA-256: %s\n[hosts.green_scripts]\nroot = "%s"\nsystem_info = true\n' "$(sha256sum -- "$helper")" "$root"
