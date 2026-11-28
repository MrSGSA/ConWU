#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 || ! "$2" =~ ^[a-fA-F0-9]{64}$ ]]; then
    echo "Usage: bash rust/lab/nat-matrix.sh <candidate.tar.gz> <sha256>" >&2
    exit 2
fi

archive="$(realpath -- "$1")"
digest="${2,,}"
fixture="$(cd -- "$(dirname -- "$0")" && pwd)/nat-first-pair.sh"
failed=0
run() {
    if ! bash "$fixture" --archive "$archive" --sha256 "$digest" "$@"; then
        failed=1
    fi
}

run --expect tcp-nat-behavior
run --expect milestone
run --expect milestone --stride -3
run --expect local-port-pools
run --expect explicit-entry-random
run --expect random-stop --mode faketcp --mode tcp
run --expect dual-recovery
run --expect dual-noise --mode faketcp --mode tcp
run --expect dual-noise --noise-side both --mode faketcp --mode tcp
exit "$failed"
