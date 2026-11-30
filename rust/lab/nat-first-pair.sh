#!/usr/bin/env bash
set -euo pipefail

root="$(cd -- "$(dirname -- "$0")/../.." && pwd)"
mkdir -p "$root/out/lab"
run="$(mktemp -d "$root/out/lab/nat-first-pair-XXXXXXXX")"
mkdir "$run/live"
echo "NAT first-pair results: $run"
exec unshare --mount --net --propagation private /bin/bash -c '
    set -euo pipefail
    root="$1"
    run="$2"
    shift 2
    mount -t tmpfs -o mode=0700,size=16m conwu-run /run
    mount -t tmpfs -o mode=0700,size=192m conwu-state "$run/live"
    mkdir /run/netns "$run/live/tmp"
    mkdir /run/conwu-tmp
    mount --bind "$run/live/tmp" /run/conwu-tmp
    export TMPDIR=/run/conwu-tmp PYTHONDONTWRITEBYTECODE=1
    exec nice -n 10 python3 -B "$root/rust/lab/nat_first_pair.py" --run "$run" "$@"
' conwu-first-pair "$root" "$run" "$@"
