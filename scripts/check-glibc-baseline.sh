#!/usr/bin/env bash
# Fail when a release binary needs a newer glibc than the documented baseline.
#
# The release binaries are dynamically linked against glibc; the highest
# `GLIBC_x.y` name in a binary's version requirements is the oldest glibc that
# can load it. Link against a newer build host and that floor rises silently:
# v0.33.39 was built on Ubuntu 24.04 (glibc 2.39) and failed on Ubuntu 22.04
# (glibc 2.35) with "version `GLIBC_2.38' not found".
#
# Usage: scripts/check-glibc-baseline.sh <max-glibc-version> <binary>...
#   e.g. scripts/check-glibc-baseline.sh GLIBC_2.35 target/.../pingwaf
set -euo pipefail

if [[ $# -lt 2 ]]; then
    echo "usage: $0 <max-glibc-version> <binary>..." >&2
    exit 2
fi

limit="${1#GLIBC_}"
shift

status=0
for bin in "$@"; do
    if [[ ! -f "$bin" ]]; then
        echo "missing binary: ${bin}" >&2
        status=1
        continue
    fi

    if ! info="$(LC_ALL=C readelf --version-info --wide -- "$bin")"; then
        echo "FAIL: cannot inspect ELF version information: ${bin}" >&2
        status=1
        continue
    fi
    max="$(printf '%s\n' "$info" \
        | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' \
        | sed 's/^GLIBC_//' \
        | sort -Vu | tail -n 1 || true)"
    if [[ -z "$max" ]]; then
        echo "ok: ${bin} has no GLIBC_* version requirements"
        continue
    fi

    if [[ "$(printf '%s\n%s\n' "$limit" "$max" | sort -V | tail -n 1)" != "$limit" ]]; then
        echo "FAIL: ${bin} requires GLIBC_${max}, above the GLIBC_${limit} baseline" >&2
        status=1
    else
        echo "ok: ${bin} highest GLIBC symbol requirement is GLIBC_${max} (<= GLIBC_${limit})"
    fi
done

exit "$status"
