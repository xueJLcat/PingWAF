#!/usr/bin/env bash
# Offline installer regression. Run with bash, as an ordinary Linux user.
set -euo pipefail
umask 077
src=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
work=$(mktemp -d /tmp/pingwaf-bundle-test.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
export TEST_ROOT="$work/root" TMPDIR="$work/tmp"
bundle="$work/agent"
mkdir -p "$work/bin" "$TMPDIR" "$bundle" "$TEST_ROOT"/{bin,units}
# Only the test copy has alternate paths or substitutes for a root check.
python3 - "$src/install.sh" "$bundle/install.sh" "$TEST_ROOT" <<'PY'
from pathlib import Path
import sys

src, out, root = sys.argv[1:]
script = Path(src).read_text()
for old, new in [
    ('INSTALL_DIR="/usr/local/bin"', f'INSTALL_DIR="{root}/bin"'),
    ('CONFIG_DIR="/etc/pingwaf"', f'CONFIG_DIR="{root}/config"'),
    ('DATA_DIR="/var/lib/pingwaf"', f'DATA_DIR="{root}/data"'),
    ('unit=/etc/systemd/system/pingwaf-agent.service', f'unit={root}/units/pingwaf-agent.service'),
    ('[[ $EUID == 0 ]] || fatal "Run the local bundle installer with sudo."', ':'),
]:
    if script.count(old) != 1:
        sys.exit("Unexpected install script layout.")
    script = script.replace(old, new)
Path(out).write_text(script)
PY

for cmd in awk bash cat chmod cmp cp grep mkdir mktemp mv python3 rm sha256sum tr; do
    ln -s "$(command -v "$cmd")" "$work/bin/$cmd"
done
cat > "$work/bin/stub" <<'SH'
#!/bin/bash
set -eu
case "${0##*/}" in
    uname) [[ "$1" == -m ]] && echo "${TEST_ARCH:-x86_64}" || echo Linux ;;
    id) if [[ "$1" == -gn ]]; then echo pingwaf; else echo "${TEST_UID:-1000}"; fi ;;
    install)
        args=()
        while (($#)); do
            case "$1" in
                -o|-g) shift 2 ;;
                *) args+=("$1"); shift ;;
            esac
        done
        [[ ${args[-1]} == "$TEST_ROOT/"* || ${args[-1]} == "$TMPDIR/"* ]] || exit 70
        exec /usr/bin/install "${args[@]}" ;;
    systemctl)
        case "$1" in
            show)
                case "$3" in
                    LoadState) echo "${TEST_UNIT:-not-found}" ;;
                    InvocationID) printf '%032d\n' 2 ;;
                    *) exit 1 ;;
                esac ;;
            is-active|is-enabled|daemon-reload|enable|disable|start|stop) ;;
            restart) [[ "${TEST_FAIL:-}" != restart ]] ;;
            *) exit 1 ;;
        esac ;;
    journalctl)
        [[ "$2" == "_SYSTEMD_INVOCATION_ID=$(printf '%032d' 2)" ]] || exit 1
        [[ "${TEST_FAIL:-}" != registration ]] && echo "Registered with control plane" ;;
    sleep) ;;
    *) : > "$TEST_ROOT/unexpected"; exit 72 ;;
esac
SH
chmod +x "$work/bin/stub"
for cmd in uname id install systemctl journalctl sleep curl wget sudo useradd; do
    ln -s stub "$work/bin/$cmd"
done
agent="$bundle/pingwaf-agent"
cat > "$agent" <<'SH'
#!/bin/bash
[[ "$1" == --version ]] || exit 1
echo "pingwaf-agent 0.33.39 (test, tls=openssl, edge)"
SH
tag=pwlocal.147.nodepkg
manifest() {
    local hash
    hash=$(sha256sum < "$agent")
    printf 'version=%s\nplatform=linux/amd64\nsha256=%s\n' "$tag" "${hash%% *}" > "$bundle/AGENT-INFO"
}
manifest
key=$(printf 'pwk_%064x' 1)
check() {
    local expected=$1 rc=0
    shift
    printf '%s\n' "$key" | env -i PATH="$work/bin" TMPDIR="$TMPDIR" TEST_ROOT="$TEST_ROOT" \
        TEST_FAIL="${TEST_FAIL:-}" TEST_ARCH="${TEST_ARCH:-}" TEST_UNIT="${TEST_UNIT:-}" TEST_UID="${TEST_UID:-}" \
        bash "$bundle/install.sh" "$@" >"$work/result" 2>&1 || rc=$?
    if [[ -f "$TEST_ROOT/unexpected" ]] || { [[ -n "$key" ]] && grep -Fq "$key" "$work/result"; }; then
        echo "Unexpected system call, network access or credential in output." >&2
        exit 1
    fi
    if [[ $expected == success && $rc != 0 ]] || [[ $expected == failure && $rc == 0 ]]; then
        echo "Installer test failed at line ${BASH_LINENO[0]}, expected $expected, got $rc." >&2
        exit 1
    fi
}
args=(--mode agent --agent-bundle-dir "$bundle" --version "$tag" --api-key-stdin --server-url https://node.test:9091)
check success --mode agent --version "0.33.39-$tag" --dry-run
check success "${args[@]}" --dry-run
check failure "${args[@]}" --mode server
check failure "${args[@]}" --version pwlocal.146.up339
check failure "${args[@]}" --version latest
check failure "${args[@]}" --no-systemd
check failure "${args[@]}" --server-url https://node.test:0
check failure --mode agent --api-key-stdin
TEST_ARCH=aarch64 check failure "${args[@]}"
key=bad check failure "${args[@]}"
mv "$bundle/AGENT-INFO" "$work/manifest"
check failure "${args[@]}"
mv "$work/manifest" "$bundle/AGENT-INFO"
sed -i 's|linux/amd64|linux/arm64|' "$bundle/AGENT-INFO"
check failure "${args[@]}"
manifest
printf '\n' >> "$bundle/AGENT-INFO"
check failure "${args[@]}"
manifest
truncate -s -1 "$bundle/AGENT-INFO"
check failure "${args[@]}"
manifest
printf '\n' >> "$agent"
check failure "${args[@]}"
sed -i 's/, edge//g' "$agent"
manifest
check failure "${args[@]}"
sed -i 's/tls=openssl/tls=openssl, edge/' "$agent"
manifest
TEST_UNIT=loaded check failure "${args[@]}"
TEST_UID=0 check failure "${args[@]}"
test ! -e "$TEST_ROOT/bin/pingwaf-agent"

printf 'test fixture\n' > "$work/ca"
TEST_FAIL=restart check failure "${args[@]}"
test ! -e "$TEST_ROOT/bin/pingwaf-agent"
test ! -e "$TEST_ROOT/config/agent.key"
test ! -e "$TEST_ROOT/units/pingwaf-agent.service"
check success "${args[@]}" --server-ca-cert "$work/ca" --server-tls-name cp.test
cfg="$TEST_ROOT/config/pingwaf.toml"
unit="$TEST_ROOT/units/pingwaf-agent.service"
cmp -s "$agent" "$TEST_ROOT/bin/pingwaf-agent"
grep -Fq 'server_tls_name = "cp.test"' "$cfg"
grep -Fq "api_key_file = \"$TEST_ROOT/config/agent.key\"" "$cfg"
[[ $(stat -c %a "$TEST_ROOT/config/agent.key") == 640 ]]
if grep -Fq "$key" "$cfg" "$unit"; then exit 1; fi
printf 'heartbeat_interval_secs = 7\n' >> "$cfg"
sed -i 's|/agent.key"|/old.key"|' "$cfg"
mv "$TEST_ROOT/config/agent.key" "$TEST_ROOT/config/old.key"
key=$(printf 'pwk_%064x' 2)
check success "${args[@]}"
grep -Fq 'heartbeat_interval_secs = 7' "$cfg"
grep -Fq "api_key_file = \"$TEST_ROOT/config/agent.key\"" "$cfg"
if grep -Eq 'server_tls_name|server_ca_cert' "$cfg"; then exit 1; fi
cmp -s "$TEST_ROOT/config/agent.key" <(printf '%s\n' "$key")
test -s "$TEST_ROOT/config/old.key"
cp "$cfg" "$work/previous"
cp "$TEST_ROOT/config/agent.key" "$work/previous-key"
key=$(printf 'pwk_%064x' 3)
for reason in restart registration; do
    TEST_FAIL="$reason" check failure "${args[@]}" --server-url https://new.test:9091
    cmp -s "$cfg" "$work/previous"
    cmp -s "$TEST_ROOT/config/agent.key" "$work/previous-key"
done
printf '[server]\n' > "$cfg"
check failure "${args[@]}"
cmp -s "$cfg" <(printf '[server]\n')
echo "Local agent bundle validation and isolated service simulation passed."
