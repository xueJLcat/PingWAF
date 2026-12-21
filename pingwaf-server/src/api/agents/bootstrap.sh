set +x
set -euo pipefail
umask 077
fail() { printf "PingWAF: %s\n" "$1" >&2; exit 1; }
case "$(uname -s)/$(uname -m)" in
    Linux/x86_64|Linux/amd64) ;;
    *) fail "This release only includes a Linux AMD64 agent." ;;
esac
for tool in curl sha256sum tar xz mktemp; do
    command -v "$tool" >/dev/null || fail "Required tool missing: $tool"
done
run=()
if (( EUID != 0 )); then
    command -v sudo >/dev/null || fail "Run as root or install sudo."
    run=(sudo)
fi
tmp=$(mktemp -d /tmp/pingwaf-agent.XXXXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
tls=()
agent=(--mode agent --agent-bundle-dir "$tmp" --version "$1" --api-key-stdin --server-url "$6")
if [[ -n "$5" ]]; then
    printf "%s\n" "$5" > "$tmp/ca.pem"
    if [[ -n "$4" ]]; then tls+=(--cacert "$tmp/ca.pem"); fi
    if [[ "$7" == pin ]]; then agent+=(--server-ca-cert "$tmp/ca.pem"); fi
fi
if [[ -n "$4" && "$4" != pin ]]; then tls+=(--connect-to "$4"); fi
if [[ -n "$4" || "$3" == http://* ]]; then tls+=(--noproxy "*"); fi
if [[ -n "$8" ]]; then agent+=(--server-tls-name "$8"); fi
unset key
unset TAR_OPTIONS XZ_DEFAULTS XZ_OPT
printf "PingWAF agent key (hidden): " >&2
IFS= read -rs key || fail "Could not read the agent key."
printf "\n" >&2
[[ "$key" =~ ^pwk_[0-9a-f]{64}$ ]] || fail "Invalid agent key format."
status=$(printf "Authorization: Bearer %s\n" "$key" |
    curl -q --silent --show-error --globoff --connect-timeout 15 --max-time 600 \
    --header @- "${tls[@]}" --output "$tmp/agent.tar.xz" --write-out "%{http_code}" "$3") ||
    fail "Agent package download failed. Check the console URL, TLS certificate and network."
case "$status" in
    200) ;;
    401|403) fail "Agent key invalid, expired, revoked or missing agent permission." ;;
    404|503) fail "Matching agent package unavailable. Check the server build and version." ;;
    *) fail "Agent package download failed (HTTP $status)." ;;
esac
printf "%s  %s\n" "$2" "$tmp/agent.tar.xz" | sha256sum -c --status - ||
    fail "Agent package SHA-256 mismatch. Nothing was installed."
tar -xJf "$tmp/agent.tar.xz" -C "$tmp" --no-same-owner --no-same-permissions -- AGENT-INFO install.sh pingwaf-agent ||
    fail "Invalid agent package."
for f in AGENT-INFO install.sh pingwaf-agent; do
    [[ -f "$tmp/$f" && -s "$tmp/$f" && ! -L "$tmp/$f" ]] || fail "Invalid package member: $f"
done
printf "%s\n" "$key" | "${run[@]}" bash "$tmp/install.sh" "${agent[@]}"
