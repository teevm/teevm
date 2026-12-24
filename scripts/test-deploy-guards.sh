#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

work=$(mktemp -d "${TMPDIR:-/tmp}/teevm-deploy-guards-test.XXXXXX")
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/bin"
cat > "$work/bin/icp" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$MOCK_ICP_LOG"
case "${1:-}" in
    canister)
        sub="${2:-}"
        case "$sub" in
            status)
                if [[ "${MOCK_STATUS_EXIT:-0}" -ne 0 ]]; then
                    printf '%s\n' "${MOCK_STATUS_ERR:-status failed}" >&2
                    exit "${MOCK_STATUS_EXIT}"
                fi
                printf '%s\n' "${MOCK_STATUS_JSON:-"{}"}"
                ;;
            metadata)
                if [[ "${MOCK_META_EXIT:-0}" -ne 0 ]]; then
                    printf '%s\n' "${MOCK_META_ERR:-metadata failed}" >&2
                    exit "${MOCK_META_EXIT}"
                fi
                printf '%s\n' "${MOCK_META_CANDID:-service : { provision : (blob) -> (); run : (record { signing_nonce : blob }) -> (); }}"
                ;;
            *)
                exit 1
                ;;
        esac
        ;;
    deploy)
        exit 0
        ;;
    *)
        exit 1
        ;;
esac
EOF
chmod 0755 "$work/bin/icp"

export PATH="$work/bin:$PATH"
log_file="$work/icp.log"
export MOCK_ICP_LOG="$log_file"
DEFAULT_STATUS_JSON='{"module_hash":"0xf065f7c87073bb5c621b3fce2a5858daa770351d5acda17eb453e668559079c8"}'

run_expect_fail() {
    local label="$1"
    local expected_msg="$2"
    shift 2
    : > "$log_file"
    set +e
    out=$(
        MOCK_STATUS_EXIT="${CASE_STATUS_EXIT:-0}" \
        MOCK_STATUS_JSON="${CASE_STATUS_JSON:-$DEFAULT_STATUS_JSON}" \
        MOCK_META_EXIT="${CASE_META_EXIT:-0}" \
        ./scripts/deploy.sh "$@" 2>&1
    )
    rc=$?
    set -e
    if (( rc == 0 )); then
        printf 'FAIL [%s]: expected non-zero exit, got 0\n%s\n' "$label" "$out" >&2
        exit 1
    fi
    if [[ "$out" != *"$expected_msg"* ]]; then
        printf 'FAIL [%s]: expected stderr containing %q, got:\n%s\n' "$label" "$expected_msg" "$out" >&2
        exit 1
    fi
    if grep -q '^deploy ' "$log_file"; then
        printf 'FAIL [%s]: icp deploy was invoked on rejected command\nlog:\n%s\n' "$label" "$(cat "$log_file")" >&2
        exit 1
    fi
}

run_expect_ok() {
    local label="$1"
    shift
    : > "$log_file"
    set +e
    out=$(
        MOCK_STATUS_EXIT="${CASE_STATUS_EXIT:-0}" \
        MOCK_STATUS_JSON="${CASE_STATUS_JSON:-$DEFAULT_STATUS_JSON}" \
        MOCK_META_EXIT="${CASE_META_EXIT:-0}" \
        ./scripts/deploy.sh "$@" 2>&1
    )
    rc=$?
    set -e
    if (( rc != 0 )); then
        printf 'FAIL [%s]: expected exit 0, got %d\n%s\n' "$label" "$rc" "$out" >&2
        exit 1
    fi
}

run_expect_fail "reinstall signer" "refusing --mode reinstall" --mode reinstall signer
run_expect_fail "reinstall= signer" "refusing --mode reinstall" --mode=reinstall signer
run_expect_fail "-m reinstall signer" "refusing --mode reinstall" -m reinstall signer
run_expect_fail "-mreinstall signer" "refusing --mode reinstall" -mreinstall signer
run_expect_fail "-m=reinstall signer" "refusing --mode reinstall" -m=reinstall signer
run_expect_fail "reinstall then upgrade signer" "refusing --mode reinstall" --mode reinstall --mode upgrade signer
run_expect_fail "reinstall default" "refusing --mode reinstall" --mode reinstall
run_expect_fail "reinstall ledger" "refusing --mode reinstall" --mode reinstall ledger
run_expect_fail "reinstall teevm signer" "refusing --mode reinstall" --mode reinstall teevm signer
run_expect_fail "reinstall current teevm" "refusing --mode reinstall" --mode reinstall teevm

run_expect_fail "unparsed option after --" "refusing invalid canister target --mode" --mode upgrade signer -- --mode reinstall
run_expect_fail "unrecognized option" "refusing unrecognized option --unknown" --mode upgrade --unknown signer
run_expect_fail "missing mode value" "refusing --mode without a value" signer --mode
run_expect_fail "unrecognized mode value" "refusing unrecognized --mode value bogus" --mode bogus signer
run_expect_fail "reject environment override" "refusing -e" -e local --mode upgrade signer
run_expect_fail "reject network override" "refusing --network" --network local --mode upgrade signer
run_expect_fail "reject subnet-type override" "refusing --subnet-type" --subnet-type fiduciary --mode upgrade signer

run_expect_fail "signer without mode" "pass --mode upgrade" signer
run_expect_fail "signer auto mode" "pass --mode upgrade" --mode auto signer
run_expect_fail "signer install mode" "pass --mode upgrade" --mode install signer

no_signer_root="$work/no-signer"
mkdir -p "$no_signer_root/.icp/data/mappings"
cat > "$no_signer_root/.icp/data/mappings/production.ids.json" <<'EOF'
{
  "ledger": "thdmq-qqaaa-aaaay-aae4a-cai",
  "teevm": "tacke-5iaaa-aaaay-aae4q-cai"
}
EOF
run_expect_fail "signer missing from ids" "signer is not recorded" --project-root "$no_signer_root" --mode upgrade signer

empty_signer_root="$work/empty-signer"
mkdir -p "$empty_signer_root/.icp/data/mappings"
cat > "$empty_signer_root/.icp/data/mappings/production.ids.json" <<'EOF'
{
  "ledger": "thdmq-qqaaa-aaaay-aae4a-cai",
  "signer": "   ",
  "teevm": "tacke-5iaaa-aaaay-aae4q-cai"
}
EOF
run_expect_fail "signer blank in ids" "signer is not recorded" --project-root "$empty_signer_root" --mode upgrade signer

(CASE_STATUS_JSON='{"module_hash":null}' run_expect_fail "signer null module_hash" "signer has no installed module" --mode upgrade signer)
(CASE_STATUS_JSON='{"module_hash":""}' run_expect_fail "signer empty module_hash" "signer has no installed module" --mode upgrade signer)
(CASE_STATUS_JSON='{"module_hash":[]}' run_expect_fail "signer empty list module_hash" "signer has no installed module" --mode upgrade signer)
(CASE_STATUS_JSON='{"status":"running"}' run_expect_fail "signer missing module_hash" "unexpected canister status payload" --mode upgrade signer)
(CASE_STATUS_JSON='not-json' run_expect_fail "signer malformed status json" "unexpected canister status payload" --mode upgrade signer)
(CASE_STATUS_EXIT=1 run_expect_fail "signer status error" "could not inspect deployed signer" --mode upgrade signer)

run_expect_ok "signer upgrade hex module_hash" --mode upgrade signer
grep -qx 'canister status -e production signer --json' "$log_file" || {
    printf 'FAIL: expected signer status inspection\nlog:\n%s\n' "$(cat "$log_file")" >&2
    exit 1
}
grep -qx 'deploy -e production --subnet re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae --mode upgrade signer' "$log_file" || {
    printf 'FAIL: unexpected signer deploy invocation\nlog:\n%s\n' "$(cat "$log_file")" >&2
    exit 1
}

(
    CASE_STATUS_JSON='{"module_hash":[240,101,247,200]}'
    run_expect_ok "signer -m upgrade array module_hash" -m upgrade signer
    grep -qx 'deploy -e production --subnet re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae --mode upgrade signer' "$log_file" || {
        printf 'FAIL: unexpected signer -m upgrade invocation\nlog:\n%s\n' "$(cat "$log_file")" >&2
        exit 1
    }
)

run_expect_ok "signer --mode=upgrade" --mode=upgrade signer

run_expect_ok "signer before --mode upgrade" signer --mode upgrade
grep -qx 'deploy -e production --subnet re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae --mode upgrade signer' "$log_file" || {
    printf 'FAIL: unexpected signer-first deploy invocation\nlog:\n%s\n' "$(cat "$log_file")" >&2
    exit 1
}

run_expect_ok "combined teevm and signer upgrade" --mode upgrade teevm signer
grep -qx 'canister status -e production signer --json' "$log_file" || {
    printf 'FAIL: expected signer status inspection on combined target\nlog:\n%s\n' "$(cat "$log_file")" >&2
    exit 1
}
grep -qx 'canister metadata -e production teevm candid:service' "$log_file" || {
    printf 'FAIL: expected teevm metadata inspection on combined target\nlog:\n%s\n' "$(cat "$log_file")" >&2
    exit 1
}
grep -qx 'deploy -e production --subnet re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae --mode upgrade teevm signer' "$log_file" || {
    printf 'FAIL: unexpected combined upgrade invocation\nlog:\n%s\n' "$(cat "$log_file")" >&2
    exit 1
}

run_expect_ok "default targets exclude signer"
grep -qx 'deploy -e production --subnet re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae teevm ledger' "$log_file" || {
    printf 'FAIL: default deploy did not target teevm ledger only\nlog:\n%s\n' "$(cat "$log_file")" >&2
    exit 1
}

run_expect_ok "default targets with --identity exclude signer" --identity ops
grep -qx 'deploy -e production --subnet re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae --identity ops teevm ledger' "$log_file" || {
    printf 'FAIL: default deploy with --identity did not target teevm ledger only\nlog:\n%s\n' "$(cat "$log_file")" >&2
    exit 1
}

echo "deploy guards ok"
