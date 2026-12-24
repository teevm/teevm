#!/usr/bin/env bash
# Deploys teeVM, ledger, or signer to mainnet. With no canister names, deploys
# teevm and ledger only; signer is always explicit and upgrade-only.
#
# Reinstalling ledger or signer is always refused: ledger holds balances and
# history, and signer holds S in stable memory (a reinstall wipes S and changes
# every FN-DSA key). Signer requires being recorded in
# .icp/data/mappings/production.ids.json, an already-installed live module, and
# --mode upgrade.
#
# Stop teeVM and wait until it is stopped before upgrading ledger or teeVM:
#   icp canister stop -e production teevm
#   ./scripts/deploy.sh ledger && ./scripts/deploy.sh teevm
#
# To upgrade signer (keep a snapshot first):
#   ./scripts/deploy.sh --mode upgrade signer
set -euo pipefail
cd "$(dirname "$0")/.."

subnet=re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae

mode=
saw_reinstall=0
project_root=.
icp_args=()
deploy_args=()
targets=()
expect_value=
expect_flag=
end_of_options=0

record_mode() {
    mode=$1
    if [[ "$mode" == "reinstall" ]]; then
        saw_reinstall=1
    fi
}

for arg in "$@"; do
    if [[ -n "$expect_value" ]]; then
        case "$expect_value" in
            mode)
                record_mode "$arg"
                ;;
            icp)
                icp_args+=("$arg")
                deploy_args+=("$arg")
                ;;
            project_root)
                icp_args+=("$arg")
                deploy_args+=("$arg")
                project_root=$arg
                ;;
            deploy)
                deploy_args+=("$arg")
                ;;
        esac
        expect_value=
        expect_flag=
        continue
    fi

    if (( end_of_options )); then
        if [[ "$arg" == -* ]]; then
            printf 'refusing invalid canister target %s\n' "$arg" >&2
            exit 1
        fi
        targets+=("$arg")
        continue
    fi

    case "$arg" in
        --)
            end_of_options=1
            ;;
        --subnet|--subnet=*|--subnet-type|--subnet-type=*|--engine|--engine=*|-e|-e*|--environment|--environment=*|-n|-n*|--network|--network=*)
            printf 'refusing %s\nmainnet deploy is: icp deploy -e production --subnet %s\n' "$arg" "$subnet" >&2
            exit 1
            ;;
        --mode|-m)
            expect_value=mode
            expect_flag=$arg
            ;;
        --mode=*)
            record_mode "${arg#--mode=}"
            ;;
        -m=*)
            record_mode "${arg#-m=}"
            ;;
        -m?*)
            record_mode "${arg#-m}"
            ;;
        --project-root)
            icp_args+=("$arg")
            deploy_args+=("$arg")
            expect_value=project_root
            expect_flag=$arg
            ;;
        --project-root=*)
            icp_args+=("$arg")
            deploy_args+=("$arg")
            project_root=${arg#--project-root=}
            ;;
        --identity|--identity-password-file)
            icp_args+=("$arg")
            deploy_args+=("$arg")
            expect_value=icp
            expect_flag=$arg
            ;;
        --identity=*|--identity-password-file=*)
            icp_args+=("$arg")
            deploy_args+=("$arg")
            ;;
        --cycles|--args|--args-file|--args-format|--log-level)
            deploy_args+=("$arg")
            expect_value=deploy
            expect_flag=$arg
            ;;
        --cycles=*|--args=*|--args-file=*|--args-format=*|--log-level=*)
            deploy_args+=("$arg")
            ;;
        --yes|-y|--debug|--verbose|-v|--quiet|-q)
            deploy_args+=("$arg")
            ;;
        -*)
            printf 'refusing unrecognized option %s\n' "$arg" >&2
            exit 1
            ;;
        *)
            targets+=("$arg")
            ;;
    esac
done

if [[ -n "$expect_value" ]]; then
    printf 'refusing %s without a value\n' "$expect_flag" >&2
    exit 1
fi

if [[ -n "$mode" ]]; then
    case "$mode" in
        auto|install|reinstall|upgrade) ;;
        *)
            printf 'refusing unrecognized --mode value %s\n' "$mode" >&2
            exit 1
            ;;
    esac
fi

targets_teevm=0
targets_ledger=0
targets_signer=0
targets_other=0
if (( ${#targets[@]} == 0 )); then
    targets_teevm=1
    targets_ledger=1
else
    for target in "${targets[@]}"; do
        case "$target" in
            teevm) targets_teevm=1 ;;
            ledger) targets_ledger=1 ;;
            signer) targets_signer=1 ;;
            *) targets_other=1 ;;
        esac
    done
fi

if [[ "$mode" == "reinstall" || "$saw_reinstall" -eq 1 ]] && (( targets_ledger || targets_signer || targets_other || !targets_teevm )); then
    printf 'refusing --mode reinstall\nreinstall is only permitted for teevm alone when migrating from a pre-hedge or pre-nonce format; ledger and signer must never be reinstalled\n' >&2
    exit 1
fi

ids_file="${project_root}/.icp/data/mappings/production.ids.json"

is_recorded() {
    local canister="$1"
    [[ -f "$ids_file" ]] || return 1
    python3 -c '
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as f:
        data = json.load(f)
except Exception:
    sys.exit(1)
val = data.get(sys.argv[2]) if isinstance(data, dict) else None
sys.exit(0 if isinstance(val, str) and val.strip() else 1)
' "$ids_file" "$canister"
}

err_file=
cleanup_err_file() {
    if [[ -n "$err_file" ]]; then
        rm -f "$err_file"
    fi
}
trap cleanup_err_file EXIT

ensure_err_file() {
    if [[ -z "$err_file" ]]; then
        err_file=$(mktemp "${TMPDIR:-/tmp}/teevm-deploy-check.XXXXXX")
    fi
}

if (( targets_signer )); then
    if ! is_recorded signer; then
        printf 'refusing to deploy signer\nsigner is not recorded in %s; refusing to create or install signer\n' "$ids_file" >&2
        exit 1
    fi
    if [[ "$mode" != "upgrade" ]]; then
        printf 'refusing to deploy signer\nsigner is upgrade-only so stable memory and S cannot be wiped; pass --mode upgrade:\n  %s --mode upgrade signer\n' "$0" >&2
        exit 1
    fi

    ensure_err_file
    if ! status_json=$(icp canister status -e production "${icp_args[@]+"${icp_args[@]}"}" signer --json 2>"$err_file"); then
        status_err=$(cat "$err_file")
        printf 'could not inspect deployed signer before deploy; refusing to deploy blindly\n%s\n' "$status_err" >&2
        exit 1
    fi

    set +e
    printf '%s' "$status_json" | python3 -c '
import json, sys
try:
    data = json.load(sys.stdin)
except Exception:
    sys.exit(2)
if not isinstance(data, dict) or "module_hash" not in data:
    sys.exit(2)
mh = data["module_hash"]
if mh is None or mh == "" or mh == []:
    sys.exit(1)
if isinstance(mh, str):
    sys.exit(0 if mh.strip() else 1)
if isinstance(mh, list):
    sys.exit(0 if len(mh) > 0 else 1)
sys.exit(2)
'
    signer_status_rc=$?
    set -e

    if (( signer_status_rc == 1 )); then
        printf 'refusing to deploy signer\nsigner has no installed module; only in-place upgrades of the installed signer are permitted\n' >&2
        exit 1
    elif (( signer_status_rc != 0 )); then
        printf 'could not inspect deployed signer before deploy; unexpected canister status payload\n' >&2
        exit 1
    fi
fi

if (( targets_teevm )); then
    if ! is_recorded teevm; then
        if [[ "$mode" == "reinstall" ]]; then
            printf 'refusing --mode reinstall\nteevm is not recorded in %s yet; omit --mode reinstall for a fresh install\n' "$ids_file" >&2
            exit 1
        fi
    else
        ensure_err_file

        if candid=$(icp canister metadata -e production "${icp_args[@]+"${icp_args[@]}"}" teevm candid:service 2>"$err_file") && [[ -n "$candid" ]]; then
            stripped=$(printf '%s\n' "$candid" | sed 's|//.*||')
            has_provision=0
            has_signing_nonce=0
            if printf '%s\n' "$stripped" | grep -Eq '(^|[^[:alnum:]_])provision[[:space:]]*:'; then
                has_provision=1
            fi
            if printf '%s\n' "$stripped" | grep -Eq '(^|[^[:alnum:]_])signing_nonce[[:space:]]*:'; then
                has_signing_nonce=1
            fi

            if (( has_provision && has_signing_nonce )); then
                if [[ "$mode" == "reinstall" ]]; then
                    printf 'refusing --mode reinstall\ndeployed teevm already uses the current hedged nonce-derived format; upgrade in place to keep stable memory\n' >&2
                    exit 1
                fi
            else
                if [[ "$mode" != "reinstall" ]]; then
                    old_kind="pre-nonce"
                    if (( !has_provision )); then
                        old_kind="pre-hedge"
                    fi
                    printf 'refusing in-place upgrade of teevm\ndeployed teevm uses an incompatible %s format (missing provision or signing_nonce in candid:service)\nreinstall teevm instead, then provision S and redeploy modules:\n  %s --mode reinstall teevm\n' "$old_kind" "$0" >&2
                    exit 1
                fi
            fi
        else
            meta_err=$(cat "$err_file")
            if status_json=$(icp canister status -e production "${icp_args[@]+"${icp_args[@]}"}" teevm --json 2>"$err_file"); then
                if printf '%s' "$status_json" | python3 -c '
import json, sys
data = json.load(sys.stdin)
if not isinstance(data, dict) or "module_hash" not in data:
    sys.exit(2)
mh = data["module_hash"]
sys.exit(0 if mh is None or mh == "" or mh == [] else 1)
'; then
                    if [[ "$mode" == "reinstall" ]]; then
                        printf 'refusing --mode reinstall\nteevm has no installed module yet; omit --mode reinstall to install\n' >&2
                        exit 1
                    fi
                else
                    printf 'could not read candid:service metadata from deployed teevm; refusing to deploy blindly\n%s\n' "$meta_err" >&2
                    exit 1
                fi
            else
                status_err=$(cat "$err_file")
                printf 'could not inspect deployed teevm before deploy; refusing to deploy blindly\nmetadata error: %s\nstatus error: %s\n' "$meta_err" "$status_err" >&2
                exit 1
            fi
        fi
    fi
fi

if [[ -n "$mode" ]]; then
    deploy_args+=(--mode "$mode")
fi

if (( ${#targets[@]} == 0 )); then
    resolved_targets=(teevm ledger)
else
    resolved_targets=("${targets[@]}")
fi

cleanup_err_file
trap - EXIT

exec icp deploy -e production --subnet "$subnet" "${deploy_args[@]+"${deploy_args[@]}"}" "${resolved_targets[@]}"
