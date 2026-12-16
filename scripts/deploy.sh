#!/usr/bin/env bash
# Deploys teeVM and the ledger to mainnet. With no canister names, that is both.
# Canisters already recorded in .icp/data/mappings/production.ids.json are upgraded
# in place when compatible. A canister that is not recorded yet is created on the
# public confidential subnet. --subnet applies only at creation, so a canister that
# already exists stays where it is.
#
# Reinstalling the ledger is always refused: it would wipe balances and history.
# Before deploying teeVM, this script inspects the deployed canister's candid:service
# metadata. A pre-hedge or pre-nonce teeVM (missing `provision` or `signing_nonce`),
# or a stable format 1 teeVM (those methods present, `previous_hash` absent), cannot
# be upgraded in place. Upgrade is refused and `--mode reinstall teevm` is required
# (followed by provisioning S and redeploying modules). Reinstalling a teeVM canister
# whose service already has `previous_hash` is refused to preserve stable memory.
#
# Stop teeVM and wait until it is stopped, so no run is in flight. Then upgrade the
# ledger, then upgrade or reinstall teeVM:
#   icp canister stop -e production teevm
#   ./scripts/deploy.sh ledger && ./scripts/deploy.sh teevm
set -euo pipefail
cd "$(dirname "$0")/.."

# icp.yaml cannot record a subnet. Without --subnet, icp deploy picks one.
subnet=re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae

mode=
icp_args=()
targets=()
expect_value=
end_of_options=0

for arg in "$@"; do
    if [[ -n "$expect_value" ]]; then
        case "$expect_value" in
            mode) mode=$arg ;;
            icp) icp_args+=("$arg") ;;
        esac
        expect_value=
        continue
    fi

    if (( end_of_options )); then
        targets+=("$arg")
        continue
    fi

    case "$arg" in
        --)
            end_of_options=1
            ;;
        --subnet|--subnet=*|--engine|--engine=*|-e|-e*|--environment|--environment=*)
            printf 'refusing %s\nmainnet deploy is: icp deploy -e production --subnet %s\n' "$arg" "$subnet" >&2
            exit 1
            ;;
        --mode|-m)
            expect_value=mode
            ;;
        --mode=*)
            mode=${arg#--mode=}
            ;;
        -m?*)
            mode=${arg#-m}
            ;;
        --identity|--identity-password-file|--project-root)
            icp_args+=("$arg")
            expect_value=icp
            ;;
        --identity=*|--identity-password-file=*|--project-root=*)
            icp_args+=("$arg")
            ;;
        --cycles|--args|--args-file|--args-format|-n|--network|--subnet-type|--log-level)
            expect_value=skip
            ;;
        -*)
            ;;
        *)
            targets+=("$arg")
            ;;
    esac
done

targets_teevm=0
targets_ledger=0
targets_other=0
if (( ${#targets[@]} == 0 )); then
    targets_teevm=1
    targets_ledger=1
else
    for target in "${targets[@]}"; do
        case "$target" in
            teevm) targets_teevm=1 ;;
            ledger) targets_ledger=1 ;;
            signer)
                printf 'refusing to deploy signer\n' >&2
                exit 1
                ;;
            *) targets_other=1 ;;
        esac
    done
fi

if [[ "$mode" == "reinstall" ]] && (( targets_ledger || targets_other || !targets_teevm )); then
    printf 'refusing --mode reinstall\nreinstall is only permitted for teevm alone when migrating from a pre-hedge, pre-nonce, or stable format 1 service; ledger must never be reinstalled\n' >&2
    exit 1
fi

teevm_recorded=0
if [[ -f .icp/data/mappings/production.ids.json ]]; then
    if python3 -c '
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
sys.exit(0 if isinstance(data.get("teevm"), str) and data["teevm"].strip() else 1)
' .icp/data/mappings/production.ids.json; then
        teevm_recorded=1
    fi
fi

if (( targets_teevm )); then
    if (( !teevm_recorded )); then
        if [[ "$mode" == "reinstall" ]]; then
            printf 'refusing --mode reinstall\nteevm is not recorded in .icp/data/mappings/production.ids.json yet; omit --mode reinstall for a fresh install\n' >&2
            exit 1
        fi
    else
        err_file=$(mktemp "${TMPDIR:-/tmp}/teevm-deploy-check.XXXXXX")
        trap 'rm -f "$err_file"' EXIT

        if candid=$(icp canister metadata -e production "${icp_args[@]+"${icp_args[@]}"}" teevm candid:service 2>"$err_file") && [[ -n "$candid" ]]; then
            stripped=$(printf '%s\n' "$candid" | sed 's|//.*||')
            has_provision=0
            has_signing_nonce=0
            has_previous_hash=0
            if printf '%s\n' "$stripped" | grep -Eq '(^|[^[:alnum:]_])provision[[:space:]]*:'; then
                has_provision=1
            fi
            if printf '%s\n' "$stripped" | grep -Eq '(^|[^[:alnum:]_])signing_nonce[[:space:]]*:'; then
                has_signing_nonce=1
            fi
            if printf '%s\n' "$stripped" | grep -Eq '(^|[^[:alnum:]_])previous_hash[[:space:]]*:'; then
                has_previous_hash=1
            fi

            if (( has_provision && has_signing_nonce && has_previous_hash )); then
                if [[ "$mode" == "reinstall" ]]; then
                    printf 'refusing --mode reinstall\ndeployed teevm already stores previous_hash; upgrade in place to keep stable memory\n' >&2
                    exit 1
                fi
            elif (( has_provision && has_signing_nonce )); then
                if [[ "$mode" != "reinstall" ]]; then
                    printf 'refusing in-place upgrade of teevm\ndeployed teevm is stable format 1 (candid:service has provision and signing_nonce, and no previous_hash)\nreinstall teevm instead, then provision S and redeploy modules:\n  %s --mode reinstall teevm\n' "$0" >&2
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

        rm -f "$err_file"
        trap - EXIT
    fi
fi

exec icp deploy -e production --subnet "$subnet" "$@"
