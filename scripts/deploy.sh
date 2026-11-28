#!/usr/bin/env bash
# Deploys teeVM and the ledger to mainnet. With no canister names, that is both.
# Canisters already recorded in .icp/data/mappings/production.ids.json are upgraded
# in place. A canister that is not recorded yet is created on the public confidential
# subnet. --subnet applies only at creation, so a canister that already exists stays
# where it is. Reinstall is refused: it would wipe stable memory.
#
# Upgrade the ledger before teeVM. A run debits its reservation with `charge` and does
# not probe for `credit`. `./scripts/deploy.sh teevm` alone leaves an older ledger whose
# `charge` still applies below zero and which cannot credit the unused part back, so the
# whole reservation stays.
#   ./scripts/deploy.sh ledger && ./scripts/deploy.sh teevm
set -euo pipefail
cd "$(dirname "$0")/.."

# icp.yaml cannot record a subnet. Without --subnet, icp deploy picks one.
subnet=re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae

previous=
for arg in "$@"; do
    case "$arg" in
        --subnet|--subnet=*|--engine|--engine=*|-e|-e*|--environment|--environment=*)
            printf 'refusing %s\nmainnet deploy is: icp deploy -e production --subnet %s\n' "$arg" "$subnet" >&2
            exit 1
            ;;
        --mode=reinstall)
            printf 'refusing %s\n%s upgrades an existing canister and keeps its stable memory\n' "$arg" "$0" >&2
            exit 1
            ;;
        reinstall)
            if [[ "$previous" == "--mode" ]]; then
                printf 'refusing --mode reinstall\n%s upgrades an existing canister and keeps its stable memory\n' "$0" >&2
                exit 1
            fi
            ;;
    esac
    previous=$arg
done

exec icp deploy -e production --subnet "$subnet" "$@"
