#!/usr/bin/env bash
# Deploys teeVM and the ledger to mainnet. With no canister names, that is both.
# A new canister is created on the public confidential subnet. --subnet applies
# only at creation, so a canister that already exists stays where it is.
set -euo pipefail
cd "$(dirname "$0")/.."

# icp.yaml cannot record a subnet. Without --subnet, icp deploy picks one.
subnet=re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae

for arg in "$@"; do
    case "$arg" in
        --subnet|--subnet=*|--engine|--engine=*|-e|-e*|--environment|--environment=*)
            printf 'refusing %s\nmainnet deploy is: icp deploy -e production --subnet %s\n' "$arg" "$subnet" >&2
            exit 1
            ;;
    esac
done

exec icp deploy -e production --subnet "$subnet" "$@"
