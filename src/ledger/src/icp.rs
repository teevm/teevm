//! Buying credits with ICP through ICRC-2: the caller approves the ledger canister, which then
//! takes the payment with `transfer_from`.

use candid::{CandidType, Deserialize, Nat, Principal};
use ic_cdk::call::Call;
use teevm_ledger_api::{Asset, Error, PurchaseResult};

use crate::payments;

#[derive(CandidType, Deserialize, Clone, Debug)]
struct Account {
    owner: Principal,
    subaccount: Option<Vec<u8>>,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
struct TransferFromArgs {
    spender_subaccount: Option<Vec<u8>>,
    from: Account,
    to: Account,
    amount: Nat,
    fee: Option<Nat>,
    memo: Option<Vec<u8>>,
    created_at_time: Option<u64>,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
enum TransferFromError {
    BadFee { expected_fee: Nat },
    BadBurn { min_burn_amount: Nat },
    InsufficientFunds { balance: Nat },
    InsufficientAllowance { allowance: Nat },
    TooOld,
    CreatedInFuture { ledger_time: u64 },
    Duplicate { duplicate_of: Nat },
    TemporarilyUnavailable,
    GenericError { error_code: Nat, message: String },
}

/// Takes `amount` e8s from the caller into the ledger canister's own ICP account, then credits the
/// caller at the rate quoted before the transfer.
pub async fn buy(amount: Nat) -> PurchaseResult {
    let buyer = payments::buyer()?;
    let icp = payments::config()
        .icp
        .ok_or_else(|| Error::NotAccepted("ICP payments are not configured".to_string()))?;
    let e8s = u128::try_from(&amount.0).map_err(|_| Error::InvalidArgument(format!("{amount} e8s is too large")))?;
    let credited = payments::quote(Asset::Icp, e8s)?;
    if credited == 0 {
        return Err(Error::InvalidArgument(format!(
            "{amount} e8s buys less than a microcent"
        )));
    }
    // Checked before the ICP moves. Afterwards the credit can fail only if the balance grows past
    // i64::MAX microcents (about $92 billion) while the transfer is in flight.
    payments::check_credit(buyer, credited)?;

    let args = TransferFromArgs {
        spender_subaccount: None,
        from: Account {
            owner: buyer,
            subaccount: None,
        },
        to: Account {
            owner: ic_cdk::api::canister_self(),
            subaccount: None,
        },
        amount,
        fee: None,
        memo: None,
        created_at_time: None,
    };
    // An unbounded wait always learns whether the transfer happened.
    let result: Result<Nat, TransferFromError> = Call::unbounded_wait(icp.ledger, "icrc2_transfer_from")
        .with_arg(args)
        .await
        .map_err(|error| Error::PaymentFailed(format!("the ICP ledger call failed: {error}")))?
        .candid()
        .map_err(|error| Error::PaymentFailed(format!("the ICP ledger replied with an unexpected type: {error}")))?;
    result.map_err(|error| Error::PaymentFailed(format!("the ICP transfer failed: {error:?}")))?;
    payments::credit(buyer, credited)
}
