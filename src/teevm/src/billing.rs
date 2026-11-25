//! Prices and module storage leases. Pure functions of the request and the IC time, shared by the
//! canister and the x402 gateway so both compute the same price.
//!
//! Amounts are USDC base units: USDC has 6 decimals, so one unit is 10⁻⁶ USDC ($0.000001).
//! Times are IC time, nanoseconds since the Unix epoch.

use crate::{
    api::{ExtendStorageRequest, Operation, PrepareRequest, PublicKeyRequest, RunRequest},
    guest::GUEST_FUEL,
};

pub const DEPLOY_BASE_PRICE: u64 = 700_000;
/// $1.00 per MB, where 1 MB is 10⁶ bytes. That is exactly one base unit per byte, so the size
/// charge is prorated to the byte and never rounded.
pub const DEPLOY_PRICE_PER_BYTE: u64 = 1;
pub const PREPARE_PRICE: u64 = 10_000;
pub const PUBLIC_KEY_PRICE: u64 = 10_000;
pub const RUN_BASE_PRICE: u64 = 100_000;
pub const RUN_PRICE_PER_MEGA_FUEL: u64 = 10_000;
pub const STORAGE_PRICE_PER_DAY: u64 = 10_000;

pub const FUEL_PER_MEGA_FUEL: u64 = 1_000_000;
/// The largest fuel limit a run may declare: all of [`GUEST_FUEL`].
pub const MAX_MEGA_FUEL: u32 = (GUEST_FUEL / FUEL_PER_MEGA_FUEL) as u32;

pub const DAY_NS: u64 = 86_400 * 1_000_000_000;
/// Storage a paid deploy buys.
pub const DEPLOY_STORAGE_DAYS: u32 = 100;
/// Storage each paid `prepare` and `public_key` adds.
pub const ACCESS_STORAGE_DAYS: u32 = 1;
/// How long an expired module is kept, unusable, before it is deleted.
pub const GRACE_DAYS: u32 = 30;
/// A lease never reaches further than this past the current time.
pub const MAX_STORAGE_HORIZON_DAYS: u32 = 730;
/// How long a consumed payment ID is remembered. Far longer than an x402 authorization can stay
/// valid, so a payment that is forgotten can no longer be settled.
pub const PAYMENT_RETENTION_DAYS: u32 = 7;

pub fn deploy_price(wasm_len: usize) -> u64 {
    DEPLOY_BASE_PRICE + DEPLOY_PRICE_PER_BYTE * wasm_len as u64
}

/// The price of a run that declares `mega_fuel_limit`, used or not.
pub fn run_price(mega_fuel_limit: u32) -> u64 {
    RUN_BASE_PRICE + RUN_PRICE_PER_MEGA_FUEL * u64::from(mega_fuel_limit)
}

pub fn extend_storage_price(days: u32) -> u64 {
    STORAGE_PRICE_PER_DAY * u64::from(days)
}

pub fn days_ns(days: u32) -> u64 {
    u64::from(days) * DAY_NS
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaseState {
    /// Paid storage has not run out.
    Live,
    /// Storage ran out less than [`GRACE_DAYS`] ago. The module can be renewed but not used.
    Expired,
    /// Storage ran out at least [`GRACE_DAYS`] ago. The module is gone, whether or not the sweep
    /// has removed its bytes yet.
    Deleted,
}

pub fn lease_state(expires_at: u64, now: u64) -> LeaseState {
    if now < expires_at {
        LeaseState::Live
    } else if now < deleted_at(expires_at) {
        LeaseState::Expired
    } else {
        LeaseState::Deleted
    }
}

pub fn deleted_at(expires_at: u64) -> u64 {
    expires_at.saturating_add(days_ns(GRACE_DAYS))
}

pub fn horizon(now: u64) -> u64 {
    now.saturating_add(days_ns(MAX_STORAGE_HORIZON_DAYS))
}

/// Where an extension starts: the current expiry while the module is live, and now once it has
/// expired, so a renewal never buys days that have already passed.
fn extension_base(expires_at: u64, now: u64) -> u64 {
    expires_at.max(now)
}

/// The expiry after adding `days`, capped at the horizon. Never earlier than `expires_at`.
pub fn extended(expires_at: u64, now: u64, days: u32) -> u64 {
    extension_base(expires_at, now)
        .saturating_add(days_ns(days))
        .min(horizon(now))
        .max(expires_at)
}

/// Whole days an extension can add now without passing the horizon.
pub fn max_extension_days(expires_at: u64, now: u64) -> u32 {
    let room = horizon(now).saturating_sub(extension_base(expires_at, now)) / DAY_NS;
    u32::try_from(room).unwrap_or(u32::MAX)
}

/// Binds a payment to one request, so a retry with the same payment and the same request is
/// recognized, and the same payment for any other request is refused. `fields` are
/// length-prefixed, so no two field lists hash alike.
pub fn request_digest(operation: Operation, fields: &[&[u8]]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("teevm/v0/paid-request");
    hasher.update(operation.label().as_bytes());
    for field in fields {
        hasher.update(&(field.len() as u64).to_le_bytes());
        hasher.update(field);
    }
    *hasher.finalize().as_bytes()
}

/// `vk` is the module hash of the deployed bytes.
pub fn deploy_digest(vk: &[u8; 32]) -> [u8; 32] {
    request_digest(Operation::Deploy, &[vk])
}

pub fn prepare_digest(request: &PrepareRequest) -> [u8; 32] {
    request_digest(Operation::Prepare, &[&request.vk, &request.nonce])
}

pub fn public_key_digest(request: &PublicKeyRequest) -> [u8; 32] {
    request_digest(
        Operation::PublicKey,
        &[&request.vk, request.algorithm.path_segment().as_bytes()],
    )
}

pub fn run_digest(request: &RunRequest) -> [u8; 32] {
    let public_input = request.public_input.as_deref();
    request_digest(
        Operation::Run,
        &[
            &request.vk,
            &request.nonce,
            &request.encrypted_input,
            &[u8::from(public_input.is_some())],
            public_input.unwrap_or_default().as_bytes(),
            request.algorithm.path_segment().as_bytes(),
            &request.mega_fuel_limit.to_le_bytes(),
        ],
    )
}

pub fn extend_storage_digest(request: &ExtendStorageRequest) -> [u8; 32] {
    request_digest(Operation::ExtendStorage, &[&request.vk, &request.days.to_le_bytes()])
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000 * 1_000_000_000;

    #[test]
    fn prices_match_the_rate_card() {
        assert_eq!(deploy_price(0), 700_000);
        assert_eq!(deploy_price(1_000_000), 1_700_000, "1 MB is 10^6 bytes");
        assert_eq!(deploy_price(1_500_001), 2_200_001, "no rounding, one unit per byte");
        assert_eq!(deploy_price(2 * 1024 * 1024), 2_797_152);
        assert_eq!(PREPARE_PRICE, 10_000);
        assert_eq!(PUBLIC_KEY_PRICE, 10_000);
        assert_eq!(MAX_MEGA_FUEL, 300);
        assert_eq!(run_price(1), 110_000);
        assert_eq!(run_price(MAX_MEGA_FUEL), 3_100_000, "a run costs at most $3.10");
        assert_eq!(extend_storage_price(1), 10_000);
        assert_eq!(extend_storage_price(365), 3_650_000);
    }

    #[test]
    fn a_lease_is_live_then_expired_then_deleted() {
        let expires_at = NOW + DAY_NS;
        assert_eq!(lease_state(expires_at, NOW), LeaseState::Live);
        assert_eq!(lease_state(expires_at, expires_at - 1), LeaseState::Live);
        assert_eq!(lease_state(expires_at, expires_at), LeaseState::Expired);
        assert_eq!(deleted_at(expires_at), expires_at + 30 * DAY_NS);
        assert_eq!(lease_state(expires_at, deleted_at(expires_at) - 1), LeaseState::Expired);
        assert_eq!(lease_state(expires_at, deleted_at(expires_at)), LeaseState::Deleted);
    }

    #[test]
    fn extensions_add_to_a_live_lease_and_restart_an_expired_one() {
        let live = NOW + 10 * DAY_NS;
        assert_eq!(extended(live, NOW, 5), live + 5 * DAY_NS);

        let expired = NOW - 10 * DAY_NS;
        assert_eq!(extended(expired, NOW, 5), NOW + 5 * DAY_NS);
        assert_eq!(extended(expired, NOW, 0), NOW);
    }

    #[test]
    fn extensions_stop_at_the_horizon() {
        let horizon = NOW + 730 * DAY_NS;
        assert_eq!(max_extension_days(NOW, NOW), 730);
        assert_eq!(max_extension_days(NOW + 700 * DAY_NS, NOW), 30);
        assert_eq!(max_extension_days(NOW + 700 * DAY_NS + 1, NOW), 29);
        assert_eq!(max_extension_days(horizon, NOW), 0);
        assert_eq!(max_extension_days(NOW - 5 * DAY_NS, NOW), 730);

        assert_eq!(extended(NOW + 700 * DAY_NS, NOW, 100), horizon);
        assert_eq!(extended(horizon, NOW, 1), horizon);
        assert_eq!(
            extended(horizon, NOW - DAY_NS, 1),
            horizon,
            "an extension never shortens a lease"
        );
    }

    #[test]
    fn request_digests_separate_operations_and_fields() {
        let base = request_digest(Operation::Prepare, &[b"vk", b"nonce"]);
        assert_eq!(base, request_digest(Operation::Prepare, &[b"vk", b"nonce"]));
        assert_ne!(base, request_digest(Operation::PublicKey, &[b"vk", b"nonce"]));
        assert_ne!(base, request_digest(Operation::Prepare, &[b"vkn", b"once"]));
        assert_ne!(base, request_digest(Operation::Prepare, &[b"vk", b"nonce", b""]));
    }
}
