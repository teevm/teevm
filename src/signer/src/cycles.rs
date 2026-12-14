use std::cell::Cell;

use crate::Fail;

pub const CYCLE_FLOOR: u128 = 1_000_000_000_000;

thread_local! {
    static PENDING: Cell<u128> = const { Cell::new(0) };
}

/// Cycles this execution has promised to spend on a management call that has not finished.
/// Dropped when the call returns, including the error path. A later call sees the sum.
pub struct CycleHold(u128);

impl CycleHold {
    pub fn reserve(spend: u128) -> Result<Self, Fail> {
        let balance = ic_cdk::api::canister_liquid_cycle_balance();
        let pending = PENDING.with(Cell::get);
        let next = pending.saturating_add(spend);
        reserve_ok(balance, next)?;
        PENDING.with(|slot| slot.set(next));
        Ok(Self(spend))
    }
}

impl Drop for CycleHold {
    fn drop(&mut self) {
        PENDING.with(|slot| slot.set(slot.get().saturating_sub(self.0)));
    }
}

pub fn reserve_ok(balance: u128, spend: u128) -> Result<(), Fail> {
    if balance < CYCLE_FLOOR.saturating_add(spend) {
        Err(Fail::Floor)
    } else {
        Ok(())
    }
}

pub fn attached_ok(balance: u128, available: u128, cost: u128) -> Result<(), Fail> {
    reserve_ok(balance, 0)?;
    if available < cost { Err(Fail::Cycles) } else { Ok(()) }
}

pub fn accept_attached(cost: u128) -> Result<(), Fail> {
    let balance = ic_cdk::api::canister_liquid_cycle_balance();
    let available = ic_cdk::api::msg_cycles_available();
    attached_ok(balance, available, cost)?;
    let accepted = ic_cdk::api::msg_cycles_accept(cost);
    if accepted < cost { Err(Fail::Cycles) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floor_blocks_a_paid_call_before_attached_cycles_count() {
        let cost = 26_153_846_153;
        assert_eq!(reserve_ok(CYCLE_FLOOR + cost - 1, cost), Err(Fail::Floor));
        assert_eq!(reserve_ok(CYCLE_FLOOR + cost, cost), Ok(()));
        assert_eq!(attached_ok(CYCLE_FLOOR - 1, cost, cost), Err(Fail::Floor));
        assert_eq!(attached_ok(CYCLE_FLOOR, cost - 1, cost), Err(Fail::Cycles));
        assert_eq!(attached_ok(CYCLE_FLOOR, cost, cost), Ok(()));
    }
}
