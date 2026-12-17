//! Fixed basis-point waterfall: admin configures a split list that sums to
//! exactly 10_000, and the oracle triggers distributions that credit each
//! recipient's pull-payment balance using integer basis-point math.

use soroban_sdk::{Address, Env, Symbol, Vec};

use crate::errors::SplitStreamError;
use crate::storage;
use crate::types::*;

/// Total basis points in a whole (100.00%).
const BASIS_POINTS: i128 = 10_000;

/// Validate and store the fixed share list. The basis-point values must sum
/// to exactly 10_000.
pub(crate) fn configure_fixed_shares(
    env: &Env,
    shares: &Vec<(Address, u32)>,
) -> Result<(), SplitStreamError> {
    let admin = storage::get_admin(env)?;
    admin.require_auth();
    storage::bump_instance(env);

    let mut sum: u64 = 0;
    for (_address, bps) in shares.iter() {
        sum += u64::from(bps);
    }
    if sum != 10_000 {
        return Err(SplitStreamError::InvalidShareTotal);
    }

    storage::set_fixed_shares(env, shares);
    env.events().publish(
        (Symbol::new(env, EVENT_FIXED_SHARES_CONFIGURED),),
        shares.clone(),
    );
    Ok(())
}

/// Configure (or clear) the optional dust sink for fixed-split remainders.
///
/// Admin-only. `Some(address)` routes future truncation remainders from
/// `distribute_fixed` / `admin_distribute_fixed` to `address`'s pull-payment
/// balance; `None` restores the original behaviour (dust stays in the vault).
/// The vault itself cannot be the sink (`InvalidAmount`), since crediting the
/// vault's own address would double-count a liability for its own balance.
pub(crate) fn set_dust_sink(env: &Env, sink: &Option<Address>) -> Result<(), SplitStreamError> {
    let admin = storage::get_admin(env)?;
    admin.require_auth();
    storage::bump_instance(env);

    if let Some(address) = sink {
        if *address == env.current_contract_address() {
            return Err(SplitStreamError::InvalidAmount);
        }
    }

    storage::set_dust_sink(env, sink);
    env.events().publish(
        (Symbol::new(env, EVENT_DUST_SINK_SET),),
        sink.clone(),
    );
    Ok(())
}

/// Distribute `amount` to fixed-share recipients, oracle-gated (the
/// cycle-automated trigger).
///
/// Note on SDK 27: the `current_contract_invoker` caller-introspection API was
/// removed in the 22.x auth rework, and a failed `require_auth` aborts the
/// whole invocation, so an "admin OR oracle" check cannot be expressed in a
/// single function. The admin-gated twin is `admin_distribute_fixed` below;
/// both delegate to the same `internal_distribute_fixed` body so the two paths
/// can never drift.
pub(crate) fn distribute_fixed(env: &Env, amount: i128) -> Result<(), SplitStreamError> {
    let oracle = storage::get_oracle(env)?;
    oracle.require_auth();
    internal_distribute_fixed(env, amount)
}

/// Distribute `amount` to fixed-share recipients, admin-gated (a manual
/// distribution triggered by a maintainer without the oracle key). Shares the
/// exact same body as `distribute_fixed`.
pub(crate) fn admin_distribute_fixed(env: &Env, amount: i128) -> Result<(), SplitStreamError> {
    let admin = storage::get_admin(env)?;
    admin.require_auth();
    internal_distribute_fixed(env, amount)
}

/// The shared distribution body: credit each fixed-share recipient
/// `amount * bps / 10_000` (integer math, no floats) to their claimable
/// balance and emit one `fixed_distributed` event per recipient. The
/// truncation remainder (dust) is credited to the configured dust sink, if
/// any, with its own `fixed_distributed` event; when no sink is set the dust
/// stays uncredited in the vault. Auth is enforced by the callers above,
/// never here.
fn internal_distribute_fixed(env: &Env, amount: i128) -> Result<(), SplitStreamError> {
    storage::bump_instance(env);

    if amount <= 0 {
        return Err(SplitStreamError::InvalidAmount);
    }

    let shares = storage::get_fixed_shares(env);
    if shares.is_empty() {
        // Nothing configured yet — nothing to distribute, no state changed.
        return Ok(());
    }

    let mut distributed: i128 = 0;
    for (address, bps) in shares.iter() {
        let share = amount
            .checked_mul(i128::from(bps))
            .and_then(|v| v.checked_div(BASIS_POINTS))
            .ok_or(SplitStreamError::InvalidAmount)?;
        storage::add_balance(env, &address, share)?;
        distributed = distributed
            .checked_add(share)
            .ok_or(SplitStreamError::InvalidAmount)?;
        env.events().publish(
            (
                Symbol::new(env, EVENT_FIXED_DISTRIBUTED),
                address.clone(),
                share,
            ),
            (),
        );
    }

    // Truncation remainder: amount minus what the per-recipient floors
    // credited. Non-negative because the shares sum to exactly 10_000 bps and
    // each share rounds down.
    let dust = amount
        .checked_sub(distributed)
        .ok_or(SplitStreamError::InvalidAmount)?;
    if dust > 0 {
        if let Some(sink) = storage::get_dust_sink(env) {
            // Credited, not pushed: the sink withdraws via `withdraw`, and
            // `get_total_credited` increases by the dust.
            storage::add_balance(env, &sink, dust)?;
            env.events().publish(
                (
                    Symbol::new(env, EVENT_FIXED_DISTRIBUTED),
                    sink.clone(),
                    dust,
                ),
                (),
            );
        }
    }
    Ok(())
}
