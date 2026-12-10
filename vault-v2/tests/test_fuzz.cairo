//! Fuzz tests of the money side (hard requirement 3).
//!
//! - `fuzz_plain_fee`, `fuzz_yield_fee`: one withdrawal with random amounts,
//!   fees, rates and tiers, against the formulas of the spec written out in
//!   the test (`utils::expected_split`), with the bounds asserted directly.
//! - `fuzz_min_received`: the signed minimum is exact.
//! - `fuzz_fee_schedule`: random owner call sequences against a model of the
//!   notice rule. No value ever exceeds its cap, and nothing that is less
//!   favourable is in force before seven days after it was announced.
//! - `fuzz_stored_rate`: random rates, times and pokes against a model.
//! - `fuzz_ledger_holds_over_random_sequences`: random deposits, withdrawals,
//!   stakes, unstakes, rate moves, fee changes, sweeps and pauses over two
//!   vaults and two tokens. The test keeps its own books and compares after
//!   every step, including the ledger invariant of spec section 5.6.

use core::dict::Felt252Dict;
use core::poseidon::poseidon_hash_span;
use snforge_std::{start_cheat_caller_address, stop_cheat_caller_address};
use starknet::ContractAddress;
use winternitz_vault_v2::interfaces::{
    FeeParams, IQuantumVaultV2DispatcherTrait, IQuantumVaultV2SafeDispatcherTrait,
};
use crate::mocks::ITestTokenDispatcherTrait;
use crate::signer::Tree;
use crate::utils::{
    ALICE, BOB, BUYBACK, CAROL, DAY, EXPIRY, ONE, OWNER, RELAYER, Setup, T0, TIER1, TIER2, TREASURY,
    WOTS_SUPPLY, assert_ledger, balance, expect_err, expected_split,
    fund_and_deposit, fund_and_deposit_x, fund_and_stake, open, schedule, set_time, setup_full,
    sign_withdraw, tree_a, tree_h4, tree_h4_other, withdraw_as_relayer, xt, zero,
};

const WEEK: u64 = 7 * DAY;
const MAX: u256 = 0xffffffffffffffffffffffffffffffff;

// ---------------------------------------------------------------------------
// deterministic randomness from the fuzzer's seed
// ---------------------------------------------------------------------------

#[derive(Drop)]
struct Rng {
    state: felt252,
}

#[generate_trait]
impl RngImpl of RngTrait {
    fn next(ref self: Rng) -> u64 {
        self.state = poseidon_hash_span([self.state, 'next'].span());
        let wide: u256 = self.state.into();
        (wide.low % 0x10000000000000000).try_into().unwrap()
    }

    /// A value in `0..n`.
    fn below(ref self: Rng, n: u64) -> u64 {
        self.next() % n
    }

    /// A value in `lo..=hi`.
    fn between(ref self: Rng, lo: u64, hi: u64) -> u64 {
        lo + self.next() % (hi - lo + 1)
    }

    /// An amount in `1..=max`, with small and large values both likely.
    fn amount(ref self: Rng, max: u256) -> u256 {
        let raw: u256 = self.next().into() * self.next().into();
        let scaled = match self.below(4) {
            0 => raw % 1000,
            1 => raw % 1_000_000_000,
            2 => raw,
            _ => raw * 1_000_000,
        };
        1 + scaled % max
    }
}

fn lift_caps(s: Setup) {
    start_cheat_caller_address(s.vault.contract_address, OWNER());
    for token in array![s.token, s.token2, s.xtoken] {
        s.vault.set_caps(token, MAX, MAX);
    }
    stop_cheat_caller_address(s.vault.contract_address);
}

/// Stakes for tier 0, 1 or 2 on `id` as Carol and lets the stake mature.
/// Returns the discount that Carol's position gives.
fn stake_for_tier(s: Setup, id: felt252, tier: u8) -> u256 {
    let (amount, discount) = match tier % 3 {
        0 => (TIER1 - 1, 0),
        1 => (TIER1, 5000),
        _ => (TIER2, 10_000),
    };
    fund_and_stake(s, id, CAROL(), amount);
    discount
}

// ---------------------------------------------------------------------------
// one withdrawal
// ---------------------------------------------------------------------------

#[test]
#[fuzzer(runs: 100, seed: 4663)]
fn fuzz_plain_fee(amount: u128, held: u128, w_bps: u8, tier: u8) {
    let s = setup_full();
    lift_caps(s);
    let tree = tree_a();
    let id = open(s.vault, @tree);
    let held: u256 = if held == 0 {
        1
    } else {
        held.into()
    };
    let amount: u256 = 1 + amount.into() % held;
    fund_and_deposit(s.vault, s.token, id, ALICE(), held);
    let discount = stake_for_tier(s, id, tier);
    // Any fee the owner can set, from zero to the cap.
    let w_bps: u16 = (w_bps % 51).into();
    schedule(s.vault, w_bps, 1000, WEEK, 100, 1000);
    set_time(T0 + WEEK);
    assert_eq!(s.vault.get_fees().withdraw_fee_bps, w_bps);

    let expected = expected_split(amount, held, 0, 0, false, w_bps.into(), 1000, discount);
    let quote = s.vault.quote_withdraw(id, s.token, amount, CAROL());
    assert_eq!((quote.fee_withdraw, quote.fee_yield), (expected.fee_withdraw, 0));
    assert_eq!(quote.received, expected.received);
    // The bounds, stated on their own.
    assert!(quote.fee_withdraw <= amount * 50 / 10_000, "fee above the hard cap");
    assert!(quote.fee_withdraw * 10_000 <= amount * w_bps.into(), "fee rounded up");
    assert_eq!(quote.received + quote.fee_withdraw, amount);
    if discount == 10_000 {
        assert_eq!(quote.fee_withdraw, 0);
    }

    withdraw_as_relayer(s.vault, @tree, id, s.token, BOB(), amount, quote.received, CAROL());
    assert_eq!(balance(s.token, BOB()), quote.received);
    assert_eq!(s.vault.balance_of(id, s.token), held - amount);
    let info = s.vault.get_token_info(s.token);
    assert_eq!((info.total_deposited, info.fees_accrued), (held - amount, quote.fee_withdraw));
    // What left the vault balance is what the recipient got plus the fee.
    assert_ledger(s.vault, s.token);
}

#[test]
#[fuzzer(runs: 100, seed: 4663)]
fn fuzz_yield_fee(
    held: u128, take: u128, start_rate: u64, move_bps: u16, days: u16, y_bps: u16, w_bps: u8, tier: u8,
) {
    let s = setup_full();
    lift_caps(s);
    let tree = tree_a();
    let id = open(s.vault, @tree);
    // Up to 2^100 shares, so that the basis at a rate of up to 20 fits 2^128.
    let held: u256 = 1 + held.into() % 0x10000000000000000000000000;
    let take: u256 = 1 + take.into() % held;
    // The rate at deposit: 0.1 to 18.5 in the asset.
    let rate0: u256 = ONE / 10 + start_rate.into();
    xt(s.xtoken).set_rate(rate0);
    // The stored rate starts at 1.0 and has to get to `rate0` first. Storage
    // is written directly: the walk there is `fuzz_stored_rate`'s subject.
    snforge_std::store(
        s.vault.contract_address,
        snforge_std::map_entry_address(selector!("rates"), [s.xtoken.into()].span()),
        [rate0.low.into() + T0.into() * 0x100000000000000000000000000000000].span(),
    );
    fund_and_deposit_x(s.vault, s.xtoken, id, ALICE(), held);
    let basis = s.vault.basis_of(id, s.xtoken);
    // Rounded up: never below the value put in, and less than one unit above.
    assert!(basis * ONE >= held * rate0);
    assert!((basis - 1) * ONE < held * rate0);
    let discount = stake_for_tier(s, id, tier);
    let w_bps: u16 = (w_bps % 51).into();
    let y_bps: u16 = y_bps % 2001;
    schedule(s.vault, w_bps, y_bps, WEEK, 100, 1000);

    // Time passes and the token reports a rate between -50% and +150%.
    let days: u64 = 7 + (days % 3000).into();
    let live = rate0 * (5000 + (move_bps % 20_001).into()) / 10_000;
    xt(s.xtoken).set_rate(live);
    set_time(T0 + days * DAY);
    if live != 0 {
        s.vault.poke_rate(s.xtoken);
    }
    let rate = s.vault.get_token_info(s.xtoken).rate;
    // The stored rate is never above the live one, nor above the allowance.
    assert!(rate <= live || rate == rate0);
    assert!(rate <= rate0 + rate0 * days.into() / 1000);

    let expected = expected_split(
        take, held, basis, rate, true, w_bps.into(), y_bps.into(), discount,
    );
    let quote = s.vault.quote_withdraw(id, s.xtoken, take, CAROL());
    assert_eq!((quote.fee_withdraw, quote.fee_yield), (expected.fee_withdraw, expected.fee_yield));
    assert_eq!(quote.received, expected.received);

    // The bounds, stated on their own.
    let value_out = take * rate / ONE;
    if value_out <= expected.basis_out {
        assert_eq!(quote.fee_yield, 0, "yield fee without a gain");
    } else {
        // The fee, valued at the stored rate, is at most `y_bps` of the gain.
        let gain = value_out - expected.basis_out;
        assert!(quote.fee_yield * rate / ONE * 10_000 <= gain * y_bps.into(), "yield fee above its share");
        assert!(quote.fee_yield * rate / ONE * 10_000 <= gain * 2000, "yield fee above the hard cap");
    }
    assert!(quote.fee_yield <= take / 5);
    assert!(quote.fee_withdraw <= take * 50 / 10_000);
    assert_eq!(quote.received + quote.fee_withdraw + quote.fee_yield, take);
    if discount == 10_000 {
        assert_eq!(quote.fee_withdraw + quote.fee_yield, 0);
    }

    withdraw_as_relayer(s.vault, @tree, id, s.xtoken, BOB(), take, quote.received, CAROL());
    assert_eq!(balance(s.xtoken, BOB()), quote.received);
    assert_eq!(s.vault.balance_of(id, s.xtoken), held - take);
    assert_eq!(s.vault.basis_of(id, s.xtoken), basis - expected.basis_out);
    if take == held {
        assert_eq!(s.vault.basis_of(id, s.xtoken), 0);
    }
    assert_ledger(s.vault, s.xtoken);
}

#[test]
#[fuzzer(runs: 60, seed: 4663)]
#[feature("safe_dispatcher")]
fn fuzz_min_received(amount: u64, above: u64, below: u64) {
    let s = setup_full();
    let tree = tree_a();
    let id = open(s.vault, @tree);
    let v = s.vault.contract_address;
    let held: u256 = 1_000_000_000_000_000_000_000;
    fund_and_deposit(s.vault, s.token, id, ALICE(), held);
    let amount: u256 = 1 + amount.into();
    let received = s.vault.quote_withdraw(id, s.token, amount, zero()).received;
    // Any minimum above what would arrive is refused.
    let min = received + 1 + above.into();
    let sig = sign_withdraw(@tree, 0, v, id, s.token, BOB(), amount, min, 0);
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), amount, min, EXPIRY, zero(), sig.span()), 'MIN_RECEIVED',
    );
    assert_eq!(s.vault.get_vault(id).next_leaf, 0);
    // Any minimum up to it is accepted, and the recipient gets `received`.
    let min = received - below.into() % (received + 1);
    let sig = sign_withdraw(@tree, 0, v, id, s.token, BOB(), amount, min, 0);
    s.vault.withdraw(id, s.token, BOB(), amount, min, EXPIRY, zero(), sig.span());
    assert_eq!(balance(s.token, BOB()), received);
    assert!(received >= min);
}

// ---------------------------------------------------------------------------
// the fee schedule against a model
// ---------------------------------------------------------------------------

fn not_less_favourable(new: FeeParams, current: FeeParams) -> bool {
    new.withdraw_fee_bps <= current.withdraw_fee_bps
        && new.yield_fee_bps <= current.yield_fee_bps
        && new.min_stake_age <= current.min_stake_age
        && new.tier1_ppm <= current.tier1_ppm
        && new.tier2_ppm <= current.tier2_ppm
}

fn within_limits(p: FeeParams) -> bool {
    p.withdraw_fee_bps <= 50
        && p.yield_fee_bps <= 2000
        && p.min_stake_age >= DAY
        && p.min_stake_age <= 30 * DAY
        && p.tier1_ppm >= 10
        && p.tier1_ppm <= 1000
        && p.tier2_ppm >= 100
        && p.tier2_ppm <= 10_000
        && p.tier1_ppm <= p.tier2_ppm
}

fn random_params(ref rng: Rng) -> FeeParams {
    // One time in five a value is pushed outside its limits.
    let wild = rng.below(5) == 0;
    let w = if wild && rng.below(2) == 0 {
        rng.between(51, 0xffff)
    } else {
        rng.between(0, 50)
    };
    let y = if wild && rng.below(2) == 0 {
        rng.between(2001, 0xffff)
    } else {
        rng.between(0, 2000)
    };
    let age = if wild && rng.below(2) == 0 {
        if rng.below(2) == 0 {
            rng.between(0, DAY - 1)
        } else {
            rng.between(30 * DAY + 1, 400 * DAY)
        }
    } else {
        rng.between(DAY, 30 * DAY)
    };
    let t1 = if wild && rng.below(2) == 0 {
        rng.between(0, 20_000)
    } else {
        rng.between(10, 1000)
    };
    let t2 = if wild && rng.below(2) == 0 {
        rng.between(0, 20_000)
    } else {
        rng.between(100, 10_000)
    };
    FeeParams {
        withdraw_fee_bps: w.try_into().unwrap(),
        yield_fee_bps: y.try_into().unwrap(),
        min_stake_age: age,
        tier1_ppm: t1.try_into().unwrap(),
        tier2_ppm: t2.try_into().unwrap(),
    }
}

#[test]
#[fuzzer(runs: 60, seed: 4663)]
#[feature("safe_dispatcher")]
fn fuzz_fee_schedule(seed: felt252) {
    let s = setup_full();
    let v = s.vault.contract_address;
    let mut rng = Rng { state: seed };
    let mut now = T0;
    // The model: the set in force, the waiting set and its time (0 = none).
    let mut in_force: FeeParams = s.vault.get_fees();
    let mut waiting = in_force;
    let mut waiting_at: u64 = 0;
    // When each less favourable set that came into force was announced.
    let mut announced_at: u64 = 0;

    for _ in 0..40_u32 {
        // Time passes: often less than the notice, sometimes right at its end.
        now +=
            match rng.below(6) {
                0 => 0,
                1 => rng.between(1, DAY),
                2 => rng.between(DAY, WEEK - 1),
                3 => WEEK - 1,
                4 => 1,
                _ => rng.between(WEEK, 3 * WEEK),
            };
        set_time(now);
        // The model moves by time alone.
        if waiting_at != 0 && now >= waiting_at {
            // Seven days, to the second, since this set was announced.
            assert!(now >= announced_at + WEEK, "a rise came into force early");
            in_force = waiting;
            waiting_at = 0;
        }
        assert_eq!(s.vault.get_fees(), in_force);
        if waiting_at == 0 {
            assert_eq!(s.vault.get_pending_fees(), (in_force, 0));
        } else {
            assert_eq!(s.vault.get_pending_fees(), (waiting, waiting_at));
        }
        // Whatever happened: inside the hard limits.
        assert!(within_limits(in_force));

        let new = random_params(ref rng);
        start_cheat_caller_address(v, OWNER());
        let result = s
            .safe
            .schedule_fees(
                new.withdraw_fee_bps, new.yield_fee_bps, new.min_stake_age, new.tier1_ppm, new.tier2_ppm,
            );
        stop_cheat_caller_address(v);
        if !within_limits(new) {
            assert!(result.is_err(), "a set outside the limits was accepted");
        } else {
            assert!(result.is_ok());
            if not_less_favourable(new, in_force) {
                in_force = new;
                waiting_at = 0;
            } else {
                waiting = new;
                waiting_at = now + WEEK;
                announced_at = now;
            }
        }
        // The call itself never makes anything worse in the same block.
        let after = s.vault.get_fees();
        assert_eq!(after, in_force);
    }
}

// ---------------------------------------------------------------------------
// the stored rate against a model
// ---------------------------------------------------------------------------

#[test]
#[fuzzer(runs: 60, seed: 4663)]
fn fuzz_stored_rate(seed: felt252) {
    let s = setup_full();
    let mut rng = Rng { state: seed };
    let mut now = T0;
    let mut stored: u256 = ONE;
    let mut stored_at = T0;
    for _ in 0..60_u32 {
        now += match rng.below(4) {
            0 => 0,
            1 => rng.between(1, 3600),
            2 => rng.between(3600, 3 * DAY),
            _ => rng.between(3 * DAY, 400 * DAY),
        };
        set_time(now);
        // The token reports anything from a thousandth to a thousand times
        // the stored rate, or something close to it.
        let live = match rng.below(4) {
            0 => stored * rng.between(1, 1000).into() / 1000,
            1 => stored * rng.between(1000, 1_000_000).into() / 1000,
            2 => stored + rng.between(0, 1_000_000).into(),
            _ => stored * rng.between(9990, 10_010).into() / 10_000,
        };
        if live == 0 {
            continue;
        }
        xt(s.xtoken).set_rate(live);
        s.vault.poke_rate(s.xtoken);

        let before = stored;
        if live < stored {
            stored = live;
            stored_at = now;
        } else {
            let limit = stored + stored * 10 * (now - stored_at).into() / (10_000 * DAY.into());
            let new = if live < limit {
                live
            } else {
                limit
            };
            if new != stored {
                stored = new;
                stored_at = now;
            }
        }
        let info = s.vault.get_token_info(s.xtoken);
        assert_eq!((info.rate, info.rate_at), (stored, stored_at));
        // Never above what the token says, unless it was already there.
        assert!(stored <= live || stored == before);
    }
}

// ---------------------------------------------------------------------------
// random sequences against the test's own books
// ---------------------------------------------------------------------------

const VAULTS: u32 = 2;
const TOKENS: u32 = 2;
const STAKERS: u32 = 2;
const STEPS: u32 = 28;

#[derive(Destruct)]
struct Books {
    /// (vault, token) -> balance and, for the yield token, basis.
    held: Felt252Dict<u128>,
    basis: Felt252Dict<u128>,
    /// token -> sum of vault balances, fee ledger, and the three flows.
    total: Felt252Dict<u128>,
    fees: Felt252Dict<u128>,
    paid_in: Felt252Dict<u128>,
    paid_out: Felt252Dict<u128>,
    swept: Felt252Dict<u128>,
    /// (vault, staker) -> stake and the time of its last top-up.
    stake: Felt252Dict<u128>,
    since: Felt252Dict<u64>,
    staked: u256,
    /// The rate the yield token reports.
    live: u256,
    paused: bool,
    now: u64,
    withdrawals: u32,
    discounted: u32,
    yield_fees: u32,
}

fn key(vault: u32, item: u32) -> felt252 {
    (vault * 8 + item).into()
}

#[derive(Drop)]
struct World {
    s: Setup,
    trees: Array<Tree>,
    ids: Array<felt252>,
}

fn token_of(w: @World, token: u32) -> ContractAddress {
    if token == 0 {
        *w.s.token
    } else {
        *w.s.xtoken
    }
}

fn staker_of(staker: u32) -> ContractAddress {
    if staker == 0 {
        ALICE()
    } else {
        CAROL()
    }
}

/// The discount of a position, from the test's books and the fee set in force.
fn discount_of(ref b: Books, w: @World, vault: u32, staker: u32) -> u256 {
    let fees = (*w.s.vault).get_fees();
    let amount: u256 = b.stake.get(key(vault, staker)).into();
    if amount == 0 || b.now < b.since.get(key(vault, staker)) + fees.min_stake_age {
        return 0;
    }
    if amount >= WOTS_SUPPLY * fees.tier2_ppm.into() / 1_000_000 {
        10_000
    } else if amount >= WOTS_SUPPLY * fees.tier1_ppm.into() / 1_000_000 {
        5000
    } else {
        0
    }
}

/// Compares the contract with the books, in full.
fn check(ref b: Books, w: @World) {
    let vault = *w.s.vault;
    let v = vault.contract_address;
    for t in 0..TOKENS {
        let token = token_of(w, t);
        let info = vault.get_token_info(token);
        let total: u256 = b.total.get(t.into()).into();
        let fees: u256 = b.fees.get(t.into()).into();
        assert_eq!(info.total_deposited, total, "total_deposited");
        assert_eq!(info.fees_accrued, fees, "fees_accrued");
        // Spec 5.6: the contract holds the vault balances plus the fee ledger.
        assert_eq!(balance(token, v), total + fees, "ledger invariant");
        let mut sum: u256 = 0;
        for i in 0..VAULTS {
            let held: u256 = b.held.get(key(i, t)).into();
            assert_eq!(vault.balance_of(*w.ids.at(i), token), held, "vault balance");
            sum += held;
        }
        assert_eq!(sum, total, "sum of vault balances");
        // Everything that left the users' balances is either with the
        // recipients, in the fee ledger or swept to the fee wallets.
        let paid_in: u256 = b.paid_in.get(t.into()).into();
        let paid_out: u256 = b.paid_out.get(t.into()).into();
        let swept: u256 = b.swept.get(t.into()).into();
        assert_eq!(paid_in, total + fees + paid_out + swept, "flows");
        assert_eq!(balance(token, BOB()), paid_out, "recipient");
        assert_eq!(balance(token, BUYBACK()) + balance(token, TREASURY()), swept, "fee wallets");
    }
    for i in 0..VAULTS {
        let basis: u256 = b.basis.get(key(i, 1)).into();
        assert_eq!(vault.basis_of(*w.ids.at(i), *w.s.xtoken), basis, "basis");
        for k in 0..STAKERS {
            let stake = vault.get_stake(*w.ids.at(i), staker_of(k));
            assert_eq!(stake.amount, b.stake.get(key(i, k)).into(), "stake");
            let discount = discount_of(ref b, w, i, k);
            assert_eq!(stake.discount_bps.into(), discount, "discount");
        }
    }
    assert_eq!(vault.get_wots().total_staked, b.staked, "total_staked");
    assert_eq!(balance(*w.s.wots, v), b.staked, "stake ledger");
}

#[feature("safe_dispatcher")]
fn act_deposit(ref b: Books, ref rng: Rng, w: @World) {
    let vault = *w.s.vault;
    let i: u32 = rng.below(VAULTS.into()).try_into().unwrap();
    let t: u32 = rng.below(TOKENS.into()).try_into().unwrap();
    let token = token_of(w, t);
    let amount = rng.amount(1_000_000_000_000_000_000_000_000_000);
    if b.paused {
        start_cheat_caller_address(vault.contract_address, ALICE());
        expect_err((*w.s.safe).deposit(*w.ids.at(i), token, amount), 'Vault: paused');
        stop_cheat_caller_address(vault.contract_address);
        return;
    }
    if t == 0 {
        fund_and_deposit(vault, token, *w.ids.at(i), ALICE(), amount);
    } else {
        fund_and_deposit_x(vault, token, *w.ids.at(i), ALICE(), amount);
        // Booked at the live rate, rounded up.
        let product = amount * b.live;
        let mut value = product / ONE;
        if value * ONE != product {
            value += 1;
        }
        b.basis.insert(key(i, 1), b.basis.get(key(i, 1)) + value.low);
    }
    b.held.insert(key(i, t), b.held.get(key(i, t)) + amount.low);
    b.total.insert(t.into(), b.total.get(t.into()) + amount.low);
    b.paid_in.insert(t.into(), b.paid_in.get(t.into()) + amount.low);
}

#[feature("safe_dispatcher")]
fn act_withdraw(ref b: Books, ref rng: Rng, w: @World) {
    let vault = *w.s.vault;
    let v = vault.contract_address;
    let i: u32 = rng.below(VAULTS.into()).try_into().unwrap();
    let t: u32 = rng.below(TOKENS.into()).try_into().unwrap();
    let token = token_of(w, t);
    let id = *w.ids.at(i);
    let held: u256 = b.held.get(key(i, t)).into();
    let info = vault.get_vault(id);
    // The trees have 16 leaves: 15 withdrawals each.
    if held == 0 || info.withdrawals_left == 0 {
        return;
    }
    let amount = if rng.below(5) == 0 {
        held
    } else {
        rng.amount(held)
    };
    // The relayer names one of the stakers, or nobody.
    let pick: u32 = rng.below(3).try_into().unwrap();
    let (staker, discount) = if pick == 2 {
        (zero(), 0)
    } else {
        (staker_of(pick), discount_of(ref b, w, i, pick))
    };
    let fees = vault.get_fees();
    let basis: u256 = b.basis.get(key(i, t)).into();
    let rate = vault.get_token_info(token).rate;
    let expected = expected_split(
        amount, held, basis, rate, t == 1, fees.withdraw_fee_bps.into(), fees.yield_fee_bps.into(),
        discount,
    );
    let tree = w.trees.at(i);

    // One time in six the signer asks for one unit more than there is.
    if rng.below(6) == 0 {
        let min = expected.received + 1;
        let sig = sign_withdraw(tree, info.next_leaf, v, id, token, BOB(), amount, min, info.nonce);
        expect_err(
            (*w.s.safe).withdraw(id, token, BOB(), amount, min, EXPIRY, staker, sig.span()),
            'MIN_RECEIVED',
        );
        return;
    }
    // Otherwise for exactly what must arrive. Paused or not makes no difference.
    let sig = sign_withdraw(
        tree, info.next_leaf, v, id, token, BOB(), amount, expected.received, info.nonce,
    );
    start_cheat_caller_address(v, RELAYER());
    vault.withdraw(id, token, BOB(), amount, expected.received, EXPIRY, staker, sig.span());
    stop_cheat_caller_address(v);

    let fee = expected.fee_withdraw + expected.fee_yield;
    b.held.insert(key(i, t), (held - amount).low);
    b.basis.insert(key(i, t), (basis - expected.basis_out).low);
    b.total.insert(t.into(), b.total.get(t.into()) - amount.low);
    b.fees.insert(t.into(), b.fees.get(t.into()) + fee.low);
    b.paid_out.insert(t.into(), b.paid_out.get(t.into()) + expected.received.low);
    b.withdrawals += 1;
    if discount != 0 {
        b.discounted += 1;
    }
    if expected.fee_yield != 0 {
        b.yield_fees += 1;
    }
}

#[feature("safe_dispatcher")]
fn act_stake(ref b: Books, ref rng: Rng, w: @World) {
    let vault = *w.s.vault;
    let v = vault.contract_address;
    let i: u32 = rng.below(VAULTS.into()).try_into().unwrap();
    let k: u32 = rng.below(STAKERS.into()).try_into().unwrap();
    let amount: u256 = match rng.below(4) {
        0 => rng.amount(TIER1),
        1 => TIER1,
        2 => TIER2,
        _ => TIER1 / 2,
    };
    if b.paused {
        start_cheat_caller_address(v, staker_of(k));
        expect_err((*w.s.safe).stake(*w.ids.at(i), amount), 'Vault: paused');
        stop_cheat_caller_address(v);
        return;
    }
    fund_and_stake(*w.s, *w.ids.at(i), staker_of(k), amount);
    b.stake.insert(key(i, k), b.stake.get(key(i, k)) + amount.low);
    b.since.insert(key(i, k), b.now);
    b.staked += amount;
}

fn act_unstake(ref b: Books, ref rng: Rng, w: @World) {
    let vault = *w.s.vault;
    let v = vault.contract_address;
    let i: u32 = rng.below(VAULTS.into()).try_into().unwrap();
    let k: u32 = rng.below(STAKERS.into()).try_into().unwrap();
    let held: u256 = b.stake.get(key(i, k)).into();
    if held == 0 {
        return;
    }
    let amount = if rng.below(3) == 0 {
        held
    } else {
        rng.amount(held)
    };
    let wallet = balance(*w.s.wots, staker_of(k));
    // Never blocked, paused or not.
    start_cheat_caller_address(v, staker_of(k));
    vault.unstake(*w.ids.at(i), amount);
    stop_cheat_caller_address(v);
    assert_eq!(balance(*w.s.wots, staker_of(k)), wallet + amount, "unstake pays exactly");
    b.stake.insert(key(i, k), (held - amount).low);
    b.staked -= amount;
}

fn act_rate(ref b: Books, ref rng: Rng, w: @World) {
    // A jump of up to 1% down or 2% up.
    b.live = b.live * rng.between(9900, 10_200).into() / 10_000;
    xt(*w.s.xtoken).set_rate(b.live);
    if rng.below(2) == 0 {
        (*w.s.vault).poke_rate(*w.s.xtoken);
    }
}

/// Time passes, and the share token earns 0.05% a day meanwhile.
fn act_time(ref b: Books, ref rng: Rng, w: @World) {
    let elapsed = match rng.below(3) {
        0 => rng.between(1, DAY),
        1 => rng.between(DAY, 10 * DAY),
        _ => rng.between(10 * DAY, 60 * DAY),
    };
    b.now += elapsed;
    set_time(b.now);
    b.live += b.live * 5 * elapsed.into() / (10_000 * DAY.into());
    xt(*w.s.xtoken).set_rate(b.live);
    if rng.below(2) == 0 {
        (*w.s.vault).poke_rate(*w.s.xtoken);
    }
}

fn act_schedule(ref rng: Rng, w: @World) {
    let t1 = rng.between(10, 1000);
    let t2 = rng.between(if t1 > 100 {
        t1
    } else {
        100
    }, 10_000);
    schedule(
        *w.s.vault,
        rng.between(0, 50).try_into().unwrap(),
        rng.between(0, 2000).try_into().unwrap(),
        rng.between(DAY, 30 * DAY),
        t1.try_into().unwrap(),
        t2.try_into().unwrap(),
    );
}

fn act_sweep(ref b: Books, ref rng: Rng, w: @World) {
    let t: u32 = rng.below(TOKENS.into()).try_into().unwrap();
    let fees = b.fees.get(t.into());
    if fees == 0 {
        return;
    }
    (*w.s.vault).sweep_fees(token_of(w, t));
    b.swept.insert(t.into(), b.swept.get(t.into()) + fees);
    b.fees.insert(t.into(), 0);
}

fn act_pause(ref b: Books, w: @World) {
    let vault = *w.s.vault;
    start_cheat_caller_address(vault.contract_address, OWNER());
    if b.paused {
        vault.unpause();
    } else {
        vault.pause();
    }
    stop_cheat_caller_address(vault.contract_address);
    b.paused = !b.paused;
}

fn run_sequence(seed: felt252, steps: u32) -> Books {
    let s = setup_full();
    lift_caps(s);
    // The two stakers get half the supply each and approve once.
    let mut rng = Rng { state: seed };
    let trees = array![tree_h4(), tree_h4_other()];
    let ids = array![open(s.vault, trees.at(0)), open(s.vault, trees.at(1))];
    let w = World { s, trees, ids };
    let mut b = Books {
        held: Default::default(),
        basis: Default::default(),
        total: Default::default(),
        fees: Default::default(),
        paid_in: Default::default(),
        paid_out: Default::default(),
        swept: Default::default(),
        stake: Default::default(),
        since: Default::default(),
        staked: 0,
        live: ONE,
        paused: false,
        now: T0,
        withdrawals: 0,
        discounted: 0,
        yield_fees: 0,
    };
    check(ref b, @w);
    // Every sequence starts with two positions that are about to mature:
    // tier 1 on the first vault and tier 2 on the second.
    fund_and_stake(s, *w.ids.at(0), staker_of(0), TIER1);
    fund_and_stake(s, *w.ids.at(1), staker_of(1), TIER2);
    b.stake.insert(key(0, 0), TIER1.low);
    b.stake.insert(key(1, 1), TIER2.low);
    b.since.insert(key(0, 0), T0);
    b.since.insert(key(1, 1), T0);
    b.staked = TIER1 + TIER2;
    b.now = T0 + WEEK - 3600;
    set_time(b.now);
    check(ref b, @w);
    for _ in 0..steps {
        match rng.below(20) {
            0 | 1 | 2 | 3 | 4 => act_deposit(ref b, ref rng, @w),
            5 | 6 | 7 | 8 | 9 | 10 => act_withdraw(ref b, ref rng, @w),
            11 | 12 => act_stake(ref b, ref rng, @w),
            13 => act_unstake(ref b, ref rng, @w),
            14 | 15 => act_rate(ref b, ref rng, @w),
            16 | 17 => act_time(ref b, ref rng, @w),
            18 => {
                if rng.below(2) == 0 {
                    act_schedule(ref rng, @w)
                } else {
                    act_pause(ref b, @w)
                }
            },
            _ => act_sweep(ref b, ref rng, @w),
        }
        check(ref b, @w);
    }
    b
}

#[test]
#[fuzzer(runs: 40, seed: 4663)]
fn fuzz_ledger_holds_over_random_sequences(seed: felt252) {
    run_sequence(seed, STEPS);
}

/// The sequences are not all deposits: over a few fixed seeds they contain
/// withdrawals, discounted ones and ones that paid a yield fee.
#[test]
fn sequences_reach_withdrawals_discounts_and_yield_fees() {
    let mut withdrawals = 0;
    let mut discounted = 0;
    let mut yield_fees = 0;
    for seed in array![1, 2, 3, 4] {
        let b = run_sequence(seed, 40);
        withdrawals += b.withdrawals;
        discounted += b.discounted;
        yield_fees += b.yield_fees;
    }
    assert!(withdrawals >= 15, "too few withdrawals: {}", withdrawals);
    assert!(discounted >= 1, "no discounted withdrawal");
    assert!(yield_fees >= 1, "no yield fee");
}
