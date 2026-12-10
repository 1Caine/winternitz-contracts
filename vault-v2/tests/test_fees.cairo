//! Fees (docs/SPEC-V2.md section 5): the formulas, the stored rate, the
//! signed minimum, the notice on changes and the fee ledger.

use snforge_std::{
    EventSpyAssertionsTrait, map_entry_address, spy_events, start_cheat_caller_address,
    stop_cheat_caller_address, store,
};
use winternitz_vault_v2::interfaces::{
    FeeParams, IQuantumVaultV2DispatcherTrait, IQuantumVaultV2SafeDispatcherTrait,
};
use winternitz_vault_v2::vault::QuantumVaultV2;
use crate::mocks::{ITestTokenDispatcherTrait, rate_mode};
use crate::signer::Tree;
use crate::utils::{
    ALICE, BOB, BUYBACK, CAROL, DAY, EXPIRY, ONE, OWNER, RELAYER, Setup, T0, TIER1, TIER2, TREASURY,
    addr, assert_ledger, balance, expect_err, expected_split, fund_and_deposit, fund_and_deposit_x,
    fund_and_stake, open, schedule, set_time, setup, setup_full, sign_withdraw, tree_a, tree_b,
    tree_h4, withdraw_as_relayer, xt, zero,
};

const WEEK: u64 = 7 * DAY;

fn start_fees() -> FeeParams {
    FeeParams {
        withdraw_fee_bps: 25, yield_fee_bps: 1000, min_stake_age: WEEK, tier1_ppm: 100, tier2_ppm: 1000,
    }
}

fn fees(w: u16, y: u16) -> FeeParams {
    FeeParams {
        withdraw_fee_bps: w, yield_fee_bps: y, min_stake_age: WEEK, tier1_ppm: 100, tier2_ppm: 1000,
    }
}

/// A vault on an h = 4 tree with 1,000,000 of the plain token.
fn funded() -> (Setup, Tree, felt252) {
    let s = setup_full();
    let tree = tree_h4();
    let id = open(s.vault, @tree);
    fund_and_deposit(s.vault, s.token, id, ALICE(), 1_000_000);
    (s, tree, id)
}

/// Moves time forward by `days` and makes the yield token report `rate`,
/// then pokes. With the stored rate at 1.0 a single poke after `days` can
/// lift it by `days` times 0.1%.
fn rate_to(s: Setup, rate: u256, at: u64) {
    set_time(at);
    xt(s.xtoken).set_rate(rate);
    s.vault.poke_rate(s.xtoken);
}

// ---------------------------------------------------------------------------
// 5.1 plain tokens
// ---------------------------------------------------------------------------

#[test]
fn plain_fee_is_a_quarter_percent_rounded_down() {
    let (s, tree, id) = funded();
    // amount -> fee
    let cases: Array<(u256, u256)> = array![
        (1, 0), (399, 0), (400, 1), (799, 1), (800, 2), (10_000, 25), (10_399, 25), (123_457, 308),
    ];
    let mut paid: u256 = 0;
    let mut kept: u256 = 0;
    for (amount, fee) in cases {
        let quote = s.vault.quote_withdraw(id, s.token, amount, zero());
        assert_eq!((quote.fee_withdraw, quote.fee_yield, quote.received), (fee, 0, amount - fee));
        withdraw_as_relayer(s.vault, @tree, id, s.token, BOB(), amount, amount - fee, zero());
        paid += amount - fee;
        kept += fee;
        assert_eq!(balance(s.token, BOB()), paid);
        assert_eq!(s.vault.get_token_info(s.token).fees_accrued, kept);
        assert_ledger(s.vault, s.token);
    }
}

#[test]
fn discounts_halve_and_remove_the_plain_fee() {
    let (s, tree, id) = funded();
    fund_and_stake(s, id, ALICE(), TIER1);
    fund_and_stake(s, id, CAROL(), TIER2);
    set_time(T0 + WEEK);
    // No staker named: the full 25 bps.
    assert_eq!(s.vault.quote_withdraw(id, s.token, 100_000, zero()).fee_withdraw, 250);
    // Tier 1: 25 * 5,000 / 10,000 = 12 bps (rounded down from 12.5).
    assert_eq!(s.vault.quote_withdraw(id, s.token, 100_000, ALICE()).fee_withdraw, 120);
    // Tier 2: nothing.
    let quote = s.vault.quote_withdraw(id, s.token, 100_000, CAROL());
    assert_eq!((quote.fee_withdraw, quote.received), (0, 100_000));

    let mut spy = spy_events();
    withdraw_as_relayer(s.vault, @tree, id, s.token, BOB(), 100_000, 99_880, ALICE());
    assert_eq!(balance(s.token, BOB()), 99_880);
    withdraw_as_relayer(s.vault, @tree, id, s.token, BOB(), 100_000, 100_000, CAROL());
    assert_eq!(balance(s.token, BOB()), 199_880);
    assert_eq!(s.vault.get_token_info(s.token).fees_accrued, 120);
    spy
        .assert_emitted(
            @array![
                (
                    s.vault.contract_address,
                    QuantumVaultV2::Event::Withdrawn(
                        QuantumVaultV2::Withdrawn {
                            vault_id: id,
                            token: s.token,
                            recipient: BOB(),
                            amount: 100_000,
                            leaf: 1,
                            nonce: 1,
                            expiry: EXPIRY,
                            relayer: RELAYER(),
                            received: 100_000,
                            fee_withdraw: 0,
                            fee_yield: 0,
                            staker: CAROL(),
                            discount_bps: 10_000,
                        },
                    ),
                ),
            ],
        );
}

// ---------------------------------------------------------------------------
// 5.2 yield tokens
// ---------------------------------------------------------------------------

#[test]
fn yield_fee_is_a_tenth_of_the_gain_paid_in_shares() {
    let s = setup_full();
    let tree = tree_h4();
    let id = open(s.vault, @tree);
    fund_and_deposit_x(s.vault, s.xtoken, id, ALICE(), 1000 * ONE);
    assert_eq!(s.vault.basis_of(id, s.xtoken), 1000 * ONE);
    // No gain yet: only the withdrawal fee.
    let quote = s.vault.quote_withdraw(id, s.xtoken, 500 * ONE, zero());
    assert_eq!((quote.fee_withdraw, quote.fee_yield), (500 * ONE * 25 / 10_000, 0));

    // 200 days later a share is worth 1.2.
    rate_to(s, 12 * ONE / 10, T0 + 200 * DAY);
    assert_eq!(s.vault.get_token_info(s.xtoken).rate, 12 * ONE / 10);
    // 500 shares: basis 500, value 600, gain 100, a tenth is 10 in the asset,
    // which is 10 / 1.2 = 8.33 shares.
    let fee_yield: u256 = 8_333_333_333_333_333_333;
    let fee_withdraw: u256 = 1_250_000_000_000_000_000;
    let quote = s.vault.quote_withdraw(id, s.xtoken, 500 * ONE, zero());
    assert_eq!((quote.fee_withdraw, quote.fee_yield), (fee_withdraw, fee_yield));
    assert_eq!(quote.received, 500 * ONE - fee_withdraw - fee_yield);
    withdraw_as_relayer(s.vault, @tree, id, s.xtoken, BOB(), 500 * ONE, quote.received, zero());
    assert_eq!(balance(s.xtoken, BOB()), 490_416_666_666_666_666_667);
    assert_eq!(s.vault.balance_of(id, s.xtoken), 500 * ONE);
    assert_eq!(s.vault.basis_of(id, s.xtoken), 500 * ONE);
    assert_eq!(s.vault.get_token_info(s.xtoken).fees_accrued, fee_withdraw + fee_yield);
    assert_ledger(s.vault, s.xtoken);

    // The fee, valued at the stored rate, is at most a tenth of the gain.
    assert!(fee_yield * 12 / 10 <= 10 * ONE);

    // The rest leaves in full: basis runs to exactly zero.
    let quote = s.vault.quote_withdraw(id, s.xtoken, 500 * ONE, zero());
    assert_eq!(quote.fee_yield, fee_yield);
    withdraw_as_relayer(s.vault, @tree, id, s.xtoken, BOB(), 500 * ONE, quote.received, zero());
    assert_eq!(s.vault.balance_of(id, s.xtoken), 0);
    assert_eq!(s.vault.basis_of(id, s.xtoken), 0);
    assert_ledger(s.vault, s.xtoken);
}

#[test]
fn yield_fee_follows_the_discount() {
    let s = setup_full();
    let tree = tree_h4();
    let id = open(s.vault, @tree);
    fund_and_deposit_x(s.vault, s.xtoken, id, ALICE(), 1000 * ONE);
    fund_and_stake(s, id, ALICE(), TIER1);
    fund_and_stake(s, id, CAROL(), TIER2);
    rate_to(s, 12 * ONE / 10, T0 + 200 * DAY);
    // Tier 1: 5% of the gain and 12 bps.
    let quote = s.vault.quote_withdraw(id, s.xtoken, 500 * ONE, ALICE());
    assert_eq!(quote.fee_yield, 4_166_666_666_666_666_666);
    assert_eq!(quote.fee_withdraw, 500 * ONE * 12 / 10_000);
    // Tier 2: nothing at all.
    let quote = s.vault.quote_withdraw(id, s.xtoken, 500 * ONE, CAROL());
    assert_eq!((quote.fee_yield, quote.fee_withdraw, quote.received), (0, 0, 500 * ONE));
    withdraw_as_relayer(s.vault, @tree, id, s.xtoken, BOB(), 500 * ONE, 500 * ONE, CAROL());
    assert_eq!(balance(s.xtoken, BOB()), 500 * ONE);
    // The basis leaves with the shares all the same.
    assert_eq!(s.vault.basis_of(id, s.xtoken), 500 * ONE);
}

#[test]
fn yield_fee_is_zero_without_a_gain() {
    let s = setup_full();
    let tree = tree_h4();
    let id = open(s.vault, @tree);
    // Deposited at 1.2.
    xt(s.xtoken).set_rate(12 * ONE / 10);
    fund_and_deposit_x(s.vault, s.xtoken, id, ALICE(), 1000 * ONE);
    assert_eq!(s.vault.basis_of(id, s.xtoken), 1200 * ONE);
    // The stored rate is still 1.0 (a rise takes time): value below basis.
    assert_eq!(s.vault.get_token_info(s.xtoken).rate, ONE);
    assert_eq!(s.vault.quote_withdraw(id, s.xtoken, 100 * ONE, zero()).fee_yield, 0);
    // The stored rate catches up to 1.2: value equals basis, still no gain.
    rate_to(s, 12 * ONE / 10, T0 + 200 * DAY);
    assert_eq!(s.vault.get_token_info(s.xtoken).rate, 12 * ONE / 10);
    assert_eq!(s.vault.quote_withdraw(id, s.xtoken, 100 * ONE, zero()).fee_yield, 0);
    // The rate falls: a loss, no fee on it.
    rate_to(s, 9 * ONE / 10, T0 + 201 * DAY);
    let quote = s.vault.quote_withdraw(id, s.xtoken, 100 * ONE, zero());
    assert_eq!((quote.fee_yield, quote.fee_withdraw), (0, 100 * ONE * 25 / 10_000));
    withdraw_as_relayer(s.vault, @tree, id, s.xtoken, BOB(), 100 * ONE, quote.received, zero());
    assert_eq!(balance(s.xtoken, BOB()), 100 * ONE - 100 * ONE * 25 / 10_000);
}

#[test]
fn yield_fee_is_zero_when_the_stored_rate_is_zero() {
    let s = setup_full();
    let tree = tree_h4();
    let id = open(s.vault, @tree);
    fund_and_deposit_x(s.vault, s.xtoken, id, ALICE(), 1000 * ONE);
    rate_to(s, 12 * ONE / 10, T0 + 200 * DAY);
    assert!(s.vault.quote_withdraw(id, s.xtoken, 100 * ONE, zero()).fee_yield != 0);
    // No call can store a zero rate. It is written straight into storage here
    // to show that the branch holds and divides by nothing.
    store(
        s.vault.contract_address,
        map_entry_address(selector!("rates"), [s.xtoken.into()].span()),
        [0].span(),
    );
    assert_eq!(s.vault.get_token_info(s.xtoken).rate, 0);
    let quote = s.vault.quote_withdraw(id, s.xtoken, 100 * ONE, zero());
    assert_eq!((quote.fee_yield, quote.fee_withdraw), (0, 100 * ONE * 25 / 10_000));
    withdraw_as_relayer(s.vault, @tree, id, s.xtoken, BOB(), 100 * ONE, quote.received, zero());
    assert_eq!(balance(s.xtoken, BOB()), quote.received);
    assert_ledger(s.vault, s.xtoken);
}

#[test]
fn rounding_is_always_in_the_users_favour() {
    let s = setup_full();
    let tree = tree_h4();
    let id = open(s.vault, @tree);
    // 3 wei of shares at a rate of 1.5: worth 4.5, booked as 5 (rounded up).
    xt(s.xtoken).set_rate(15 * ONE / 10);
    fund_and_deposit_x(s.vault, s.xtoken, id, ALICE(), 3);
    assert_eq!(s.vault.basis_of(id, s.xtoken), 5);
    // One more wei: 1.5 becomes 2.
    fund_and_deposit_x(s.vault, s.xtoken, id, ALICE(), 1);
    assert_eq!(s.vault.basis_of(id, s.xtoken), 7);
    // Taking 1 of 4 shares takes ceil(7 / 4) = 2 of the basis with it.
    withdraw_as_relayer(s.vault, @tree, id, s.xtoken, BOB(), 1, 1, zero());
    assert_eq!(s.vault.basis_of(id, s.xtoken), 5);
    assert_eq!(balance(s.xtoken, BOB()), 1);
    // Dust amounts pay no fee at all.
    assert_eq!(s.vault.get_token_info(s.xtoken).fees_accrued, 0);
    // Taking everything takes all of the basis, whatever was rounded before.
    withdraw_as_relayer(s.vault, @tree, id, s.xtoken, BOB(), 3, 3, zero());
    assert_eq!(s.vault.basis_of(id, s.xtoken), 0);
}

#[test]
fn two_vaults_keep_their_own_basis() {
    let s = setup_full();
    let tree = tree_h4();
    let other_tree = tree_a();
    let early = open(s.vault, @tree);
    let late = open(s.vault, @other_tree);
    fund_and_deposit_x(s.vault, s.xtoken, early, ALICE(), 100 * ONE);
    rate_to(s, 11 * ONE / 10, T0 + 100 * DAY);
    // The late vault buys in at 1.1 and has no gain. The early one has.
    fund_and_deposit_x(s.vault, s.xtoken, late, ALICE(), 100 * ONE);
    assert_eq!(s.vault.basis_of(late, s.xtoken), 110 * ONE);
    assert_eq!(s.vault.quote_withdraw(late, s.xtoken, 100 * ONE, zero()).fee_yield, 0);
    let expected = expected_split(100 * ONE, 100 * ONE, 100 * ONE, 11 * ONE / 10, true, 25, 1000, 0);
    assert!(expected.fee_yield != 0);
    assert_eq!(
        s.vault.quote_withdraw(early, s.xtoken, 100 * ONE, zero()).fee_yield, expected.fee_yield,
    );
    // A second deposit into the early vault adds to its basis at the new rate.
    fund_and_deposit_x(s.vault, s.xtoken, early, ALICE(), 100 * ONE);
    assert_eq!(s.vault.basis_of(early, s.xtoken), 210 * ONE);
}

// ---------------------------------------------------------------------------
// 5.3 the stored rate
// ---------------------------------------------------------------------------

#[test]
fn stored_rate_takes_a_fall_at_once_and_a_rise_at_a_tenth_percent_per_day() {
    let s = setup();
    let x = xt(s.xtoken);
    let v = s.vault;
    let rate = || v.get_token_info(s.xtoken).rate;
    assert_eq!(rate(), ONE);

    // The token suddenly reports twice the value. Nothing moves in the same
    // second, however often it is poked, by whoever.
    x.set_rate(2 * ONE);
    for who in array![ALICE(), OWNER(), RELAYER()] {
        start_cheat_caller_address(v.contract_address, who);
        v.poke_rate(s.xtoken);
        stop_cheat_caller_address(v.contract_address);
    }
    assert_eq!((rate(), v.get_token_info(s.xtoken).rate_at), (ONE, T0));

    // One day later: 0.1% and no more, and poking again adds nothing.
    set_time(T0 + DAY);
    let mut spy = spy_events();
    v.poke_rate(s.xtoken);
    assert_eq!(rate(), ONE + ONE / 1000);
    v.poke_rate(s.xtoken);
    v.poke_rate(s.xtoken);
    assert_eq!((rate(), v.get_token_info(s.xtoken).rate_at), (ONE + ONE / 1000, T0 + DAY));
    spy
        .assert_emitted(
            @array![
                (
                    v.contract_address,
                    QuantumVaultV2::Event::RatePoked(
                        QuantumVaultV2::RatePoked {
                            token: s.xtoken, rate: ONE + ONE / 1000, live: 2 * ONE,
                        },
                    ),
                ),
            ],
        );

    // Half a day later: half of 0.1% of the stored rate.
    set_time(T0 + DAY + DAY / 2);
    v.poke_rate(s.xtoken);
    let r1 = ONE + ONE / 1000;
    assert_eq!(rate(), r1 + r1 / 2000);

    // A live rate inside the allowance is stored as it is.
    let r2 = rate();
    x.set_rate(r2 + 5);
    set_time(T0 + 3 * DAY);
    v.poke_rate(s.xtoken);
    assert_eq!(rate(), r2 + 5);

    // A fall is taken at once, in full.
    x.set_rate(ONE / 2);
    v.poke_rate(s.xtoken);
    assert_eq!((rate(), v.get_token_info(s.xtoken).rate_at), (ONE / 2, T0 + 3 * DAY));
    // An unchanged rate writes nothing: the clock of the last change stays.
    set_time(T0 + 5 * DAY);
    v.poke_rate(s.xtoken);
    assert_eq!(v.get_token_info(s.xtoken).rate_at, T0 + 3 * DAY);
}

/// Poking every hour for a year never beats the daily allowance by more than
/// its own compounding: 365 days at 0.1% is 1.44 times, never the 3 times
/// the token claims.
#[test]
fn many_small_pokes_do_not_beat_the_allowance() {
    let s = setup();
    xt(s.xtoken).set_rate(3 * ONE);
    let mut now = T0;
    for _ in 0..365_u32 {
        now += DAY / 4;
        set_time(now);
        s.vault.poke_rate(s.xtoken);
        now += 3 * DAY / 4;
        set_time(now);
        s.vault.poke_rate(s.xtoken);
    }
    let rate = s.vault.get_token_info(s.xtoken).rate;
    // (1.001)^365 = 1.4403. One poke after the whole year would give 1.365.
    assert!(rate > 1_365 * ONE / 1000);
    assert!(rate < 1_441 * ONE / 1000);
}

#[test]
#[feature("safe_dispatcher")]
fn poke_rate_rejects_plain_tokens_zero_readings_and_a_failing_token() {
    let s = setup();
    expect_err(s.safe.poke_rate(s.token), 'Vault: not a yield token');
    expect_err(s.safe.poke_rate(addr('other')), 'Vault: not a yield token');
    // A reading of zero is refused and the stored rate stays.
    xt(s.xtoken).set_rate(0);
    expect_err(s.safe.poke_rate(s.xtoken), 'Vault: rate is zero');
    assert_eq!(s.vault.get_token_info(s.xtoken).rate, ONE);
    xt(s.xtoken).set_rate(ONE);
    xt(s.xtoken).set_rate_mode(rate_mode::REVERT);
    expect_err(s.safe.poke_rate(s.xtoken), 'TestToken: rate reverts');
    assert_eq!(s.vault.get_token_info(s.xtoken).rate, ONE);
}

#[test]
#[feature("safe_dispatcher")]
fn deposit_books_the_live_rate_and_refreshes_the_stored_one() {
    let s = setup();
    let id = open(s.vault, @tree_a());
    // A day passes and the token reports 1.05.
    set_time(T0 + DAY);
    xt(s.xtoken).set_rate(105 * ONE / 100);
    fund_and_deposit_x(s.vault, s.xtoken, id, ALICE(), 100 * ONE);
    // The basis is the live value, the stored rate moved by its allowance.
    assert_eq!(s.vault.basis_of(id, s.xtoken), 105 * ONE);
    let info = s.vault.get_token_info(s.xtoken);
    assert_eq!((info.rate, info.rate_at), (ONE + ONE / 1000, T0 + DAY));
    // A deposit at a lower live rate takes the fall into the stored rate.
    xt(s.xtoken).set_rate(ONE / 2);
    fund_and_deposit_x(s.vault, s.xtoken, id, ALICE(), 100 * ONE);
    assert_eq!(s.vault.basis_of(id, s.xtoken), 155 * ONE);
    assert_eq!(s.vault.get_token_info(s.xtoken).rate, ONE / 2);

    // A failing or empty rate fails the deposit, and only the deposit.
    xt(s.xtoken).mint(ALICE(), 10);
    start_cheat_caller_address(s.vault.contract_address, ALICE());
    xt(s.xtoken).set_rate(0);
    expect_err(s.safe.deposit(id, s.xtoken, 10), 'Vault: rate is zero');
    xt(s.xtoken).set_rate(0x100000000000000000000000000000000);
    expect_err(s.safe.deposit(id, s.xtoken, 10), 'Vault: rate above 2^128');
    xt(s.xtoken).set_rate_mode(rate_mode::REVERT);
    expect_err(s.safe.deposit(id, s.xtoken, 10), 'TestToken: rate reverts');
    stop_cheat_caller_address(s.vault.contract_address);
    assert_eq!(s.vault.balance_of(id, s.xtoken), 200 * ONE);
}

// ---------------------------------------------------------------------------
// 5.4 min_received
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn min_received_is_exact() {
    let (s, tree, id) = funded();
    let v = s.vault.contract_address;
    // 100,000 pays 99,750.
    let too_much = sign_withdraw(@tree, 0, v, id, s.token, BOB(), 100_000, 99_751, 0);
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 100_000, 99_751, EXPIRY, zero(), too_much.span()),
        'MIN_RECEIVED',
    );
    let all = sign_withdraw(@tree, 0, v, id, s.token, BOB(), 100_000, 100_000, 0);
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 100_000, 100_000, EXPIRY, zero(), all.span()),
        'MIN_RECEIVED',
    );
    // Nothing was spent by the failures.
    assert_eq!(s.vault.get_vault(id).next_leaf, 0);
    let exact = sign_withdraw(@tree, 0, v, id, s.token, BOB(), 100_000, 99_750, 0);
    s.vault.withdraw(id, s.token, BOB(), 100_000, 99_750, EXPIRY, zero(), exact.span());
    assert_eq!(balance(s.token, BOB()), 99_750);
}

/// A fee rise that takes effect between signing and inclusion cannot take
/// more than the signer agreed to.
#[test]
#[feature("safe_dispatcher")]
fn min_received_stops_a_fee_rise_a_lost_discount_and_a_wrong_staker() {
    let (s, tree, id) = funded();
    let v = s.vault.contract_address;
    fund_and_stake(s, id, ALICE(), TIER2);
    set_time(T0 + WEEK);

    // Signed for the zero-fee tier: all of it must arrive.
    let sig = sign_withdraw(@tree, 0, v, id, s.token, BOB(), 100_000, 100_000, 0);
    // A relayer that leaves the staker out, or names someone else, only
    // raises the fee, and the signed minimum rejects that.
    for staker in array![zero(), BOB(), CAROL(), RELAYER()] {
        expect_err(
            s.safe.withdraw(id, s.token, BOB(), 100_000, 100_000, EXPIRY, staker, sig.span()),
            'MIN_RECEIVED',
        );
    }
    // The position is taken away before inclusion: the discount is gone.
    start_cheat_caller_address(v, ALICE());
    s.vault.unstake(id, 1);
    stop_cheat_caller_address(v);
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 100_000, 100_000, EXPIRY, ALICE(), sig.span()),
        'MIN_RECEIVED',
    );

    // A signature that allows for the fee in force: 99,750.
    let sig = sign_withdraw(@tree, 0, v, id, s.token, BOB(), 100_000, 99_750, 0);
    // The owner doubles the fee. After the notice the old signature is
    // refused instead of being charged more.
    schedule(s.vault, 50, 1000, WEEK, 100, 1000);
    set_time(T0 + 2 * WEEK);
    assert_eq!(s.vault.get_fees().withdraw_fee_bps, 50);
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 100_000, 99_750, EXPIRY, zero(), sig.span()),
        'MIN_RECEIVED',
    );
    // It still holds for anyone who names a position that brings the fee
    // back down. The key was not spent by the refusals.
    fund_and_stake(s, id, CAROL(), TIER1);
    set_time(T0 + 3 * WEEK);
    s.vault.withdraw(id, s.token, BOB(), 100_000, 99_750, EXPIRY, CAROL(), sig.span());
    assert_eq!(balance(s.token, BOB()), 99_750);
    assert_eq!(s.vault.get_token_info(s.token).fees_accrued, 250);
}

// ---------------------------------------------------------------------------
// 5.5 changing fees
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn schedule_fees_enforces_every_limit() {
    let s = setup();
    start_cheat_caller_address(s.vault.contract_address, OWNER());
    let cap = 'Vault: fee above cap';
    expect_err(s.safe.schedule_fees(51, 1000, WEEK, 100, 1000), cap);
    expect_err(s.safe.schedule_fees(25, 2001, WEEK, 100, 1000), cap);
    expect_err(s.safe.schedule_fees(0xffff, 0xffff, WEEK, 100, 1000), cap);
    expect_err(s.safe.schedule_fees(10_000, 10_000, WEEK, 100, 1000), cap);
    let age = 'Vault: stake age out of range';
    expect_err(s.safe.schedule_fees(25, 1000, DAY - 1, 100, 1000), age);
    expect_err(s.safe.schedule_fees(25, 1000, 0, 100, 1000), age);
    expect_err(s.safe.schedule_fees(25, 1000, 30 * DAY + 1, 100, 1000), age);
    expect_err(s.safe.schedule_fees(25, 1000, 0xffffffffffffffff, 100, 1000), age);
    let tier = 'Vault: tier out of range';
    expect_err(s.safe.schedule_fees(25, 1000, WEEK, 9, 1000), tier);
    expect_err(s.safe.schedule_fees(25, 1000, WEEK, 1001, 1000), tier);
    expect_err(s.safe.schedule_fees(25, 1000, WEEK, 100, 99), tier);
    expect_err(s.safe.schedule_fees(25, 1000, WEEK, 100, 10_001), tier);
    expect_err(s.safe.schedule_fees(25, 1000, WEEK, 500, 499), tier);
    expect_err(s.safe.schedule_fees(25, 1000, WEEK, 0, 0), tier);
    expect_err(s.safe.schedule_fees(25, 1000, WEEK, 0xffffffff, 0xffffffff), tier);
    stop_cheat_caller_address(s.vault.contract_address);
    // Nothing changed and nothing waits.
    assert_eq!(s.vault.get_fees(), start_fees());
    assert_eq!(s.vault.get_pending_fees(), (start_fees(), 0));
    // The outer corners of the allowed range are accepted.
    schedule(s.vault, 0, 0, DAY, 10, 100);
    assert_eq!(
        s.vault.get_fees(),
        FeeParams {
            withdraw_fee_bps: 0, yield_fee_bps: 0, min_stake_age: DAY, tier1_ppm: 10, tier2_ppm: 100,
        },
    );
    schedule(s.vault, 50, 2000, 30 * DAY, 1000, 10_000);
    // Only owner.
    for who in array![ALICE(), zero(), s.vault.contract_address] {
        start_cheat_caller_address(s.vault.contract_address, who);
        expect_err(s.safe.schedule_fees(0, 0, DAY, 10, 100), 'Vault: caller is not owner');
        stop_cheat_caller_address(s.vault.contract_address);
    }
}

#[test]
fn a_fully_favourable_change_is_immediate() {
    let (s, tree, id) = funded();
    let mut spy = spy_events();
    schedule(s.vault, 10, 500, 3 * DAY, 50, 500);
    let new = FeeParams {
        withdraw_fee_bps: 10, yield_fee_bps: 500, min_stake_age: 3 * DAY, tier1_ppm: 50, tier2_ppm: 500,
    };
    assert_eq!(s.vault.get_fees(), new);
    assert_eq!(s.vault.get_pending_fees(), (new, 0));
    spy
        .assert_emitted(
            @array![
                (
                    s.vault.contract_address,
                    QuantumVaultV2::Event::FeesScheduled(
                        QuantumVaultV2::FeesScheduled { fees: new, effective_at: T0 },
                    ),
                ),
            ],
        );
    // The very next withdrawal pays the lower fee.
    withdraw_as_relayer(s.vault, @tree, id, s.token, BOB(), 100_000, 99_900, zero());
    assert_eq!(balance(s.token, BOB()), 99_900);
    // The same set again is also "not less favourable": immediate, no wait.
    schedule(s.vault, 10, 500, 3 * DAY, 50, 500);
    assert_eq!(s.vault.get_pending_fees(), (new, 0));
}

/// Each of the five values, raised alone, puts the whole set on notice, and
/// the set takes effect at exactly `FEE_NOTICE` after the call, by itself.
#[test]
fn a_change_that_is_less_favourable_in_one_value_waits_exactly_seven_days() {
    let cases: Array<FeeParams> = array![
        // a higher withdrawal fee, with everything else better
        FeeParams {
            withdraw_fee_bps: 26, yield_fee_bps: 0, min_stake_age: DAY, tier1_ppm: 10, tier2_ppm: 100,
        },
        // a higher yield fee
        FeeParams {
            withdraw_fee_bps: 0, yield_fee_bps: 1001, min_stake_age: DAY, tier1_ppm: 10, tier2_ppm: 100,
        },
        // a longer stake age
        FeeParams {
            withdraw_fee_bps: 0, yield_fee_bps: 0, min_stake_age: WEEK + 1, tier1_ppm: 10, tier2_ppm: 100,
        },
        // a higher tier 1
        FeeParams {
            withdraw_fee_bps: 0, yield_fee_bps: 0, min_stake_age: DAY, tier1_ppm: 101, tier2_ppm: 1000,
        },
        // a higher tier 2
        FeeParams {
            withdraw_fee_bps: 0, yield_fee_bps: 0, min_stake_age: DAY, tier1_ppm: 10, tier2_ppm: 1001,
        },
    ];
    for new in cases {
        let (s, _tree, id) = funded();
        let mut spy = spy_events();
        schedule(
            s.vault,
            new.withdraw_fee_bps,
            new.yield_fee_bps,
            new.min_stake_age,
            new.tier1_ppm,
            new.tier2_ppm,
        );
        spy
            .assert_emitted(
                @array![
                    (
                        s.vault.contract_address,
                        QuantumVaultV2::Event::FeesScheduled(
                            QuantumVaultV2::FeesScheduled { fees: new, effective_at: T0 + WEEK },
                        ),
                    ),
                ],
            );
        // Nothing of the new set is in force yet, the better values included.
        assert_eq!(s.vault.get_fees(), start_fees());
        assert_eq!(s.vault.get_pending_fees(), (new, T0 + WEEK));
        assert_eq!(s.vault.quote_withdraw(id, s.token, 100_000, zero()).fee_withdraw, 250);
        // One second before the end of the notice: still the old set.
        set_time(T0 + WEEK - 1);
        assert_eq!(s.vault.get_fees(), start_fees());
        assert_eq!(s.vault.get_pending_fees(), (new, T0 + WEEK));
        assert_eq!(s.vault.quote_withdraw(id, s.token, 100_000, zero()).fee_withdraw, 250);
        // At the second it ends: the new set, with no call in between.
        set_time(T0 + WEEK);
        assert_eq!(s.vault.get_fees(), new);
        assert_eq!(s.vault.get_pending_fees(), (new, 0));
        assert_eq!(
            s.vault.quote_withdraw(id, s.token, 100_000, zero()).fee_withdraw,
            100_000 * new.withdraw_fee_bps.into() / 10_000,
        );
        // And it stays.
        set_time(T0 + 52 * WEEK);
        assert_eq!(s.vault.get_fees(), new);
    }
}

#[test]
fn a_newer_schedule_replaces_a_waiting_one_and_restarts_the_notice() {
    let (s, tree, id) = funded();
    schedule(s.vault, 50, 2000, WEEK, 100, 1000);
    // Six days in, the owner changes its mind to 40 bps. The clock restarts.
    set_time(T0 + 6 * DAY);
    schedule(s.vault, 40, 1000, WEEK, 100, 1000);
    assert_eq!(s.vault.get_pending_fees(), (fees(40, 1000), T0 + 13 * DAY));
    // The first set never takes effect, not at its own time and not later.
    set_time(T0 + WEEK);
    assert_eq!(s.vault.get_fees(), start_fees());
    set_time(T0 + 13 * DAY - 1);
    assert_eq!(s.vault.get_fees(), start_fees());
    withdraw_as_relayer(s.vault, @tree, id, s.token, BOB(), 100_000, 99_750, zero());
    set_time(T0 + 13 * DAY);
    assert_eq!(s.vault.get_fees(), fees(40, 1000));
    withdraw_as_relayer(s.vault, @tree, id, s.token, BOB(), 100_000, 99_600, zero());
    assert_eq!(balance(s.token, BOB()), 99_750 + 99_600);
}

#[test]
fn a_favourable_schedule_drops_a_waiting_rise() {
    let (s, _tree, _id) = funded();
    schedule(s.vault, 50, 2000, WEEK, 100, 1000);
    set_time(T0 + 3 * DAY);
    // Lower than the set in force: at once, and the waiting rise is gone.
    schedule(s.vault, 20, 900, WEEK, 100, 1000);
    assert_eq!(s.vault.get_fees(), fees(20, 900));
    assert_eq!(s.vault.get_pending_fees(), (fees(20, 900), 0));
    set_time(T0 + 5 * WEEK);
    assert_eq!(s.vault.get_fees(), fees(20, 900));
}

/// A set that took effect by the passing of time is the set in force for the
/// next comparison, although no call ever wrote it as such.
#[test]
fn a_set_that_took_effect_is_the_base_of_the_next_change() {
    let (s, _tree, _id) = funded();
    schedule(s.vault, 50, 1000, WEEK, 100, 1000);
    set_time(T0 + 8 * DAY);
    assert_eq!(s.vault.get_fees(), fees(50, 1000));
    // Lower withdrawal fee but higher yield fee: waits. Meanwhile 50 bps
    // stays in force. It must not fall back to the 25 bps of the start.
    schedule(s.vault, 40, 2000, WEEK, 100, 1000);
    assert_eq!(s.vault.get_fees(), fees(50, 1000));
    assert_eq!(s.vault.get_pending_fees(), (fees(40, 2000), T0 + 15 * DAY));
    set_time(T0 + 15 * DAY - 1);
    assert_eq!(s.vault.get_fees(), fees(50, 1000));
    set_time(T0 + 15 * DAY);
    assert_eq!(s.vault.get_fees(), fees(40, 2000));
    // Going back down from there is immediate.
    schedule(s.vault, 40, 1999, WEEK, 100, 1000);
    assert_eq!(s.vault.get_fees(), fees(40, 1999));
    // And 41 bps is a rise against the 40 now in force, not against the 50 before.
    schedule(s.vault, 41, 1999, WEEK, 100, 1000);
    assert_eq!(s.vault.get_fees(), fees(40, 1999));
    assert_eq!(s.vault.get_pending_fees(), (fees(41, 1999), T0 + 22 * DAY));
}

/// The stake rules follow the same notice: a longer age or a higher tier
/// cannot take a discount away before seven days have passed.
#[test]
fn stake_age_and_tier_changes_follow_the_notice() {
    let (s, _tree, id) = funded();
    fund_and_stake(s, id, ALICE(), TIER1);
    set_time(T0 + WEEK);
    assert_eq!(s.vault.get_stake(id, ALICE()).discount_bps, 5000);
    // Tier 1 is doubled and the age stretched to 30 days.
    schedule(s.vault, 25, 1000, 30 * DAY, 200, 1000);
    set_time(T0 + 2 * WEEK - 1);
    assert_eq!(s.vault.get_stake(id, ALICE()).discount_bps, 5000);
    assert_eq!(s.vault.get_wots().tier1_amount, TIER1);
    set_time(T0 + 2 * WEEK);
    let stake = s.vault.get_stake(id, ALICE());
    assert_eq!((stake.discount_bps, stake.mature), (0, false));
    assert_eq!(s.vault.get_wots().tier1_amount, 2 * TIER1);
    // Lowering them again is immediate, and the discount is back.
    schedule(s.vault, 25, 1000, DAY, 100, 1000);
    assert_eq!(s.vault.get_stake(id, ALICE()).discount_bps, 5000);
    // Halving tier 2 lifts the same position to no fees at once.
    schedule(s.vault, 25, 1000, DAY, 100, 100);
    assert_eq!(s.vault.get_stake(id, ALICE()).discount_bps, 10_000);
}

// ---------------------------------------------------------------------------
// 5.6 the fee ledger
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn fee_wallets_and_buyback_share_have_limits() {
    let s = setup();
    let v = s.vault.contract_address;
    start_cheat_caller_address(v, ALICE());
    expect_err(s.safe.set_fee_wallets(ALICE(), ALICE()), 'Vault: caller is not owner');
    expect_err(s.safe.set_buyback_bps(10_000), 'Vault: caller is not owner');
    stop_cheat_caller_address(v);
    start_cheat_caller_address(v, OWNER());
    expect_err(s.safe.set_fee_wallets(zero(), TREASURY()), 'Vault: bad fee wallet');
    expect_err(s.safe.set_fee_wallets(BUYBACK(), zero()), 'Vault: bad fee wallet');
    expect_err(s.safe.set_fee_wallets(v, TREASURY()), 'Vault: bad fee wallet');
    expect_err(s.safe.set_fee_wallets(BUYBACK(), v), 'Vault: bad fee wallet');
    expect_err(s.safe.set_buyback_bps(2999), 'Vault: buyback share off range');
    expect_err(s.safe.set_buyback_bps(0), 'Vault: buyback share off range');
    expect_err(s.safe.set_buyback_bps(10_001), 'Vault: buyback share off range');
    let mut spy = spy_events();
    s.vault.set_fee_wallets(BUYBACK(), TREASURY());
    s.vault.set_buyback_bps(10_000);
    assert_eq!(s.vault.get_fee_wallets(), (BUYBACK(), TREASURY(), 10_000));
    s.vault.set_buyback_bps(3000);
    stop_cheat_caller_address(v);
    assert_eq!(s.vault.get_fee_wallets(), (BUYBACK(), TREASURY(), 3000));
    spy
        .assert_emitted(
            @array![
                (
                    v,
                    QuantumVaultV2::Event::FeeWalletsSet(
                        QuantumVaultV2::FeeWalletsSet { buyback: BUYBACK(), treasury: TREASURY() },
                    ),
                ),
                (
                    v,
                    QuantumVaultV2::Event::BuybackShareSet(
                        QuantumVaultV2::BuybackShareSet { bps: 10_000 },
                    ),
                ),
            ],
        );
}

#[test]
#[feature("safe_dispatcher")]
fn sweep_fees_pays_out_the_ledger_and_nothing_else() {
    let s = setup();
    let v = s.vault.contract_address;
    let tree = tree_h4();
    let id = open(s.vault, @tree);
    let bystander = open(s.vault, @tree_b());
    fund_and_deposit(s.vault, s.token, id, ALICE(), 1_000_000);
    fund_and_deposit(s.vault, s.token, bystander, ALICE(), 777);
    // 40,400 pays a fee of 101.
    withdraw_as_relayer(s.vault, @tree, id, s.token, BOB(), 40_400, 0, zero());
    assert_eq!(s.vault.get_token_info(s.token).fees_accrued, 101);

    // While a wallet is unset nothing can be swept.
    expect_err(s.safe.sweep_fees(s.token), 'Vault: fee wallets not set');
    start_cheat_caller_address(v, OWNER());
    s.vault.set_fee_wallets(BUYBACK(), TREASURY());
    stop_cheat_caller_address(v);
    expect_err(s.safe.sweep_fees(addr('other')), 'Vault: token not allowed');
    expect_err(s.safe.sweep_fees(s.token2), 'Vault: nothing to sweep');

    // Anyone can sweep. 30% of 101 rounded down is 30, the rest is 71.
    let mut spy = spy_events();
    start_cheat_caller_address(v, CAROL());
    s.vault.sweep_fees(s.token);
    stop_cheat_caller_address(v);
    assert_eq!(balance(s.token, BUYBACK()), 30);
    assert_eq!(balance(s.token, TREASURY()), 71);
    assert_eq!(balance(s.token, CAROL()), 0);
    spy
        .assert_emitted(
            @array![
                (
                    v,
                    QuantumVaultV2::Event::FeesSwept(
                        QuantumVaultV2::FeesSwept {
                            token: s.token, to_buyback: 30, to_treasury: 71, by: CAROL(),
                        },
                    ),
                ),
            ],
        );
    // The ledger is empty, and the contract holds exactly the vault balances.
    let info = s.vault.get_token_info(s.token);
    assert_eq!((info.fees_accrued, info.total_deposited), (0, 1_000_000 - 40_400 + 777));
    assert_eq!(balance(s.token, v), info.total_deposited);
    assert_eq!(s.vault.balance_of(id, s.token), 1_000_000 - 40_400);
    assert_eq!(s.vault.balance_of(bystander, s.token), 777);
    expect_err(s.safe.sweep_fees(s.token), 'Vault: nothing to sweep');

    // With the share at 100% everything goes to the buyback wallet.
    start_cheat_caller_address(v, OWNER());
    s.vault.set_buyback_bps(10_000);
    stop_cheat_caller_address(v);
    withdraw_as_relayer(s.vault, @tree, id, s.token, BOB(), 40_400, 0, zero());
    s.vault.sweep_fees(s.token);
    assert_eq!(balance(s.token, BUYBACK()), 131);
    assert_eq!(balance(s.token, TREASURY()), 71);
    assert_ledger(s.vault, s.token);
}

#[test]
fn fees_of_each_token_are_kept_apart() {
    let s = setup_full();
    let tree = tree_h4();
    let id = open(s.vault, @tree);
    fund_and_deposit(s.vault, s.token, id, ALICE(), 1_000_000);
    fund_and_deposit(s.vault, s.token2, id, ALICE(), 1_000_000);
    fund_and_deposit_x(s.vault, s.xtoken, id, ALICE(), 1_000_000);
    withdraw_as_relayer(s.vault, @tree, id, s.token, BOB(), 100_000, 0, zero());
    withdraw_as_relayer(s.vault, @tree, id, s.token2, BOB(), 200_000, 0, zero());
    withdraw_as_relayer(s.vault, @tree, id, s.xtoken, BOB(), 400_000, 0, zero());
    assert_eq!(s.vault.get_token_info(s.token).fees_accrued, 250);
    assert_eq!(s.vault.get_token_info(s.token2).fees_accrued, 500);
    assert_eq!(s.vault.get_token_info(s.xtoken).fees_accrued, 1000);
    s.vault.sweep_fees(s.token2);
    assert_eq!(balance(s.token2, BUYBACK()) + balance(s.token2, TREASURY()), 500);
    assert_eq!(balance(s.token, BUYBACK()) + balance(s.xtoken, BUYBACK()), 0);
    assert_eq!(s.vault.get_token_info(s.token).fees_accrued, 250);
    for token in array![s.token, s.token2, s.xtoken] {
        assert_ledger(s.vault, token);
    }
}
