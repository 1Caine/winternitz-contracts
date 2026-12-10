//! Withdrawals always work (docs/SPEC-V2.md section 2).
//!
//! 1. A withdrawal calls nothing but `balance_of` and `transfer` on the token
//!    being withdrawn. This is read from the call trace of real withdrawals.
//! 2. Nothing outside the vault's own key tree can stop one: not the pause,
//!    not caps, not an unset or blocked fee wallet, not an unset or broken
//!    $WOTS token, not a reverting or gas-burning rate source, not the fees.

use snforge_std::trace::{CallTrace, get_call_trace};
use snforge_std::{start_cheat_caller_address, stop_cheat_caller_address};
use starknet::ContractAddress;
use winternitz_vault_v2::interfaces::{
    IQuantumVaultV2DispatcherTrait, IQuantumVaultV2SafeDispatcherTrait,
};
use crate::mocks::{ITestTokenDispatcherTrait, rate_mode};
use crate::signer::Tree;
use crate::utils::{
    ALICE, BOB, BUYBACK, CAROL, DAY, EXPIRY, ONE, OWNER, Setup, T0, TIER2, TREASURY, addr,
    assert_ledger, balance, deploy_test_token, expect_err, fund_and_deposit, fund_and_deposit_x,
    fund_and_stake, open, set_time, setup, setup_full, sign_rotate, sign_withdraw, tree_a,
    tree_b, tree_h4, withdraw_as_relayer, xt, zero,
};

/// A vault holding both plain tokens and the yield token.
fn loaded(s: Setup) -> (Tree, felt252) {
    let tree = tree_h4();
    let id = open(s.vault, @tree);
    fund_and_deposit(s.vault, s.token, id, ALICE(), 1_000_000);
    fund_and_deposit(s.vault, s.token2, id, ALICE(), 1_000_000);
    fund_and_deposit_x(s.vault, s.xtoken, id, ALICE(), 1000 * ONE);
    (tree, id)
}

/// The last call the test made, which must be `expected` on `target`.
fn last_call(target: ContractAddress, expected: felt252) -> CallTrace {
    let trace = get_call_trace();
    let call = trace.nested_calls.at(trace.nested_calls.len() - 1).clone();
    assert_eq!(call.entry_point.contract_address, target);
    assert_eq!(call.entry_point.entry_point_selector, expected);
    call
}

/// Checks that `call` made exactly three calls, all to `token`:
/// `balance_of`, `transfer`, `balance_of`, and that none of those called on.
fn assert_only_touches(call: @CallTrace, token: ContractAddress) {
    let selectors = array![selector!("balance_of"), selector!("transfer"), selector!("balance_of")];
    assert_eq!(call.nested_calls.len(), 3, "withdraw made another call");
    for i in 0..3_u32 {
        let inner = call.nested_calls.at(i);
        assert_eq!(*inner.entry_point.contract_address, token, "withdraw called another contract");
        assert_eq!(*inner.entry_point.entry_point_selector, *selectors.at(i));
        assert_eq!(inner.entry_point.call_type, @snforge_std::trace::CallType::Call);
    }
}

#[test]
fn withdraw_calls_only_balance_of_and_transfer_on_the_withdrawn_token() {
    let s = setup_full();
    let (tree, id) = loaded(s);
    let v = s.vault.contract_address;
    // A state in which every optional part is live: a staker with a discount,
    // a yield token with a gain, fee wallets set.
    fund_and_stake(s, id, CAROL(), TIER2 / 10);
    set_time(T0 + 200 * DAY);
    xt(s.xtoken).set_rate(12 * ONE / 10);
    s.vault.poke_rate(s.xtoken);
    let rate_calls = xt(s.xtoken).rate_calls();

    for token in array![s.token, s.token2, s.xtoken] {
        let amount: u256 = if token == s.xtoken {
            100 * ONE
        } else {
            100_000
        };
        let quote = s.vault.quote_withdraw(id, token, amount, CAROL());
        assert!(quote.fee_withdraw != 0);
        withdraw_as_relayer(s.vault, @tree, id, token, BOB(), amount, quote.received, CAROL());
        let call = last_call(v, selector!("withdraw"));
        assert_only_touches(@call, token);
        assert_eq!(balance(token, BOB()), quote.received);
    }
    // The yield fee was charged, and the rate source was never asked.
    assert!(s.vault.get_token_info(s.xtoken).fees_accrued > 100 * ONE * 12 / 10_000);
    assert_eq!(xt(s.xtoken).rate_calls(), rate_calls);
    // The check has teeth: a deposit of the yield token does read the rate.
    fund_and_deposit_x(s.vault, s.xtoken, id, ALICE(), ONE);
    assert_eq!(xt(s.xtoken).rate_calls(), rate_calls + 1);
}

#[test]
fn rotate_calls_only_the_v1_view() {
    let s = setup();
    let (tree, id) = loaded(s);
    let next = tree_b();
    let sig = sign_rotate(@tree, 0, s.vault.contract_address, id, @next, 0);
    s.vault.rotate_root(id, next.pub_seed, next.root, next.h, EXPIRY, sig.span());
    let call = last_call(s.vault.contract_address, selector!("rotate_root"));
    assert_eq!(call.nested_calls.len(), 1);
    let inner = call.nested_calls.at(0);
    assert_eq!(*inner.entry_point.contract_address, s.v1.contract_address);
    assert_eq!(*inner.entry_point.entry_point_selector, selector!("get_vault"));
}

/// The state right after deployment: nothing configured, then paused, caps
/// at zero and the highest fees scheduled. Everything comes out.
#[test]
#[feature("safe_dispatcher")]
fn withdrawals_work_paused_with_no_fee_wallet_and_no_wots_token() {
    let s = setup();
    let (tree, id) = loaded(s);
    let v = s.vault.contract_address;
    start_cheat_caller_address(v, OWNER());
    s.vault.pause();
    for token in array![s.token, s.token2, s.xtoken] {
        s.vault.set_caps(token, 0, 0);
    }
    s.vault.schedule_fees(50, 2000, 30 * DAY, 1000, 10_000);
    stop_cheat_caller_address(v);
    set_time(T0 + 30 * DAY);
    assert_eq!(s.vault.get_fee_wallets(), (zero(), zero(), 3000));
    assert_eq!(s.vault.get_wots().token, zero());

    // In two steps per token, to the last unit, naming any staker.
    for token in array![s.token, s.token2, s.xtoken] {
        let held = s.vault.balance_of(id, token);
        let first = held / 3;
        let q1 = s.vault.quote_withdraw(id, token, first, CAROL());
        withdraw_as_relayer(s.vault, @tree, id, token, BOB(), first, q1.received, CAROL());
        let q2 = s.vault.quote_withdraw(id, token, held - first, zero());
        withdraw_as_relayer(s.vault, @tree, id, token, BOB(), held - first, q2.received, zero());
        assert_eq!(s.vault.balance_of(id, token), 0);
        assert_eq!(balance(token, BOB()), q1.received + q2.received);
        // At the cap of 0.5%, the recipient still got at least 99.5%.
        assert!(balance(token, BOB()) >= held - held * 50 / 10_000);
        assert_ledger(s.vault, token);
    }
    // The fees sit in the ledger. Nobody can sweep them while no wallet is set.
    expect_err(s.safe.sweep_fees(s.token), 'Vault: fee wallets not set');
    // Rotation works in the same state.
    let next = tree_a();
    let info = s.vault.get_vault(id);
    let sig = sign_rotate(@tree, info.next_leaf, v, id, @next, info.nonce);
    s.vault.rotate_root(id, next.pub_seed, next.root, next.h, EXPIRY, sig.span());
}

#[test]
#[feature("safe_dispatcher")]
fn a_reverting_or_gas_burning_rate_source_never_blocks_a_withdrawal() {
    let s = setup_full();
    let (tree, id) = loaded(s);
    set_time(T0 + 200 * DAY);
    xt(s.xtoken).set_rate(12 * ONE / 10);
    s.vault.poke_rate(s.xtoken);

    // The rate view reverts from now on.
    xt(s.xtoken).set_rate_mode(rate_mode::REVERT);
    expect_err(s.safe.poke_rate(s.xtoken), 'TestToken: rate reverts');
    xt(s.xtoken).mint(ALICE(), 5);
    start_cheat_caller_address(s.vault.contract_address, ALICE());
    expect_err(s.safe.deposit(id, s.xtoken, 5), 'TestToken: rate reverts');
    stop_cheat_caller_address(s.vault.contract_address);
    let calls = xt(s.xtoken).rate_calls();
    // The yield token itself comes out, with its yield fee from the stored rate.
    let quote = s.vault.quote_withdraw(id, s.xtoken, 300 * ONE, zero());
    assert!(quote.fee_yield != 0);
    withdraw_as_relayer(s.vault, @tree, id, s.xtoken, BOB(), 300 * ONE, quote.received, zero());
    assert_eq!(balance(s.xtoken, BOB()), quote.received);
    // So does every other token.
    withdraw_as_relayer(s.vault, @tree, id, s.token, BOB(), 1_000_000, 997_500, zero());
    withdraw_as_relayer(s.vault, @tree, id, s.token2, BOB(), 1_000_000, 997_500, zero());

    // The rate view now loops until the gas is gone. A withdrawal that went
    // near it would never return. (The view itself is not called here: a call
    // that never ends cannot be caught by a test.)
    xt(s.xtoken).set_rate_mode(rate_mode::BURN_GAS);
    let quote = s.vault.quote_withdraw(id, s.xtoken, 700 * ONE, zero());
    withdraw_as_relayer(s.vault, @tree, id, s.xtoken, BOB(), 700 * ONE, quote.received, zero());
    assert_eq!(s.vault.balance_of(id, s.xtoken), 0);
    assert_eq!(xt(s.xtoken).rate_calls(), calls);
    assert_ledger(s.vault, s.xtoken);
}

#[test]
#[feature("safe_dispatcher")]
fn a_broken_wots_token_never_blocks_a_withdrawal() {
    let s = setup();
    let v = s.vault.contract_address;
    // The stake token is one that can break completely.
    let wots = deploy_test_token();
    xt(wots).mint(CAROL(), 1_000_000_000 * ONE);
    start_cheat_caller_address(v, OWNER());
    s.vault.set_wots_token(wots);
    stop_cheat_caller_address(v);
    let (tree, id) = loaded(s);
    start_cheat_caller_address(v, CAROL());
    s.vault.stake(id, 1_000_000 * ONE);
    stop_cheat_caller_address(v);
    set_time(T0 + 7 * DAY);
    assert_eq!(s.vault.get_stake(id, CAROL()).discount_bps, 10_000);

    // Every entry point of the token panics now: transfers, balances, supply.
    xt(wots).set_broken(true);
    expect_err(s.safe.sync_wots_supply(), 'TestToken: broken');
    start_cheat_caller_address(v, CAROL());
    expect_err(s.safe.stake(id, 1), 'TestToken: broken');
    expect_err(s.safe.unstake(id, 1), 'TestToken: broken');
    stop_cheat_caller_address(v);

    // Withdrawals of every vault token go through, with and without naming
    // the staker. The discount is read from the vault's own storage.
    withdraw_as_relayer(s.vault, @tree, id, s.token, BOB(), 500_000, 500_000, CAROL());
    withdraw_as_relayer(s.vault, @tree, id, s.token, BOB(), 500_000, 498_750, zero());
    withdraw_as_relayer(s.vault, @tree, id, s.token2, BOB(), 1_000_000, 1_000_000, CAROL());
    withdraw_as_relayer(s.vault, @tree, id, s.xtoken, BOB(), 1000 * ONE, 1000 * ONE, CAROL());
    assert_eq!(balance(s.token, BOB()), 998_750);
    assert_eq!(balance(s.xtoken, BOB()), 1000 * ONE);
    // Once the token works again the stake comes back in full.
    xt(wots).set_broken(false);
    start_cheat_caller_address(v, CAROL());
    s.vault.unstake(id, 1_000_000 * ONE);
    stop_cheat_caller_address(v);
    assert_eq!(balance(wots, CAROL()), 1_000_000_000 * ONE);
}

/// A fee wallet that cannot receive (the token refuses transfers to it) only
/// stops the sweep. No withdrawal ever sends anything to a fee wallet.
#[test]
#[feature("safe_dispatcher")]
fn a_fee_wallet_that_cannot_receive_never_blocks_a_withdrawal() {
    let s = setup_full();
    let (tree, id) = loaded(s);
    xt(s.xtoken).set_blocked(TREASURY());
    withdraw_as_relayer(s.vault, @tree, id, s.xtoken, BOB(), 400 * ONE, 399 * ONE, zero());
    assert_eq!(balance(s.xtoken, BOB()), 399 * ONE);
    expect_err(s.safe.sweep_fees(s.xtoken), 'TestToken: blocked');
    // The failed sweep moved nothing: the fees are still in the ledger.
    assert_eq!(s.vault.get_token_info(s.xtoken).fees_accrued, ONE);
    assert_eq!(balance(s.xtoken, BUYBACK()), 0);
    withdraw_as_relayer(s.vault, @tree, id, s.xtoken, BOB(), 600 * ONE, 0, zero());
    assert_eq!(s.vault.balance_of(id, s.xtoken), 0);
    assert_ledger(s.vault, s.xtoken);
    // With the block lifted the sweep goes through.
    xt(s.xtoken).set_blocked(zero());
    s.vault.sweep_fees(s.xtoken);
    assert_eq!(balance(s.xtoken, BUYBACK()) + balance(s.xtoken, TREASURY()), 25 * ONE / 10);
}

/// The fee ledger is a u128. If a fee could not be added to it, the fee is
/// waived and the withdrawal goes through in full.
#[test]
fn a_full_fee_ledger_waives_the_fee_instead_of_blocking() {
    let s = setup_full();
    let (tree, id) = loaded(s);
    let max: u128 = 0xffffffffffffffffffffffffffffffff;
    snforge_std::store(
        s.vault.contract_address,
        snforge_std::map_entry_address(selector!("fees_accrued"), [s.token.into()].span()),
        [(max - 100).into()].span(),
    );
    // A fee of 100 still fits.
    withdraw_as_relayer(s.vault, @tree, id, s.token, BOB(), 40_000, 39_900, zero());
    assert_eq!(s.vault.get_token_info(s.token).fees_accrued, max.into());
    // The next fee would not. The quote says so and the withdrawal pays in full.
    let quote = s.vault.quote_withdraw(id, s.token, 40_000, zero());
    assert_eq!((quote.fee_withdraw, quote.received), (0, 40_000));
    withdraw_as_relayer(s.vault, @tree, id, s.token, addr('payee'), 40_000, 40_000, zero());
    assert_eq!(balance(s.token, addr('payee')), 40_000);
    assert_eq!(s.vault.get_token_info(s.token).fees_accrued, max.into());
}

/// The owner pauses and then tries to use a vault's signature for itself.
/// The pause gives it nothing: the signature pays the signed recipient only.
#[test]
#[feature("safe_dispatcher")]
fn pause_adds_no_power_over_a_withdrawal() {
    let s = setup_full();
    let (tree, id) = loaded(s);
    let v = s.vault.contract_address;
    let sig = sign_withdraw(@tree, 0, v, id, s.token, BOB(), 1000, 0, 0);
    start_cheat_caller_address(v, OWNER());
    s.vault.pause();
    expect_err(
        s.safe.withdraw(id, s.token, OWNER(), 1000, 0, EXPIRY, zero(), sig.span()),
        'Vault: invalid signature',
    );
    s.vault.withdraw(id, s.token, BOB(), 1000, 0, EXPIRY, zero(), sig.span());
    stop_cheat_caller_address(v);
    assert_eq!(balance(s.token, BOB()), 998);
    assert_eq!(balance(s.token, OWNER()), 0);
}
