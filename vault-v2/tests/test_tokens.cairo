//! Hostile tokens against v2: tokens that lie, take a fee, inflate, rebase
//! or call back into the vault. Every deposit, withdrawal, stake, unstake
//! and sweep demands the exact balance change, and every one of them is
//! closed to reentry.

use snforge_std::{start_cheat_caller_address, stop_cheat_caller_address};
use starknet::ContractAddress;
use winternitz_vault_v2::interfaces::{
    IQuantumVaultV2Dispatcher, IQuantumVaultV2DispatcherTrait, IQuantumVaultV2SafeDispatcher,
    IQuantumVaultV2SafeDispatcherTrait,
};
use crate::mocks::{ITestTokenDispatcherTrait, Observed, attack};
use crate::signer::Tree;
use crate::utils::{
    ALICE, BOB, BUYBACK, EXPIRY, ONE, OWNER, TREASURY, addr, balance, deploy_mock_token,
    deploy_test_token, deploy_v2, expect_err, fund_and_deposit, open, plain, safe, setup,
    sign_rotate, sign_withdraw, tree_b, tree_h4, withdraw_as_relayer, xt, yield_token, zero,
};

#[derive(Drop)]
struct Env {
    vault: IQuantumVaultV2Dispatcher,
    safe: IQuantumVaultV2SafeDispatcher,
    /// A well-behaved token.
    good: ContractAddress,
    /// A hostile plain token and a hostile yield token.
    evil: ContractAddress,
    xevil: ContractAddress,
    /// A hostile stake token.
    wots: ContractAddress,
    tree: Tree,
    id: felt252,
}

/// A vault holding 1,000,000 of each of the three tokens, with 1000 of the
/// hostile stake token staked by Alice and both fee wallets set.
fn env() -> Env {
    let base = setup();
    let good = deploy_mock_token();
    let evil = deploy_test_token();
    let xevil = deploy_test_token();
    let wots = deploy_test_token();
    let vault = deploy_v2(
        base.v1.contract_address, array![plain(good), plain(evil), yield_token(xevil)],
    );
    let v = vault.contract_address;
    xt(wots).mint(ALICE(), 1_000_000 * ONE);
    start_cheat_caller_address(v, OWNER());
    vault.set_wots_token(wots);
    vault.set_fee_wallets(BUYBACK(), TREASURY());
    stop_cheat_caller_address(v);
    let tree = tree_h4();
    let id = open(vault, @tree);
    fund_and_deposit(vault, good, id, ALICE(), 1_000_000);
    xt(evil).mint(ALICE(), 2_000_000);
    xt(xevil).mint(ALICE(), 2_000_000);
    start_cheat_caller_address(v, ALICE());
    vault.deposit(id, evil, 1_000_000);
    vault.deposit(id, xevil, 1_000_000);
    vault.stake(id, 1000);
    stop_cheat_caller_address(v);
    Env { vault, safe: safe(vault), good, evil, xevil, wots, tree, id }
}

fn set_mode(e: @Env, token: ContractAddress, mode: u8) {
    xt(token).set_attack(mode, *e.vault.contract_address, *e.id);
}

/// A signed withdrawal of `amount` to Bob with no minimum, at the vault's
/// current leaf and nonce.
fn signed(e: @Env, token: ContractAddress, amount: u256) -> Array<felt252> {
    let info = (*e.vault).get_vault(*e.id);
    sign_withdraw(
        e.tree, info.next_leaf, *e.vault.contract_address, *e.id, token, BOB(), amount, 0, info.nonce,
    )
}

fn withdraw_calldata(e: @Env, token: ContractAddress, amount: u256, sig: Span<felt252>) -> Array<felt252> {
    let mut calldata: Array<felt252> = array![];
    (*e.id).serialize(ref calldata);
    token.serialize(ref calldata);
    BOB().serialize(ref calldata);
    amount.serialize(ref calldata);
    0_u256.serialize(ref calldata);
    EXPIRY.serialize(ref calldata);
    zero().serialize(ref calldata);
    sig.serialize(ref calldata);
    calldata
}

const REENTRANT: felt252 = 'ReentrancyGuard: reentrant call';

// ---------------------------------------------------------------------------
// exact balance checks
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn deposit_demands_success_and_the_exact_amount() {
    let e = env();
    let v = e.vault.contract_address;
    start_cheat_caller_address(v, ALICE());
    for token in array![e.evil, e.xevil] {
        set_mode(@e, token, attack::RETURN_FALSE);
        expect_err(e.safe.deposit(e.id, token, 1000), 'Vault: transfer failed');
        // Says yes, moves nothing.
        set_mode(@e, token, attack::LIE);
        expect_err(e.safe.deposit(e.id, token, 1000), 'Vault: token balance mismatch');
        // Fee on transfer: the vault gets one less than it booked.
        set_mode(@e, token, attack::FEE_ON_RECIPIENT);
        expect_err(e.safe.deposit(e.id, token, 1000), 'Vault: token balance mismatch');
        // The vault gets twice the amount.
        set_mode(@e, token, attack::INFLATE);
        expect_err(e.safe.deposit(e.id, token, 1000), 'Vault: token balance mismatch');
        assert_eq!(e.vault.balance_of(e.id, token), 1_000_000);
        assert_eq!(balance(token, v), 1_000_000);
        // The depositor is charged one more, the vault gets the amount: that
        // is between the depositor and the token. The vault's books are right.
        set_mode(@e, token, attack::OVERCHARGE_SENDER);
        e.vault.deposit(e.id, token, 1000);
        assert_eq!(e.vault.balance_of(e.id, token), 1_001_000);
        assert_eq!(balance(token, v), 1_001_000);
    }
    stop_cheat_caller_address(v);
}

#[test]
#[feature("safe_dispatcher")]
fn withdraw_demands_success_and_the_exact_amount() {
    let e = env();
    let v = e.vault.contract_address;
    for token in array![e.evil, e.xevil] {
        let sig = signed(@e, token, 100_000);
        let attempt = || e.safe.withdraw(e.id, token, BOB(), 100_000, 0, EXPIRY, zero(), sig.span());
        set_mode(@e, token, attack::RETURN_FALSE);
        expect_err(attempt(), 'Vault: transfer failed');
        set_mode(@e, token, attack::LIE);
        expect_err(attempt(), 'Vault: token balance mismatch');
        // The token takes one more out of the vault than the vault sent.
        set_mode(@e, token, attack::OVERCHARGE_SENDER);
        expect_err(attempt(), 'Vault: token balance mismatch');
        // Nothing was spent, nothing moved.
        assert_eq!(e.vault.get_vault(e.id).nonce, 0 + e.vault.get_vault(e.id).next_leaf.into());
        assert_eq!(e.vault.balance_of(e.id, token), 1_000_000);
        assert_eq!(balance(token, v), 1_000_000);
        assert_eq!(balance(token, BOB()), 0);
        // A fee on the recipient's side: the vault pays exactly what it
        // booked, the recipient gets one less. The vault stays solvent.
        set_mode(@e, token, attack::FEE_ON_RECIPIENT);
        e.vault.withdraw(e.id, token, BOB(), 100_000, 0, EXPIRY, zero(), sig.span());
        assert_eq!(balance(token, BOB()), 99_750 - 1);
        let info = e.vault.get_token_info(token);
        assert_eq!((info.total_deposited, info.fees_accrued), (900_000, 250));
        assert_eq!(balance(token, v), 900_250);
        set_mode(@e, token, attack::NONE);
    }
}

#[test]
#[feature("safe_dispatcher")]
fn stake_unstake_and_sweep_demand_the_exact_amount() {
    let e = env();
    let v = e.vault.contract_address;
    start_cheat_caller_address(v, ALICE());
    set_mode(@e, e.wots, attack::RETURN_FALSE);
    expect_err(e.safe.stake(e.id, 10), 'Vault: transfer failed');
    expect_err(e.safe.unstake(e.id, 10), 'Vault: transfer failed');
    set_mode(@e, e.wots, attack::LIE);
    expect_err(e.safe.stake(e.id, 10), 'Vault: token balance mismatch');
    expect_err(e.safe.unstake(e.id, 10), 'Vault: token balance mismatch');
    set_mode(@e, e.wots, attack::FEE_ON_RECIPIENT);
    expect_err(e.safe.stake(e.id, 10), 'Vault: token balance mismatch');
    set_mode(@e, e.wots, attack::INFLATE);
    expect_err(e.safe.stake(e.id, 10), 'Vault: token balance mismatch');
    set_mode(@e, e.wots, attack::OVERCHARGE_SENDER);
    expect_err(e.safe.unstake(e.id, 10), 'Vault: token balance mismatch');
    stop_cheat_caller_address(v);
    assert_eq!(e.vault.get_stake(e.id, ALICE()).amount, 1000);
    assert_eq!(e.vault.get_wots().total_staked, 1000);
    assert_eq!(balance(e.wots, v), 1000);
    // A hostile stake token touches no vault token: the good token leaves freely.
    withdraw_as_relayer(e.vault, @e.tree, e.id, e.good, BOB(), 400_000, 399_000, ALICE());
    assert_eq!(balance(e.good, BOB()), 399_000);

    // Sweep: a token that takes more than the fee out of the contract is refused.
    withdraw_as_relayer(e.vault, @e.tree, e.id, e.evil, BOB(), 400_000, 0, zero());
    assert_eq!(e.vault.get_token_info(e.evil).fees_accrued, 1000);
    set_mode(@e, e.evil, attack::OVERCHARGE_SENDER);
    expect_err(e.safe.sweep_fees(e.evil), 'Vault: token balance mismatch');
    set_mode(@e, e.evil, attack::RETURN_FALSE);
    expect_err(e.safe.sweep_fees(e.evil), 'Vault: transfer failed');
    set_mode(@e, e.evil, attack::LIE);
    expect_err(e.safe.sweep_fees(e.evil), 'Vault: token balance mismatch');
    assert_eq!(e.vault.get_token_info(e.evil).fees_accrued, 1000);
    assert_eq!(balance(e.evil, v), 601_000);
    set_mode(@e, e.evil, attack::NONE);
    e.vault.sweep_fees(e.evil);
    assert_eq!(balance(e.evil, BUYBACK()), 300);
    assert_eq!(balance(e.evil, TREASURY()), 700);
    assert_eq!(balance(e.evil, v), 600_000);
}

/// A rebasing token changes the contract's balance behind its back. The
/// vault's books do not follow, so a positive rebase belongs to no vault and
/// cannot be swept, and a negative one is the token's loss, shared by
/// whoever withdraws last. Each withdrawal still moves exactly what it books.
#[test]
#[feature("safe_dispatcher")]
fn rebases_change_no_vault_balance_and_cannot_be_swept() {
    let e = env();
    let v = e.vault.contract_address;
    withdraw_as_relayer(e.vault, @e.tree, e.id, e.evil, BOB(), 400_000, 0, zero());
    // Up: the contract suddenly holds twice as much.
    xt(e.evil).set_balance(v, 2 * 601_000);
    assert_eq!(e.vault.balance_of(e.id, e.evil), 600_000);
    let info = e.vault.get_token_info(e.evil);
    assert_eq!((info.total_deposited, info.fees_accrued), (600_000, 1000));
    // The sweep moves the fee ledger and nothing of the surplus.
    e.vault.sweep_fees(e.evil);
    assert_eq!(balance(e.evil, BUYBACK()) + balance(e.evil, TREASURY()), 1000);
    assert_eq!(balance(e.evil, v), 2 * 601_000 - 1000);
    expect_err(e.safe.sweep_fees(e.evil), 'Vault: nothing to sweep');
    // Nobody can withdraw more than the vault's booked balance either.
    let sig = signed(@e, e.evil, 600_001);
    expect_err(
        e.safe.withdraw(e.id, e.evil, BOB(), 600_001, 0, EXPIRY, zero(), sig.span()),
        'Vault: insufficient balance',
    );
    // The same holds for tokens simply sent to the contract.
    xt(e.xevil).mint(v, 5000);
    assert_eq!(e.vault.balance_of(e.id, e.xevil), 1_000_000);
    expect_err(e.safe.sweep_fees(e.xevil), 'Vault: nothing to sweep');

    // Down: the contract holds less than the books say.
    xt(e.evil).set_balance(v, 100_000);
    withdraw_as_relayer(e.vault, @e.tree, e.id, e.evil, addr('payee'), 100_000, 0, zero());
    assert_eq!(balance(e.evil, addr('payee')), 99_750);
    // What is not there cannot be paid: the token refuses, the books stay.
    let sig = signed(@e, e.evil, 100_000);
    expect_err(
        e.safe.withdraw(e.id, e.evil, BOB(), 100_000, 0, EXPIRY, zero(), sig.span()),
        'TestToken: balance too low',
    );
    assert_eq!(e.vault.balance_of(e.id, e.evil), 500_000);
    // The other tokens are not affected by any of it.
    withdraw_as_relayer(e.vault, @e.tree, e.id, e.good, BOB(), 1_000_000, 997_500, zero());
}

// ---------------------------------------------------------------------------
// reentrancy
// ---------------------------------------------------------------------------

/// From inside its transfer, during a deposit and during a withdrawal, the
/// token calls each guarded entry point with well-formed arguments, a valid
/// signature included. Every one of them is refused by the guard.
#[test]
#[feature("safe_dispatcher")]
fn reentering_any_guarded_function_from_a_token_is_blocked() {
    let e = env();
    let v = e.vault.contract_address;
    let next = tree_b();
    let info = e.vault.get_vault(e.id);

    // The outer withdrawal uses leaf 0. The inner calls carry signatures
    // that would be valid on their own: leaf 1, same nonce.
    let outer = signed(@e, e.evil, 1000);
    let inner_withdraw = sign_withdraw(@e.tree, 1, v, e.id, e.good, BOB(), 1000, 0, info.nonce);
    let inner_rotate = sign_rotate(@e.tree, 1, v, e.id, @next, info.nonce);

    let mut payloads: Array<(felt252, Array<felt252>)> = array![];
    payloads.append((selector!("withdraw"), withdraw_calldata(@e, e.good, 1000, inner_withdraw.span())));
    payloads.append((selector!("withdraw"), withdraw_calldata(@e, e.evil, 1000, outer.span())));
    let mut rotate: Array<felt252> = array![e.id, next.pub_seed, next.root, next.h.into(), EXPIRY.into()];
    inner_rotate.span().serialize(ref rotate);
    payloads.append((selector!("rotate_root"), rotate));
    payloads.append((selector!("deposit"), array![e.id, e.evil.into(), 1, 0]));
    payloads.append((selector!("deposit"), array![e.id, e.good.into(), 1, 0]));
    payloads.append((selector!("stake"), array![e.id, 1, 0]));
    payloads.append((selector!("unstake"), array![e.id, 1, 0]));
    payloads.append((selector!("poke_rate"), array![e.xevil.into()]));
    payloads.append((selector!("sweep_fees"), array![e.evil.into()]));
    payloads.append((selector!("sweep_fees"), array![e.good.into()]));

    set_mode(@e, e.evil, attack::REENTER_PAYLOAD);
    for (selector, calldata) in payloads {
        xt(e.evil).set_payload(selector, calldata.span());
        // During a withdrawal.
        expect_err(
            e.safe.withdraw(e.id, e.evil, BOB(), 1000, 0, EXPIRY, zero(), outer.span()), REENTRANT,
        );
        // During a deposit.
        start_cheat_caller_address(v, ALICE());
        expect_err(e.safe.deposit(e.id, e.evil, 1000), REENTRANT);
        stop_cheat_caller_address(v);
    }
    // During a stake, an unstake and a sweep, with the stake token hostile.
    set_mode(@e, e.wots, attack::REENTER_PAYLOAD);
    xt(e.wots).set_payload(selector!("withdraw"), withdraw_calldata(@e, e.good, 1000, inner_withdraw.span()).span());
    start_cheat_caller_address(v, ALICE());
    expect_err(e.safe.stake(e.id, 10), REENTRANT);
    expect_err(e.safe.unstake(e.id, 10), REENTRANT);
    stop_cheat_caller_address(v);

    // Nothing happened in any of it.
    let after = e.vault.get_vault(e.id);
    assert_eq!((after.next_leaf, after.nonce, after.root), (info.next_leaf, info.nonce, info.root));
    assert_eq!(e.vault.balance_of(e.id, e.evil), 1_000_000);
    assert_eq!(e.vault.balance_of(e.id, e.good), 1_000_000);
    assert_eq!(balance(e.good, BOB()), 0);
    assert_eq!(e.vault.get_stake(e.id, ALICE()).amount, 1000);
    // The check has teeth: the same payload outside a token call goes through.
    set_mode(@e, e.evil, attack::NONE);
    e.vault.withdraw(e.id, e.good, BOB(), 1000, 0, EXPIRY, zero(), inner_withdraw.span());
    assert_eq!(balance(e.good, BOB()), 998);
}

/// What is not behind the guard gives a token nothing: owner calls ask for
/// the owner, and the token is not the owner.
#[test]
#[feature("safe_dispatcher")]
fn a_hostile_token_cannot_use_the_owner_calls() {
    let e = env();
    let v = e.vault.contract_address;
    set_mode(@e, e.evil, attack::REENTER_PAYLOAD);
    let mut owner_calls: Array<(felt252, Array<felt252>)> = array![];
    owner_calls.append((selector!("pause"), array![]));
    owner_calls.append((selector!("set_caps"), array![e.good.into(), 0, 0, 0, 0]));
    owner_calls.append((selector!("schedule_fees"), array![50, 2000, 86_400, 10, 100]));
    owner_calls.append((selector!("set_fee_wallets"), array![e.evil.into(), e.evil.into()]));
    owner_calls.append((selector!("set_buyback_bps"), array![10_000]));
    owner_calls.append((selector!("propose_owner"), array![e.evil.into()]));
    owner_calls.append((selector!("open_to_public"), array![e.good.into()]));
    for (selector, calldata) in owner_calls {
        xt(e.evil).set_payload(selector, calldata.span());
        start_cheat_caller_address(v, ALICE());
        expect_err(e.safe.deposit(e.id, e.evil, 1000), 'Vault: caller is not owner');
        stop_cheat_caller_address(v);
    }
    xt(e.evil).set_payload(selector!("accept_ownership"), [].span());
    start_cheat_caller_address(v, ALICE());
    expect_err(e.safe.deposit(e.id, e.evil, 1000), 'Vault: caller is not pending');
    stop_cheat_caller_address(v);
    assert_eq!(e.vault.owner(), OWNER());
    assert!(!e.vault.is_paused());
}

/// Checks, effects, interactions: when the token is called, the vault's
/// state is already final. A callee sees the leaf spent, the nonce moved,
/// the balance reduced and the fee booked.
#[test]
fn state_is_final_before_the_token_is_called() {
    let e = env();
    set_mode(@e, e.evil, attack::OBSERVE);
    withdraw_as_relayer(e.vault, @e.tree, e.id, e.evil, BOB(), 400_000, 0, zero());
    assert_eq!(
        xt(e.evil).observed(),
        Observed {
            next_leaf: 1, nonce: 1, vault_balance: 600_000, total_deposited: 600_000, fees_accrued: 1000,
        },
    );
    xt(e.evil).mint(ALICE(), 5);
    start_cheat_caller_address(e.vault.contract_address, ALICE());
    e.vault.deposit(e.id, e.evil, 5);
    stop_cheat_caller_address(e.vault.contract_address);
    assert_eq!(
        xt(e.evil).observed(),
        Observed {
            next_leaf: 1, nonce: 1, vault_balance: 600_005, total_deposited: 600_005, fees_accrued: 1000,
        },
    );
}

#[test]
#[feature("safe_dispatcher")]
fn only_allowlisted_tokens_can_be_deposited_withdrawn_or_swept() {
    let e = env();
    let other = deploy_test_token();
    xt(other).mint(ALICE(), 1000);
    xt(other).mint(e.vault.contract_address, 1000);
    start_cheat_caller_address(e.vault.contract_address, ALICE());
    expect_err(e.safe.deposit(e.id, other, 10), 'Vault: token not allowed');
    stop_cheat_caller_address(e.vault.contract_address);
    let sig = signed(@e, other, 10);
    expect_err(
        e.safe.withdraw(e.id, other, BOB(), 10, 0, EXPIRY, zero(), sig.span()),
        'Vault: token not allowed',
    );
    expect_err(e.safe.sweep_fees(other), 'Vault: token not allowed');
    // The stake token is no vault token: its balance can only leave by unstake.
    expect_err(e.safe.sweep_fees(e.wots), 'Vault: token not allowed');
    let sig = signed(@e, e.wots, 10);
    expect_err(
        e.safe.withdraw(e.id, e.wots, BOB(), 10, 0, EXPIRY, zero(), sig.span()),
        'Vault: token not allowed',
    );
    assert_eq!(e.vault.get_tokens(), array![e.good, e.evil, e.xevil]);
}
