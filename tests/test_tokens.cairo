//! Token handling (hardening list, items 7 and 8).
//!
//! - Only allowlisted tokens move.
//! - A token call that returns false reverts. A token call that returns true
//!   without moving exactly the booked amount reverts too.
//! - `deposit`, `withdraw` and `rotate_root` cannot be reentered, and the
//!   vault's state is already final when the token is called.
//!
//! The hostile token is `EvilToken` in `tests/mocks.cairo`.

use openzeppelin_interfaces::token::erc20::{IERC20Dispatcher, IERC20DispatcherTrait};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_caller_address,
    stop_cheat_caller_address,
};
use starknet::ContractAddress;
use winternitz::interfaces::{
    IQuantumVaultDispatcher, IQuantumVaultDispatcherTrait, IQuantumVaultSafeDispatcher,
    IQuantumVaultSafeDispatcherTrait, TokenConfig,
};
use crate::mocks::{
    IEvilTokenDispatcher, IEvilTokenDispatcherTrait, IMintableDispatcher, IMintableDispatcherTrait,
    Observed, attack,
};
use crate::signer::Tree;
use crate::utils::{
    ALICE, BOB, EXPIRY, GLOBAL_CAP, RELAYER, VAULT_CAP, addr, balance, deploy_mock_token,
    deploy_vault_with, expect_err, fund_and_deposit, open, safe, sign_rotate, sign_withdraw, tree_a,
    tree_b,
};

#[derive(Drop, Copy)]
struct Env {
    vault: IQuantumVaultDispatcher,
    safe: IQuantumVaultSafeDispatcher,
    evil: IEvilTokenDispatcher,
    /// The hostile token's address.
    token: ContractAddress,
    /// A well behaved token on the same allowlist.
    good: ContractAddress,
}

/// A vault that allows the hostile token and one plain token.
fn env() -> Env {
    let (evil, _) = declare("EvilToken").unwrap().contract_class().deploy(@array![]).unwrap();
    let good = deploy_mock_token();
    let vault = deploy_vault_with(
        array![
            TokenConfig { token: evil, vault_cap: VAULT_CAP, global_cap: GLOBAL_CAP },
            TokenConfig { token: good, vault_cap: VAULT_CAP, global_cap: GLOBAL_CAP },
        ],
    );
    Env {
        vault,
        safe: safe(vault),
        evil: IEvilTokenDispatcher { contract_address: evil },
        token: evil,
        good,
    }
}

/// Mints `amount` of the hostile token to Alice and deposits it.
fn deposit_evil(e: Env, vault_id: felt252, amount: u256) {
    e.evil.mint(ALICE(), amount);
    start_cheat_caller_address(e.vault.contract_address, ALICE());
    e.vault.deposit(vault_id, e.token, amount);
    stop_cheat_caller_address(e.vault.contract_address);
}

/// Env with tree A's vault holding 100 of the hostile token.
fn funded() -> (Env, Tree, felt252) {
    let e = env();
    let tree = tree_a();
    let vault_id = open(e.vault, @tree);
    deposit_evil(e, vault_id, 100);
    (e, tree, vault_id)
}

/// The vault's books for the hostile token agree with what it holds.
fn assert_solvent(e: Env, vault_ids: Span<felt252>) {
    let mut sum: u256 = 0;
    for id in vault_ids {
        sum += e.vault.balance_of(*id, e.token);
    }
    assert_eq!(sum, e.vault.get_token_info(e.token).total_deposited);
    assert!(e.evil.balance_of(e.vault.contract_address) >= sum, "vault holds less than it owes");
}

fn withdraw_calldata(
    vault_id: felt252,
    token: ContractAddress,
    recipient: ContractAddress,
    amount: u256,
    sig: Span<felt252>,
) -> Array<felt252> {
    let mut out: Array<felt252> = array![];
    vault_id.serialize(ref out);
    token.serialize(ref out);
    recipient.serialize(ref out);
    amount.serialize(ref out);
    EXPIRY.serialize(ref out);
    sig.serialize(ref out);
    out
}

// ---------------------------------------------------------------------------
// 7. allowlist
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn only_allowlisted_tokens_can_be_deposited_or_withdrawn() {
    let (e, tree, vault_id) = funded();
    let v = e.vault.contract_address;
    // A perfectly good token that is not on the list.
    let other = deploy_mock_token();
    IMintableDispatcher { contract_address: other }.mint(ALICE(), 500);
    start_cheat_caller_address(other, ALICE());
    IERC20Dispatcher { contract_address: other }.approve(v, 500);
    stop_cheat_caller_address(other);
    start_cheat_caller_address(v, ALICE());
    expect_err(e.safe.deposit(vault_id, other, 500), 'Vault: token not allowed');
    stop_cheat_caller_address(v);
    assert_eq!(balance(other, ALICE()), 500);
    assert_eq!(e.vault.balance_of(vault_id, other), 0);
    assert!(!e.vault.get_token_info(other).allowed);

    // Sent to the contract directly, it still belongs to no vault, and a
    // correctly signed withdrawal of it is refused by the allowlist.
    IMintableDispatcher { contract_address: other }.mint(v, 500);
    let sig = sign_withdraw(@tree, 0, v, vault_id, other, BOB(), 500, 0);
    expect_err(
        e.safe.withdraw(vault_id, other, BOB(), 500, EXPIRY, sig.span()),
        'Vault: token not allowed',
    );
    assert_eq!(balance(other, v), 500);
    assert_eq!(balance(other, BOB()), 0);
    assert_eq!(e.vault.get_vault(vault_id).nonce, 0);
    // The zero address is not a token either.
    expect_err(e.safe.deposit(vault_id, addr(0), 1), 'Vault: token not allowed');
}

#[test]
fn the_allowlist_is_what_the_constructor_was_given() {
    let e = env();
    assert_eq!(e.vault.get_tokens(), array![e.token, e.good]);
    assert!(e.vault.get_token_info(e.token).allowed);
    assert!(e.vault.get_token_info(e.good).allowed);
    // No call changes it: opening, depositing, pausing and cap changes later,
    // it is the same list.
    let vault_id = open(e.vault, @tree_a());
    fund_and_deposit(e.vault, e.good, vault_id, ALICE(), 10);
    start_cheat_caller_address(e.vault.contract_address, crate::utils::OWNER());
    e.vault.set_caps(e.good, 0, 0);
    e.vault.pause();
    e.vault.unpause();
    stop_cheat_caller_address(e.vault.contract_address);
    assert_eq!(e.vault.get_tokens(), array![e.token, e.good]);
    // A cap of zero does not take a token off the list: it can still leave.
    assert!(e.vault.get_token_info(e.good).allowed);
}

// ---------------------------------------------------------------------------
// 7. return values and amounts
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn deposit_reverts_when_transfer_from_returns_false() {
    let (e, _tree, vault_id) = funded();
    let v = e.vault.contract_address;
    e.evil.mint(ALICE(), 50);
    e.evil.set_attack(attack::RETURN_FALSE, v, vault_id);
    start_cheat_caller_address(v, ALICE());
    expect_err(e.safe.deposit(vault_id, e.token, 50), 'Vault: transfer failed');
    stop_cheat_caller_address(v);
    // Nothing was booked.
    assert_eq!(e.vault.balance_of(vault_id, e.token), 100);
    assert_eq!(e.vault.get_token_info(e.token).total_deposited, 100);
    assert_eq!(e.evil.balance_of(ALICE()), 50);
    assert_solvent(e, [vault_id].span());
}

#[test]
#[feature("safe_dispatcher")]
fn withdraw_reverts_when_transfer_returns_false() {
    let (e, tree, vault_id) = funded();
    let v = e.vault.contract_address;
    let sig = sign_withdraw(@tree, 0, v, vault_id, e.token, BOB(), 40, 0);
    e.evil.set_attack(attack::RETURN_FALSE, v, vault_id);
    expect_err(
        e.safe.withdraw(vault_id, e.token, BOB(), 40, EXPIRY, sig.span()), 'Vault: transfer failed',
    );
    // The revert undid the effects: balance, nonce and leaf are as before, so
    // the one-time key was not burned by the token's refusal.
    assert_eq!(e.vault.balance_of(vault_id, e.token), 100);
    let info = e.vault.get_vault(vault_id);
    assert_eq!(info.nonce, 0);
    assert_eq!(info.next_leaf, 0);
    assert_eq!(e.evil.balance_of(BOB()), 0);
    // Once the token behaves, the same signature pays.
    e.evil.set_attack(attack::NONE, v, vault_id);
    e.vault.withdraw(vault_id, e.token, BOB(), 40, EXPIRY, sig.span());
    assert_eq!(e.evil.balance_of(BOB()), 40);
    assert_solvent(e, [vault_id].span());
}

#[test]
#[feature("safe_dispatcher")]
fn deposit_reverts_when_the_token_lies_about_moving_funds() {
    // The token returns true and moves nothing. Without the balance check the
    // vault would credit 50 it never received and owe more than it holds.
    let (e, _tree, vault_id) = funded();
    let v = e.vault.contract_address;
    e.evil.mint(ALICE(), 50);
    e.evil.set_attack(attack::LIE, v, vault_id);
    start_cheat_caller_address(v, ALICE());
    expect_err(e.safe.deposit(vault_id, e.token, 50), 'Vault: token balance mismatch');
    stop_cheat_caller_address(v);
    assert_eq!(e.vault.balance_of(vault_id, e.token), 100);
    assert_eq!(e.vault.get_token_info(e.token).total_deposited, 100);
    assert_solvent(e, [vault_id].span());
}

#[test]
#[feature("safe_dispatcher")]
fn deposit_reverts_for_fee_on_transfer_and_inflating_tokens() {
    let (e, _tree, vault_id) = funded();
    let v = e.vault.contract_address;
    e.evil.mint(ALICE(), 200);
    start_cheat_caller_address(v, ALICE());
    // The vault would receive 49 for a deposit booked as 50.
    e.evil.set_attack(attack::FEE_ON_RECIPIENT, v, vault_id);
    expect_err(e.safe.deposit(vault_id, e.token, 50), 'Vault: token balance mismatch');
    // The vault would receive 100 for a deposit booked as 50.
    e.evil.set_attack(attack::INFLATE, v, vault_id);
    expect_err(e.safe.deposit(vault_id, e.token, 50), 'Vault: token balance mismatch');
    // The sender pays 51, the vault receives exactly 50: the vault's books
    // are right, so this one is accepted.
    e.evil.set_attack(attack::OVERCHARGE_SENDER, v, vault_id);
    e.vault.deposit(vault_id, e.token, 50);
    stop_cheat_caller_address(v);
    assert_eq!(e.vault.balance_of(vault_id, e.token), 150);
    assert_eq!(e.evil.balance_of(v), 150);
    assert_eq!(e.evil.balance_of(ALICE()), 149);
    assert_solvent(e, [vault_id].span());
}

#[test]
#[feature("safe_dispatcher")]
fn withdraw_reverts_when_the_token_lies_about_moving_funds() {
    // The token returns true and moves nothing. Without the balance check the
    // vault would debit 40 that never left and the owner would have lost them.
    let (e, tree, vault_id) = funded();
    let v = e.vault.contract_address;
    let sig = sign_withdraw(@tree, 0, v, vault_id, e.token, BOB(), 40, 0);
    e.evil.set_attack(attack::LIE, v, vault_id);
    expect_err(
        e.safe.withdraw(vault_id, e.token, BOB(), 40, EXPIRY, sig.span()),
        'Vault: token balance mismatch',
    );
    assert_eq!(e.vault.balance_of(vault_id, e.token), 100);
    assert_eq!(e.vault.get_vault(vault_id).next_leaf, 0);
    assert_eq!(e.evil.balance_of(BOB()), 0);
    assert_solvent(e, [vault_id].span());
}

#[test]
#[feature("safe_dispatcher")]
fn withdraw_reverts_when_the_token_takes_more_than_the_amount() {
    // Two vaults share the contract's balance. A token that takes 41 out of
    // the contract for a withdrawal of 40 would be paying with the other
    // vault's funds.
    let (e, tree, vault_id) = funded();
    let v = e.vault.contract_address;
    let other_tree = tree_b();
    let other_id = open(e.vault, @other_tree);
    deposit_evil(e, other_id, 100);
    let sig = sign_withdraw(@tree, 0, v, vault_id, e.token, BOB(), 40, 0);
    e.evil.set_attack(attack::OVERCHARGE_SENDER, v, vault_id);
    expect_err(
        e.safe.withdraw(vault_id, e.token, BOB(), 40, EXPIRY, sig.span()),
        'Vault: token balance mismatch',
    );
    assert_eq!(e.evil.balance_of(v), 200);
    assert_eq!(e.vault.balance_of(other_id, e.token), 100);
    assert_solvent(e, [vault_id, other_id].span());
}

#[test]
fn withdraw_with_a_fee_on_the_recipient_keeps_the_vault_solvent() {
    // The contract's balance drops by exactly the booked amount, the token
    // keeps part of it on the way to the recipient. That is between the token
    // and the recipient. The vault's books stay exact.
    let (e, tree, vault_id) = funded();
    let v = e.vault.contract_address;
    let sig = sign_withdraw(@tree, 0, v, vault_id, e.token, BOB(), 40, 0);
    e.evil.set_attack(attack::FEE_ON_RECIPIENT, v, vault_id);
    e.vault.withdraw(vault_id, e.token, BOB(), 40, EXPIRY, sig.span());
    assert_eq!(e.evil.balance_of(BOB()), 39);
    assert_eq!(e.evil.balance_of(v), 60);
    assert_eq!(e.vault.balance_of(vault_id, e.token), 60);
    assert_solvent(e, [vault_id].span());
}

#[test]
#[feature("safe_dispatcher")]
fn tokens_sent_straight_to_the_contract_belong_to_no_vault() {
    let (e, tree, vault_id) = funded();
    let v = e.vault.contract_address;
    // 1000 arrive without a deposit.
    e.evil.mint(v, 1000);
    assert_eq!(e.evil.balance_of(v), 1100);
    assert_eq!(e.vault.balance_of(vault_id, e.token), 100);
    assert_eq!(e.vault.get_token_info(e.token).total_deposited, 100);
    // The key holder cannot take them out: the limit is the vault's balance.
    let greedy = sign_withdraw(@tree, 0, v, vault_id, e.token, BOB(), 101, 0);
    expect_err(
        e.safe.withdraw(vault_id, e.token, BOB(), 101, EXPIRY, greedy.span()),
        'Vault: insufficient balance',
    );
    let all = sign_withdraw(@tree, 0, v, vault_id, e.token, BOB(), 100, 0);
    e.vault.withdraw(vault_id, e.token, BOB(), 100, EXPIRY, all.span());
    assert_eq!(e.evil.balance_of(BOB()), 100);
    // They stay in the contract. There is no entry point that sweeps them.
    assert_eq!(e.evil.balance_of(v), 1000);
    assert_eq!(e.vault.get_token_info(e.token).total_deposited, 0);
}

// ---------------------------------------------------------------------------
// 8. reentrancy
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn reentering_withdraw_with_a_valid_signature_is_blocked() {
    // The token calls `withdraw` again from inside `transfer`, with a second
    // signature that is valid for the state the vault is in at that moment
    // (next leaf, next nonce). Only the guard stands in its way.
    let (e, tree, vault_id) = funded();
    let v = e.vault.contract_address;
    let first = sign_withdraw(@tree, 0, v, vault_id, e.token, BOB(), 40, 0);
    let second = sign_withdraw(@tree, 1, v, vault_id, e.token, BOB(), 60, 1);
    e
        .evil
        .set_payload(
            selector!("withdraw"),
            withdraw_calldata(vault_id, e.token, BOB(), 60, second.span()).span(),
        );
    e.evil.set_attack(attack::REENTER_PAYLOAD, v, vault_id);
    expect_err(
        e.safe.withdraw(vault_id, e.token, BOB(), 40, EXPIRY, first.span()),
        'ReentrancyGuard: reentrant call',
    );
    assert_eq!(e.vault.balance_of(vault_id, e.token), 100);
    assert_eq!(e.vault.get_vault(vault_id).nonce, 0);
    assert_eq!(e.evil.balance_of(BOB()), 0);

    // The same signature replayed from inside is blocked as well.
    e
        .evil
        .set_payload(
            selector!("withdraw"),
            withdraw_calldata(vault_id, e.token, BOB(), 40, first.span()).span(),
        );
    expect_err(
        e.safe.withdraw(vault_id, e.token, BOB(), 40, EXPIRY, first.span()),
        'ReentrancyGuard: reentrant call',
    );

    // Outside a callback both signatures are good, one after the other.
    e.evil.set_attack(attack::NONE, v, vault_id);
    e.vault.withdraw(vault_id, e.token, BOB(), 40, EXPIRY, first.span());
    e.vault.withdraw(vault_id, e.token, BOB(), 60, EXPIRY, second.span());
    assert_eq!(e.evil.balance_of(BOB()), 100);
    assert_solvent(e, [vault_id].span());
}

#[test]
#[feature("safe_dispatcher")]
fn reentering_deposit_from_withdraw_and_from_deposit_is_blocked() {
    let (e, tree, vault_id) = funded();
    let v = e.vault.contract_address;
    let sig = sign_withdraw(@tree, 0, v, vault_id, e.token, BOB(), 40, 0);
    e.evil.mint(e.token, 10); // so the reentrant deposit could pay if it got in
    e.evil.set_attack(attack::REENTER_DEPOSIT, v, vault_id);
    expect_err(
        e.safe.withdraw(vault_id, e.token, BOB(), 40, EXPIRY, sig.span()),
        'ReentrancyGuard: reentrant call',
    );
    e.evil.mint(ALICE(), 20);
    start_cheat_caller_address(v, ALICE());
    expect_err(e.safe.deposit(vault_id, e.token, 20), 'ReentrancyGuard: reentrant call');
    stop_cheat_caller_address(v);
    assert_eq!(e.vault.balance_of(vault_id, e.token), 100);
    assert_eq!(e.vault.get_vault(vault_id).nonce, 0);
    assert_solvent(e, [vault_id].span());
}

#[test]
#[feature("safe_dispatcher")]
fn reentering_withdraw_from_deposit_is_blocked() {
    // During a deposit's `transfer_from` the token tries a withdrawal that is
    // correctly signed for the vault's current state.
    let (e, tree, vault_id) = funded();
    let v = e.vault.contract_address;
    let sig = sign_withdraw(@tree, 0, v, vault_id, e.token, BOB(), 100, 0);
    e
        .evil
        .set_payload(
            selector!("withdraw"),
            withdraw_calldata(vault_id, e.token, BOB(), 100, sig.span()).span(),
        );
    e.evil.set_attack(attack::REENTER_PAYLOAD, v, vault_id);
    e.evil.mint(ALICE(), 20);
    start_cheat_caller_address(v, ALICE());
    expect_err(e.safe.deposit(vault_id, e.token, 20), 'ReentrancyGuard: reentrant call');
    stop_cheat_caller_address(v);
    assert_eq!(e.vault.balance_of(vault_id, e.token), 100);
    assert_eq!(e.evil.balance_of(BOB()), 0);
    assert_eq!(e.vault.get_vault(vault_id).nonce, 0);
}

#[test]
#[feature("safe_dispatcher")]
fn reentering_rotate_root_is_blocked() {
    // A correctly signed rotation, attempted from inside a withdrawal's
    // `transfer` and from inside a deposit's `transfer_from`.
    let (e, tree, vault_id) = funded();
    let v = e.vault.contract_address;
    let b = tree_b();
    let first = sign_withdraw(@tree, 0, v, vault_id, e.token, BOB(), 40, 0);
    // valid for the state inside the withdrawal: nonce 1
    let rot_inside_withdraw = sign_rotate(@tree, 1, v, vault_id, @b, 1);
    let mut calldata: Array<felt252> = array![vault_id, b.pub_seed, b.root, b.h.into()];
    EXPIRY.serialize(ref calldata);
    rot_inside_withdraw.span().serialize(ref calldata);
    e.evil.set_payload(selector!("rotate_root"), calldata.span());
    e.evil.set_attack(attack::REENTER_PAYLOAD, v, vault_id);
    expect_err(
        e.safe.withdraw(vault_id, e.token, BOB(), 40, EXPIRY, first.span()),
        'ReentrancyGuard: reentrant call',
    );

    // valid for the state inside a deposit: nonce 0
    let rot_inside_deposit = sign_rotate(@tree, 2, v, vault_id, @b, 0);
    let mut calldata: Array<felt252> = array![vault_id, b.pub_seed, b.root, b.h.into()];
    EXPIRY.serialize(ref calldata);
    rot_inside_deposit.span().serialize(ref calldata);
    e.evil.set_payload(selector!("rotate_root"), calldata.span());
    e.evil.mint(ALICE(), 20);
    start_cheat_caller_address(v, ALICE());
    expect_err(e.safe.deposit(vault_id, e.token, 20), 'ReentrancyGuard: reentrant call');
    stop_cheat_caller_address(v);

    assert_eq!(e.vault.get_vault(vault_id).root, tree.root);
    assert_eq!(e.vault.get_vault(vault_id).nonce, 0);
    // Outside a callback that rotation is fine.
    e.evil.set_attack(attack::NONE, v, vault_id);
    e.vault.rotate_root(vault_id, b.pub_seed, b.root, b.h, EXPIRY, rot_inside_deposit.span());
    assert_eq!(e.vault.get_vault(vault_id).root, b.root);
}

#[test]
#[feature("safe_dispatcher")]
fn a_hostile_token_cannot_use_the_owner_calls_or_the_good_token() {
    // From inside a transfer the token is just another caller: it is not the
    // owner, and it cannot touch another token's vault balance.
    let (e, tree, vault_id) = funded();
    let v = e.vault.contract_address;
    fund_and_deposit(e.vault, e.good, vault_id, ALICE(), 500);
    let sig = sign_withdraw(@tree, 0, v, vault_id, e.token, BOB(), 40, 0);
    e.evil.set_attack(attack::REENTER_PAYLOAD, v, vault_id);

    e.evil.set_payload(selector!("pause"), [].span());
    expect_err(
        e.safe.withdraw(vault_id, e.token, BOB(), 40, EXPIRY, sig.span()),
        'Vault: caller is not owner',
    );
    let mut caps: Array<felt252> = array![];
    e.good.serialize(ref caps);
    0_u256.serialize(ref caps);
    0_u256.serialize(ref caps);
    e.evil.set_payload(selector!("set_caps"), caps.span());
    expect_err(
        e.safe.withdraw(vault_id, e.token, BOB(), 40, EXPIRY, sig.span()),
        'Vault: caller is not owner',
    );
    // A withdrawal of the good token to the hostile token, without a signature.
    e
        .evil
        .set_payload(
            selector!("withdraw"),
            withdraw_calldata(vault_id, e.good, e.token, 500, [].span()).span(),
        );
    expect_err(
        e.safe.withdraw(vault_id, e.token, BOB(), 40, EXPIRY, sig.span()),
        'ReentrancyGuard: reentrant call',
    );
    assert!(!e.vault.is_paused());
    assert_eq!(e.vault.get_token_info(e.good).vault_cap, VAULT_CAP);
    assert_eq!(e.vault.balance_of(vault_id, e.good), 500);
    assert_eq!(balance(e.good, v), 500);
}

#[test]
fn state_is_final_before_the_token_is_called_on_withdraw() {
    // Checks, effects, interactions: when `transfer` runs, the leaf is spent,
    // the nonce has moved and the balance is already reduced. A token that
    // looks at the vault from inside its callback sees the final state.
    let (e, tree, vault_id) = funded();
    let v = e.vault.contract_address;
    let sig = sign_withdraw(@tree, 1, v, vault_id, e.token, BOB(), 40, 0);
    e.evil.set_attack(attack::OBSERVE, v, vault_id);
    start_cheat_caller_address(v, RELAYER());
    e.vault.withdraw(vault_id, e.token, BOB(), 40, EXPIRY, sig.span());
    stop_cheat_caller_address(v);
    assert_eq!(
        e.evil.observed(),
        Observed { next_leaf: 2, nonce: 1, vault_balance: 60, total_deposited: 60 },
    );
    // and that is the state after the call as well
    let info = e.vault.get_vault(vault_id);
    assert_eq!(info.next_leaf, 2);
    assert_eq!(info.nonce, 1);
    assert_eq!(e.vault.balance_of(vault_id, e.token), 60);
}

#[test]
fn state_is_final_before_the_token_is_called_on_deposit() {
    let (e, _tree, vault_id) = funded();
    let v = e.vault.contract_address;
    e.evil.mint(ALICE(), 25);
    e.evil.set_attack(attack::OBSERVE, v, vault_id);
    start_cheat_caller_address(v, ALICE());
    e.vault.deposit(vault_id, e.token, 25);
    stop_cheat_caller_address(v);
    assert_eq!(
        e.evil.observed(),
        Observed { next_leaf: 0, nonce: 0, vault_balance: 125, total_deposited: 125 },
    );
    assert_eq!(e.vault.balance_of(vault_id, e.token), 125);
    assert_eq!(e.evil.balance_of(v), 125);
}
