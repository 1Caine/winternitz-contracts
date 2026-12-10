//! v1 and v2 never share a one-time key (docs/SPEC-V2.md section 3).
//!
//! Two layers are tested here, both against the REAL v1 vault class, built
//! from the root package's sources and deployed inside the test:
//!
//! 1. The guard. `open_vault` refuses a tree under whose id v1 has a vault.
//!    `rotate_root` refuses a tree under whose id v1 has a vault that has
//!    accepted a signature.
//! 2. The messages. Even for a tree that is forced into both contracts (the
//!    guard is switched off by giving v2 a mock v1), no signature made for
//!    one contract is accepted by the other, in either direction, for
//!    withdrawals and for rotations.

use snforge_std::{start_cheat_caller_address, stop_cheat_caller_address};
use starknet::ContractAddress;
use winternitz::interfaces::{
    IQuantumVaultDispatcher as IV1Dispatcher, IQuantumVaultDispatcherTrait as IV1DispatcherTrait,
    IQuantumVaultSafeDispatcher as IV1SafeDispatcher,
    IQuantumVaultSafeDispatcherTrait as IV1SafeDispatcherTrait, TokenConfig as V1TokenConfig,
};
use winternitz::{hashes as v1_hashes, wots};
use winternitz_vault_v2::hashes as v2_hashes;
use winternitz_vault_v2::interfaces::{
    IQuantumVaultV2Dispatcher, IQuantumVaultV2DispatcherTrait, IQuantumVaultV2SafeDispatcher,
    IQuantumVaultV2SafeDispatcherTrait,
};
use crate::mocks::{
    IMintableDispatcher, IMintableDispatcherTrait, IMockV1Dispatcher, IMockV1DispatcherTrait,
};
use crate::signer;
use crate::signer::Tree;
use crate::utils::{
    ALICE, BOB, CHAIN_ID, EXPIRY, GLOBAL_CAP, OWNER, RELAYER, T0, VAULT_CAP, addr, balance,
    deploy_mock_token, deploy_mock_v1, deploy_v1, deploy_v2, expect_any_err, expect_err,
    fund_and_deposit, open, plain, safe, setup, sign_rotate, sign_withdraw, tree_a, tree_b, tree_c,
    v2_calldata, zero,
};
use openzeppelin_interfaces::token::erc20::{IERC20Dispatcher, IERC20DispatcherTrait};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_block_timestamp_global,
    start_cheat_chain_id_global,
};

fn v1_safe(v1: IV1Dispatcher) -> IV1SafeDispatcher {
    IV1SafeDispatcher { contract_address: v1.contract_address }
}

/// Mints, approves and deposits into a v1 vault.
fn v1_fund(v1: IV1Dispatcher, token: ContractAddress, vault_id: felt252, amount: u256) {
    IMintableDispatcher { contract_address: token }.mint(ALICE(), amount);
    start_cheat_caller_address(token, ALICE());
    IERC20Dispatcher { contract_address: token }.approve(v1.contract_address, amount);
    stop_cheat_caller_address(token);
    start_cheat_caller_address(v1.contract_address, ALICE());
    v1.deposit(vault_id, token, amount);
    stop_cheat_caller_address(v1.contract_address);
}

/// A v1 withdraw signature, in v1's message layout, for any vault address.
fn sign_v1_withdraw(
    tree: @Tree,
    leaf: u32,
    vault: ContractAddress,
    vault_id: felt252,
    token: ContractAddress,
    recipient: ContractAddress,
    amount: u256,
    nonce: u64,
) -> Array<felt252> {
    let msg = v1_hashes::vault_withdraw_hash(
        CHAIN_ID, vault, vault_id, token, recipient, amount, nonce, EXPIRY,
    );
    signer::sign(tree, leaf, msg)
}

fn sign_v1_rotate(
    tree: @Tree, leaf: u32, vault: ContractAddress, vault_id: felt252, new_tree: @Tree, nonce: u64,
) -> Array<felt252> {
    let msg = v1_hashes::vault_rotate_hash(
        CHAIN_ID, vault, vault_id, *new_tree.pub_seed, *new_tree.root, *new_tree.h, nonce, EXPIRY,
    );
    signer::sign(tree, leaf, msg)
}

// ---------------------------------------------------------------------------
// the guard, against the real v1 class
// ---------------------------------------------------------------------------

#[test]
fn v2_knows_the_v1_vault_and_computes_the_same_ids() {
    let s = setup();
    assert_eq!(s.vault.v1_vault(), s.v1.contract_address);
    let t = tree_a();
    let id = wots::key_id(t.pub_seed, t.root, t.h);
    assert_eq!(s.vault.compute_vault_id(t.pub_seed, t.root, t.h), id);
    assert_eq!(s.v1.compute_vault_id(t.pub_seed, t.root, t.h), id);
}

#[test]
#[feature("safe_dispatcher")]
fn a_tree_opened_in_v1_cannot_be_opened_in_v2() {
    let s = setup();
    let t = tree_a();
    // The tree becomes a v1 vault. Nothing else happens to it there: no
    // deposit, no signature. That alone is enough.
    let v1_id = s.v1.open_vault(t.pub_seed, t.root, t.h);
    assert!(s.v1.get_vault(v1_id).exists);

    expect_err(s.safe.open_vault(t.pub_seed, t.root, t.h), 'V1_TREE');
    // From every caller, the owner included.
    start_cheat_caller_address(s.vault.contract_address, OWNER());
    expect_err(s.safe.open_vault(t.pub_seed, t.root, t.h), 'V1_TREE');
    stop_cheat_caller_address(s.vault.contract_address);
    assert!(!s.vault.get_vault(v1_id).exists);

    // A tree that v1 does not have opens fine, with the same id rule.
    let other = tree_b();
    let id = open(s.vault, @other);
    assert_eq!(id, wots::key_id(other.pub_seed, other.root, other.h));
    assert!(s.vault.get_vault(id).exists);
    assert!(!s.v1.get_vault(id).exists);
}

#[test]
#[feature("safe_dispatcher")]
fn a_v1_vault_stays_refused_after_it_was_used_emptied_and_rotated() {
    let s = setup();
    let t = tree_a();
    let next = tree_c();
    let v1 = s.v1.contract_address;
    let id = s.v1.open_vault(t.pub_seed, t.root, t.h);
    v1_fund(s.v1, s.token, id, 1000);
    // Withdraw everything, then rotate the v1 vault to another tree.
    let sig = sign_v1_withdraw(@t, 0, v1, id, s.token, BOB(), 1000, 0);
    s.v1.withdraw(id, s.token, BOB(), 1000, EXPIRY, sig.span());
    let sig = sign_v1_rotate(@t, 1, v1, id, @next, 1);
    s.v1.rotate_root(id, next.pub_seed, next.root, next.h, EXPIRY, sig.span());
    assert_eq!(s.v1.get_vault(id).root, next.root);

    // The first tree is still the id of that v1 vault, so v2 refuses it for good.
    expect_err(s.safe.open_vault(t.pub_seed, t.root, t.h), 'V1_TREE');
}

/// What the guard cannot see, stated as a test so that nobody assumes more:
/// a tree that a v1 vault was ROTATED to has no id on chain. For such trees
/// the separation rests on the derivation path of the signer alone.
#[test]
fn known_limit_a_tree_that_v1_rotated_to_is_not_seen_by_the_guard() {
    let s = setup();
    let first = tree_a();
    let second = tree_b();
    let v1 = s.v1.contract_address;
    let id = s.v1.open_vault(first.pub_seed, first.root, first.h);
    let sig = sign_v1_rotate(@first, 0, v1, id, @second, 0);
    s.v1.rotate_root(id, second.pub_seed, second.root, second.h, EXPIRY, sig.span());
    // v1 now signs with `second`, but has no vault under `key_id(second)`.
    let second_id = wots::key_id(second.pub_seed, second.root, second.h);
    assert!(!s.v1.get_vault(second_id).exists);
    assert_eq!(open(s.vault, @second), second_id);
}

/// The guard looks one way only. v1 is deployed and cannot change, so it
/// will open a tree that is already a v2 vault.
#[test]
fn known_limit_v1_does_not_refuse_a_v2_tree() {
    let s = setup();
    let t = tree_a();
    let id = open(s.vault, @t);
    assert_eq!(s.v1.open_vault(t.pub_seed, t.root, t.h), id);
}

#[test]
#[feature("safe_dispatcher")]
fn a_v2_vault_cannot_rotate_onto_a_tree_that_signed_in_v1() {
    let s = setup();
    let mine = tree_a();
    let theirs = tree_b();
    let v = s.vault.contract_address;
    let v1 = s.v1.contract_address;
    let id = open(s.vault, @mine);
    fund_and_deposit(s.vault, s.token, id, ALICE(), 1000);

    // `theirs` is a v1 vault that has paid out once.
    let v1_id = s.v1.open_vault(theirs.pub_seed, theirs.root, theirs.h);
    v1_fund(s.v1, s.token, v1_id, 500);
    let sig = sign_v1_withdraw(@theirs, 0, v1, v1_id, s.token, BOB(), 100, 0);
    s.v1.withdraw(v1_id, s.token, BOB(), 100, EXPIRY, sig.span());
    assert_eq!(s.v1.get_vault(v1_id).nonce, 1);

    // A valid v2 rotation onto it is refused.
    let sig = sign_rotate(@mine, 0, v, id, @theirs, 0);
    expect_err(
        s.safe.rotate_root(id, theirs.pub_seed, theirs.root, theirs.h, EXPIRY, sig.span()),
        'V1_TREE',
    );
    // Nothing changed, and the vault can still rotate onto a clean tree.
    let info = s.vault.get_vault(id);
    assert_eq!((info.root, info.next_leaf, info.nonce), (mine.root, 0, 0));
    let clean = tree_c();
    let sig = sign_rotate(@mine, 1, v, id, @clean, 0);
    s.vault.rotate_root(id, clean.pub_seed, clean.root, clean.h, EXPIRY, sig.span());
    assert_eq!(s.vault.get_vault(id).root, clean.root);
}

#[test]
#[feature("safe_dispatcher")]
fn a_v2_vault_cannot_rotate_onto_a_tree_that_rotated_in_v1() {
    let s = setup();
    let mine = tree_a();
    let theirs = tree_b();
    let v = s.vault.contract_address;
    let id = open(s.vault, @mine);
    // `theirs` is a v1 vault whose only signature was a rotation.
    let v1_id = s.v1.open_vault(theirs.pub_seed, theirs.root, theirs.h);
    let onward = tree_c();
    let sig = sign_v1_rotate(@theirs, 0, s.v1.contract_address, v1_id, @onward, 0);
    s.v1.rotate_root(v1_id, onward.pub_seed, onward.root, onward.h, EXPIRY, sig.span());

    let sig = sign_rotate(@mine, 0, v, id, @theirs, 0);
    expect_err(
        s.safe.rotate_root(id, theirs.pub_seed, theirs.root, theirs.h, EXPIRY, sig.span()),
        'V1_TREE',
    );
}

/// Why `rotate_root` asks for a v1 signature and not only for a v1 vault:
/// anyone can open any tree in v1 from its public values. A stranger who sees
/// a rotation on its way could open the new tree in v1 first. If that
/// stopped the rotation, the one-time key spent on it would be gone, and a
/// vault on its last leaf would be locked for good. v1 has the same rule for
/// the same reason (its test `rotation_is_not_blocked_by_someone_opening_the_new_tree_first`).
#[test]
fn a_stranger_cannot_block_a_rotation_by_opening_the_new_tree_in_v1() {
    let s = setup();
    let mine = tree_a();
    let next = tree_b();
    let v = s.vault.contract_address;
    let id = open(s.vault, @mine);
    fund_and_deposit(s.vault, s.token, id, ALICE(), 1000);
    // The rotation is signed with the LAST leaf: there is no second try.
    let sig = sign_rotate(@mine, 3, v, id, @next, 0);

    // The stranger gets in first: in v2, for good measure, and then in v1.
    start_cheat_caller_address(v, addr('stranger'));
    open(s.vault, @next);
    stop_cheat_caller_address(v);
    start_cheat_caller_address(s.v1.contract_address, addr('stranger'));
    let squat = s.v1.open_vault(next.pub_seed, next.root, next.h);
    stop_cheat_caller_address(s.v1.contract_address);
    assert!(s.v1.get_vault(squat).exists);
    assert_eq!(s.v1.get_vault(squat).nonce, 0);

    s.vault.rotate_root(id, next.pub_seed, next.root, next.h, EXPIRY, sig.span());
    let info = s.vault.get_vault(id);
    assert_eq!((info.root, info.next_leaf, info.nonce), (next.root, 0, 1));
    assert_eq!(s.vault.balance_of(id, s.token), 1000);
}

/// The two rules side by side, with a v1 that says exactly what the test wants.
#[test]
#[feature("safe_dispatcher")]
fn the_guard_reads_exists_for_open_and_exists_with_a_nonce_for_rotate() {
    start_cheat_chain_id_global(CHAIN_ID);
    start_cheat_block_timestamp_global(T0);
    let token = deploy_mock_token();
    let mock = IMockV1Dispatcher { contract_address: deploy_mock_v1() };
    let vault = deploy_v2(mock.contract_address, array![plain(token)]);
    let s = safe(vault);
    let v = vault.contract_address;
    let mine = tree_a();
    let target = tree_b();
    let target_id = wots::key_id(target.pub_seed, target.root, target.h);
    let id = open(vault, @mine);

    // v1 has the target as a vault that never signed.
    mock.set_vault(target_id, true, 0);
    expect_err(s.open_vault(target.pub_seed, target.root, target.h), 'V1_TREE');
    // v1 has it as a vault that signed: open and rotate are both refused.
    mock.set_vault(target_id, true, 1);
    expect_err(s.open_vault(target.pub_seed, target.root, target.h), 'V1_TREE');
    let sig = sign_rotate(@mine, 0, v, id, @target, 0);
    expect_err(
        s.rotate_root(id, target.pub_seed, target.root, target.h, EXPIRY, sig.span()), 'V1_TREE',
    );
    // The largest nonce is refused like the smallest.
    mock.set_vault(target_id, true, 0xffffffffffffffff);
    expect_err(
        s.rotate_root(id, target.pub_seed, target.root, target.h, EXPIRY, sig.span()), 'V1_TREE',
    );
    // The same signature goes through once v1 no longer has the tree.
    mock.set_vault(target_id, false, 0);
    vault.rotate_root(id, target.pub_seed, target.root, target.h, EXPIRY, sig.span());
    assert_eq!(vault.get_vault(id).root, target.root);
}

#[test]
#[feature("safe_dispatcher")]
fn the_v1_address_is_fixed_and_checked_at_deployment() {
    start_cheat_chain_id_global(CHAIN_ID);
    let token = deploy_mock_token();
    let class = declare("QuantumVaultV2").unwrap().contract_class();
    // Zero is refused.
    assert!(class.deploy(@v2_calldata(OWNER(), zero(), array![plain(token)])).is_err());
    // So is a contract that does not answer `get_vault`, here a token.
    assert!(class.deploy(@v2_calldata(OWNER(), token, array![plain(token)])).is_err());

    // No entry point changes the address later.
    let s = setup();
    for selector in array![
        selector!("set_v1_vault"), selector!("set_v1"), selector!("set_guard"),
        selector!("disable_guard"), selector!("set_vault"), selector!("migrate"),
    ] {
        assert!(!crate::utils::has_entry_point(s.vault.contract_address, selector));
    }
    assert!(crate::utils::has_entry_point(s.vault.contract_address, selector!("v1_vault")));
}

// ---------------------------------------------------------------------------
// the messages
// ---------------------------------------------------------------------------

#[test]
fn v1_and_v2_hashes_differ_for_identical_fields() {
    let vault = addr('some vault');
    let token = addr('some token');
    let t = tree_a();
    // Withdraw: the same chain, contract, vault id, token, recipient, amount,
    // nonce and expiry, with every `min_received` a v2 message could carry.
    let v1 = v1_hashes::vault_withdraw_hash(CHAIN_ID, vault, 7, token, BOB(), 1000, 3, EXPIRY);
    for min_received in array![0_u256, 1, 997, 1000, 0xffffffffffffffffffffffffffffffff] {
        let v2 = v2_hashes::vault_withdraw_hash(
            CHAIN_ID, vault, 7, token, BOB(), 1000, min_received, 3, EXPIRY,
        );
        assert!(v1 != v2, "withdraw hashes collide");
    }
    // Rotate: the two layouts have the very same fields. Only the tag differs.
    let v1 = v1_hashes::vault_rotate_hash(CHAIN_ID, vault, 7, t.pub_seed, t.root, t.h, 3, EXPIRY);
    let v2 = v2_hashes::vault_rotate_hash(CHAIN_ID, vault, 7, t.pub_seed, t.root, t.h, 3, EXPIRY);
    assert!(v1 != v2, "rotate hashes collide");
    // And the v2 layout is the one of the spec.
    assert_eq!(
        v2,
        core::poseidon::poseidon_hash_span(
            [
                'WOTS_VAULT_ROTATE_V3', CHAIN_ID, vault.into(), 7, t.pub_seed, t.root, t.h.into(), 3,
                EXPIRY.into(),
            ]
                .span(),
        ),
    );
    assert_eq!(
        v2_hashes::vault_withdraw_hash(CHAIN_ID, vault, 7, token, BOB(), 1000, 997, 3, EXPIRY),
        core::poseidon::poseidon_hash_span(
            [
                'WOTS_VAULT_WITHDRAW_V3', CHAIN_ID, vault.into(), 7, token.into(), BOB().into(),
                1000, 0, 997, 0, 3, EXPIRY.into(),
            ]
                .span(),
        ),
    );
}

/// One tree, live in both contracts at once. v2 is deployed with a mock v1
/// that reports nothing, so its guard lets the tree in. The real v1 runs
/// beside it. Both vaults hold the same token.
#[derive(Drop)]
struct Both {
    v1: IV1Dispatcher,
    v2: IQuantumVaultV2Dispatcher,
    v2_safe: IQuantumVaultV2SafeDispatcher,
    token: ContractAddress,
    tree: Tree,
    id: felt252,
}

fn forced_into_both() -> Both {
    start_cheat_chain_id_global(CHAIN_ID);
    start_cheat_block_timestamp_global(T0);
    let token = deploy_mock_token();
    let v1 = deploy_v1(array![V1TokenConfig { token, vault_cap: VAULT_CAP, global_cap: GLOBAL_CAP }]);
    let v2 = deploy_v2(deploy_mock_v1(), array![plain(token)]);
    let tree = tree_a();
    let id = v1.open_vault(tree.pub_seed, tree.root, tree.h);
    assert_eq!(open(v2, @tree), id);
    v1_fund(v1, token, id, 1000);
    fund_and_deposit(v2, token, id, ALICE(), 1000);
    Both { v1, v2, v2_safe: safe(v2), token, tree, id }
}

#[test]
#[feature("safe_dispatcher")]
fn a_v1_withdraw_signature_never_verifies_in_v2() {
    let b = forced_into_both();
    let v1 = b.v1.contract_address;
    let v2 = b.v2.contract_address;
    // Both vaults are at leaf 0 and nonce 0: every field lines up.
    assert_eq!(b.v1.get_vault(b.id).nonce, b.v2.get_vault(b.id).nonce);

    // (1) The real thing: a signature the owner of the tree made for v1.
    let for_v1 = sign_v1_withdraw(@b.tree, 0, v1, b.id, b.token, BOB(), 400, 0);
    // (2) The worst case: v1's layout, but signed over v2's address.
    let v1_layout_for_v2 = sign_v1_withdraw(@b.tree, 0, v2, b.id, b.token, BOB(), 400, 0);

    start_cheat_caller_address(v2, RELAYER());
    for sig in array![for_v1.span(), v1_layout_for_v2.span()] {
        // Whatever the relayer puts in the two arguments v1 does not have.
        for min_received in array![0_u256, 399, 400] {
            for staker in array![zero(), BOB(), RELAYER()] {
                expect_err(
                    b.v2_safe.withdraw(b.id, b.token, BOB(), 400, min_received, EXPIRY, staker, sig),
                    'Vault: invalid signature',
                );
            }
        }
    }
    stop_cheat_caller_address(v2);
    assert_eq!(b.v2.balance_of(b.id, b.token), 1000);
    assert_eq!(b.v2.get_vault(b.id).next_leaf, 0);
    assert_eq!(balance(b.token, BOB()), 0);

    // The first signature is a good one: v1 takes it.
    b.v1.withdraw(b.id, b.token, BOB(), 400, EXPIRY, for_v1.span());
    assert_eq!(balance(b.token, BOB()), 400);
    assert_eq!(b.v2.balance_of(b.id, b.token), 1000);
}

#[test]
#[feature("safe_dispatcher")]
fn a_v2_withdraw_signature_never_verifies_in_v1() {
    let b = forced_into_both();
    let v1 = b.v1.contract_address;
    let v2 = b.v2.contract_address;
    let v1_safe = v1_safe(b.v1);

    // (1) A signature made for v2. (2) v2's layout signed over v1's address,
    // with the `min_received` values closest to v1's message.
    let for_v2 = sign_withdraw(@b.tree, 0, v2, b.id, b.token, BOB(), 400, 399, 0);
    let v2_layout_for_v1_a = sign_withdraw(@b.tree, 0, v1, b.id, b.token, BOB(), 400, 0, 0);
    let v2_layout_for_v1_b = sign_withdraw(@b.tree, 0, v1, b.id, b.token, BOB(), 400, 400, 0);
    for sig in array![for_v2.span(), v2_layout_for_v1_a.span(), v2_layout_for_v1_b.span()] {
        expect_err(
            v1_safe.withdraw(b.id, b.token, BOB(), 400, EXPIRY, sig), 'Vault: invalid signature',
        );
    }
    assert_eq!(b.v1.balance_of(b.id, b.token), 1000);
    assert_eq!(b.v1.get_vault(b.id).next_leaf, 0);
    assert_eq!(balance(b.token, BOB()), 0);

    // The first signature is a good one: v2 takes it and pays 400 less the fee.
    start_cheat_caller_address(v2, RELAYER());
    b.v2.withdraw(b.id, b.token, BOB(), 400, 399, EXPIRY, zero(), for_v2.span());
    stop_cheat_caller_address(v2);
    assert_eq!(balance(b.token, BOB()), 399);
    assert_eq!(b.v1.balance_of(b.id, b.token), 1000);
}

#[test]
#[feature("safe_dispatcher")]
fn rotation_signatures_do_not_cross_between_v1_and_v2() {
    let b = forced_into_both();
    let v1 = b.v1.contract_address;
    let v2 = b.v2.contract_address;
    let v1_safe = v1_safe(b.v1);
    let next = tree_b();

    // v1 signatures offered to v2: the real one, and v1's layout over v2's
    // address, which has exactly the fields of a v2 rotation.
    let for_v1 = sign_v1_rotate(@b.tree, 0, v1, b.id, @next, 0);
    let v1_layout_for_v2 = sign_v1_rotate(@b.tree, 0, v2, b.id, @next, 0);
    for sig in array![for_v1.span(), v1_layout_for_v2.span()] {
        expect_err(
            b.v2_safe.rotate_root(b.id, next.pub_seed, next.root, next.h, EXPIRY, sig),
            'Vault: invalid signature',
        );
    }
    // v2 signatures offered to v1.
    let for_v2 = sign_rotate(@b.tree, 0, v2, b.id, @next, 0);
    let v2_layout_for_v1 = sign_rotate(@b.tree, 0, v1, b.id, @next, 0);
    for sig in array![for_v2.span(), v2_layout_for_v1.span()] {
        expect_err(
            v1_safe.rotate_root(b.id, next.pub_seed, next.root, next.h, EXPIRY, sig),
            'Vault: invalid signature',
        );
    }
    assert_eq!(b.v1.get_vault(b.id).root, b.tree.root);
    assert_eq!(b.v2.get_vault(b.id).root, b.tree.root);

    // Each good signature works where it belongs.
    b.v1.rotate_root(b.id, next.pub_seed, next.root, next.h, EXPIRY, for_v1.span());
    b.v2.rotate_root(b.id, next.pub_seed, next.root, next.h, EXPIRY, for_v2.span());
    assert_eq!(b.v1.get_vault(b.id).root, next.root);
    assert_eq!(b.v2.get_vault(b.id).root, next.root);
}

/// A withdrawal message is not a rotation message and the reverse, inside v2
/// and across the two contracts.
#[test]
#[feature("safe_dispatcher")]
fn withdraw_and_rotate_messages_do_not_cross() {
    let b = forced_into_both();
    let v2 = b.v2.contract_address;
    let next = tree_b();
    let rotate_sig = sign_rotate(@b.tree, 0, v2, b.id, @next, 0);
    let withdraw_sig = sign_withdraw(@b.tree, 0, v2, b.id, b.token, BOB(), 400, 0, 0);
    expect_err(
        b.v2_safe.withdraw(b.id, b.token, BOB(), 400, 0, EXPIRY, zero(), rotate_sig.span()),
        'Vault: invalid signature',
    );
    expect_err(
        b.v2_safe.rotate_root(b.id, next.pub_seed, next.root, next.h, EXPIRY, withdraw_sig.span()),
        'Vault: invalid signature',
    );
    let v1_safe = v1_safe(b.v1);
    expect_err(
        v1_safe.withdraw(b.id, b.token, BOB(), 400, EXPIRY, rotate_sig.span()),
        'Vault: invalid signature',
    );
    expect_any_err(
        v1_safe.rotate_root(b.id, next.pub_seed, next.root, next.h, EXPIRY, withdraw_sig.span()),
    );
}
