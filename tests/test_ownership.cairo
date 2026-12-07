//! Two-step ownership transfer of QuantumVault.
//!
//! The owner names a successor with `propose_owner`, the successor takes over
//! with `accept_ownership`. A proposed address has no powers before it
//! accepts. Whoever owns the vault has pause, unpause, set_caps and
//! propose_owner, nothing else, and no hand over touches funds or keys.

use snforge_std::{
    EventSpyAssertionsTrait, EventSpyTrait, spy_events, start_cheat_caller_address,
    stop_cheat_caller_address,
};
use starknet::ContractAddress;
use winternitz::interfaces::{IQuantumVaultDispatcherTrait, IQuantumVaultSafeDispatcherTrait};
use winternitz::vault::QuantumVault;
use crate::signer::Tree;
use crate::utils::{
    ALICE, BOB, EXPIRY, GLOBAL_CAP, OWNER, RELAYER, Setup, VAULT_CAP, addr, as_caller, balance,
    expect_err, fund_and_deposit, has_entry_point, open, setup, sign_rotate, sign_withdraw, tree_a,
    tree_b,
};

fn NEXT() -> ContractAddress {
    addr('next owner')
}

fn OTHER() -> ContractAddress {
    addr('other candidate')
}

fn zero() -> ContractAddress {
    addr(0)
}

/// A vault for tree A holding 1000 of `token` and 500 of `token2`.
fn funded() -> (Setup, Tree, felt252) {
    let s = setup();
    let tree = tree_a();
    let vault_id = open(s.vault, @tree);
    fund_and_deposit(s.vault, s.token, vault_id, ALICE(), 1000);
    fund_and_deposit(s.vault, s.token2, vault_id, ALICE(), 500);
    (s, tree, vault_id)
}

/// Moves ownership from `from` to `to` through both steps.
fn hand_over(s: Setup, from: ContractAddress, to: ContractAddress) {
    let v = s.vault.contract_address;
    start_cheat_caller_address(v, from);
    s.vault.propose_owner(to);
    start_cheat_caller_address(v, to);
    s.vault.accept_ownership();
    stop_cheat_caller_address(v);
}

/// `who` is refused by every owner call.
#[feature("safe_dispatcher")]
fn assert_powerless(s: Setup, who: ContractAddress) {
    let v = s.vault.contract_address;
    start_cheat_caller_address(v, who);
    expect_err(s.safe.pause(), 'Vault: caller is not owner');
    expect_err(s.safe.unpause(), 'Vault: caller is not owner');
    expect_err(s.safe.set_caps(s.token, 1, 2), 'Vault: caller is not owner');
    expect_err(s.safe.propose_owner(who), 'Vault: caller is not owner');
    stop_cheat_caller_address(v);
}

// ---------------------------------------------------------------------------
// 1. who may propose and who may accept
// ---------------------------------------------------------------------------

#[test]
fn a_new_vault_has_no_pending_owner() {
    let s = setup();
    assert_eq!(s.vault.owner(), OWNER());
    assert_eq!(s.vault.pending_owner(), zero());
    let v = s.vault.contract_address;
    assert!(has_entry_point(v, selector!("propose_owner")));
    assert!(has_entry_point(v, selector!("accept_ownership")));
    assert!(has_entry_point(v, selector!("pending_owner")));
}

#[test]
#[feature("safe_dispatcher")]
fn only_the_owner_can_propose() {
    let (s, _tree, _vault_id) = funded();
    let v = s.vault.contract_address;
    let strangers: Array<ContractAddress> = array![
        ALICE(), BOB(), RELAYER(), NEXT(), v, s.token, zero(), addr('anyone'),
    ];
    for who in strangers {
        start_cheat_caller_address(v, who);
        expect_err(s.safe.propose_owner(who), 'Vault: caller is not owner');
        expect_err(s.safe.propose_owner(NEXT()), 'Vault: caller is not owner');
        expect_err(s.safe.propose_owner(zero()), 'Vault: caller is not owner');
    }
    stop_cheat_caller_address(v);
    assert_eq!(s.vault.owner(), OWNER());
    assert_eq!(s.vault.pending_owner(), zero());
}

#[test]
#[feature("safe_dispatcher")]
fn accept_with_nothing_pending_reverts_for_everyone() {
    let (s, _tree, _vault_id) = funded();
    let v = s.vault.contract_address;
    let callers: Array<ContractAddress> = array![
        OWNER(), ALICE(), BOB(), RELAYER(), NEXT(), v, zero(), addr('anyone'),
    ];
    for who in callers {
        start_cheat_caller_address(v, who);
        expect_err(s.safe.accept_ownership(), 'Vault: caller is not pending');
    }
    stop_cheat_caller_address(v);
    assert_eq!(s.vault.owner(), OWNER());
    assert_eq!(s.vault.pending_owner(), zero());
}

#[test]
#[feature("safe_dispatcher")]
fn only_the_pending_owner_can_accept() {
    let (s, _tree, _vault_id) = funded();
    let v = s.vault.contract_address;
    as_caller(s.vault, OWNER());
    s.vault.propose_owner(NEXT());
    assert_eq!(s.vault.pending_owner(), NEXT());
    assert_eq!(s.vault.owner(), OWNER());

    // The current owner cannot accept on the candidate's behalf either.
    let callers: Array<ContractAddress> = array![
        OWNER(), ALICE(), BOB(), RELAYER(), OTHER(), v, zero(), addr('anyone'),
    ];
    for who in callers {
        start_cheat_caller_address(v, who);
        expect_err(s.safe.accept_ownership(), 'Vault: caller is not pending');
    }
    assert_eq!(s.vault.owner(), OWNER());
    assert_eq!(s.vault.pending_owner(), NEXT());

    start_cheat_caller_address(v, NEXT());
    s.vault.accept_ownership();
    stop_cheat_caller_address(v);
    assert_eq!(s.vault.owner(), NEXT());
    assert_eq!(s.vault.pending_owner(), zero());
}

// ---------------------------------------------------------------------------
// 2. what moves with the ownership
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn a_pending_owner_has_no_powers_before_accepting() {
    let (s, _tree, _vault_id) = funded();
    let v = s.vault.contract_address;
    as_caller(s.vault, OWNER());
    s.vault.propose_owner(NEXT());
    stop_cheat_caller_address(v);

    assert_powerless(s, NEXT());
    assert!(!s.vault.is_paused());
    assert_eq!(s.vault.get_token_info(s.token).vault_cap, VAULT_CAP);
    assert_eq!(s.vault.get_token_info(s.token).global_cap, GLOBAL_CAP);
    assert_eq!(s.vault.pending_owner(), NEXT());

    // The owner keeps every power while the proposal is open.
    as_caller(s.vault, OWNER());
    s.vault.pause();
    s.vault.unpause();
    s.vault.set_caps(s.token, 7, 8);
    assert_eq!(s.vault.get_token_info(s.token).vault_cap, 7);
    assert_eq!(s.vault.owner(), OWNER());
}

#[test]
#[feature("safe_dispatcher")]
fn propose_then_accept_moves_every_power_and_the_old_owner_loses_them() {
    let (s, _tree, _vault_id) = funded();
    let v = s.vault.contract_address;
    hand_over(s, OWNER(), NEXT());
    assert_eq!(s.vault.owner(), NEXT());
    assert_eq!(s.vault.pending_owner(), zero());

    assert_powerless(s, OWNER());
    assert!(!s.vault.is_paused());
    assert_eq!(s.vault.get_token_info(s.token).vault_cap, VAULT_CAP);

    start_cheat_caller_address(v, NEXT());
    s.vault.pause();
    assert!(s.vault.is_paused());
    s.vault.unpause();
    assert!(!s.vault.is_paused());
    s.vault.set_caps(s.token, 11, 22);
    assert_eq!(s.vault.get_token_info(s.token).vault_cap, 11);
    assert_eq!(s.vault.get_token_info(s.token).global_cap, 22);
    // The new owner can pass it on the same way, and only that way.
    s.vault.propose_owner(OTHER());
    assert_eq!(s.vault.owner(), NEXT());
    start_cheat_caller_address(v, OTHER());
    s.vault.accept_ownership();
    stop_cheat_caller_address(v);
    assert_eq!(s.vault.owner(), OTHER());
    assert_powerless(s, NEXT());
    assert_powerless(s, OWNER());

    // An accepted proposal is spent: the old owner cannot take the vault back.
    start_cheat_caller_address(v, NEXT());
    expect_err(s.safe.accept_ownership(), 'Vault: caller is not pending');
    start_cheat_caller_address(v, OWNER());
    expect_err(s.safe.accept_ownership(), 'Vault: caller is not pending');
    stop_cheat_caller_address(v);
    assert_eq!(s.vault.owner(), OTHER());
}

#[test]
#[feature("safe_dispatcher")]
fn a_proposal_can_be_replaced_and_the_replaced_candidate_cannot_accept() {
    let (s, _tree, _vault_id) = funded();
    let v = s.vault.contract_address;
    as_caller(s.vault, OWNER());
    s.vault.propose_owner(NEXT());
    s.vault.propose_owner(OTHER());
    assert_eq!(s.vault.pending_owner(), OTHER());

    start_cheat_caller_address(v, NEXT());
    expect_err(s.safe.accept_ownership(), 'Vault: caller is not pending');
    assert_eq!(s.vault.owner(), OWNER());

    start_cheat_caller_address(v, OTHER());
    s.vault.accept_ownership();
    stop_cheat_caller_address(v);
    assert_eq!(s.vault.owner(), OTHER());
    assert_powerless(s, NEXT());
}

#[test]
#[feature("safe_dispatcher")]
fn a_proposal_can_be_cleared_and_the_cleared_candidate_cannot_accept() {
    let (s, _tree, _vault_id) = funded();
    let v = s.vault.contract_address;
    as_caller(s.vault, OWNER());
    s.vault.propose_owner(NEXT());
    s.vault.propose_owner(zero());
    assert_eq!(s.vault.pending_owner(), zero());

    start_cheat_caller_address(v, NEXT());
    expect_err(s.safe.accept_ownership(), 'Vault: caller is not pending');
    // Clearing never opens the door to the zero address.
    start_cheat_caller_address(v, zero());
    expect_err(s.safe.accept_ownership(), 'Vault: caller is not pending');
    stop_cheat_caller_address(v);
    assert_eq!(s.vault.owner(), OWNER());

    // The owner still has every power and can propose again.
    as_caller(s.vault, OWNER());
    s.vault.pause();
    s.vault.unpause();
    s.vault.propose_owner(NEXT());
    start_cheat_caller_address(v, NEXT());
    s.vault.accept_ownership();
    stop_cheat_caller_address(v);
    assert_eq!(s.vault.owner(), NEXT());
}

#[test]
fn the_owner_can_propose_itself_and_nothing_changes() {
    let (s, _tree, _vault_id) = funded();
    hand_over(s, OWNER(), OWNER());
    assert_eq!(s.vault.owner(), OWNER());
    assert_eq!(s.vault.pending_owner(), zero());
    as_caller(s.vault, OWNER());
    s.vault.pause();
    assert!(s.vault.is_paused());
}

#[test]
#[feature("safe_dispatcher")]
fn ownership_has_no_other_entry_point() {
    let (s, _tree, _vault_id) = funded();
    let v = s.vault.contract_address;
    // Probed as the owner, so a missing entry point is the only possible
    // reason for the failure.
    as_caller(s.vault, OWNER());
    let absent: Array<felt252> = array![
        selector!("transfer_ownership"), selector!("transferOwnership"),
        selector!("renounce_ownership"), selector!("renounceOwnership"),
        selector!("acceptOwnership"), selector!("set_owner"), selector!("setOwner"),
        selector!("set_pending_owner"), selector!("change_owner"), selector!("set_admin"),
        selector!("cancel_ownership"), selector!("claim_ownership"), selector!("grant_role"),
        selector!("revoke_role"), selector!("renounce_role"), selector!("initializer"),
        selector!("initialize"),
    ];
    for selector in absent {
        assert!(!has_entry_point(v, selector), "ownership entry point exists");
    }
    // The zero address cannot be made owner: the owner can only clear with it.
    s.vault.propose_owner(zero());
    start_cheat_caller_address(v, zero());
    expect_err(s.safe.accept_ownership(), 'Vault: caller is not pending');
    stop_cheat_caller_address(v);
    assert_eq!(s.vault.owner(), OWNER());
}

// ---------------------------------------------------------------------------
// 3. events
// ---------------------------------------------------------------------------

#[test]
fn propose_clear_and_accept_emit_their_events() {
    let (s, _tree, _vault_id) = funded();
    let v = s.vault.contract_address;
    let mut spy = spy_events();

    as_caller(s.vault, OWNER());
    s.vault.propose_owner(NEXT());
    s.vault.propose_owner(zero());
    s.vault.propose_owner(OTHER());
    start_cheat_caller_address(v, OTHER());
    s.vault.accept_ownership();
    stop_cheat_caller_address(v);

    assert_eq!(spy.get_events().events.len(), 4);
    spy
        .assert_emitted(
            @array![
                (
                    v,
                    QuantumVault::Event::OwnershipProposed(
                        QuantumVault::OwnershipProposed { current: OWNER(), proposed: NEXT() },
                    ),
                ),
                (
                    v,
                    QuantumVault::Event::OwnershipProposed(
                        QuantumVault::OwnershipProposed { current: OWNER(), proposed: zero() },
                    ),
                ),
                (
                    v,
                    QuantumVault::Event::OwnershipProposed(
                        QuantumVault::OwnershipProposed { current: OWNER(), proposed: OTHER() },
                    ),
                ),
                (
                    v,
                    QuantumVault::Event::OwnershipTransferred(
                        QuantumVault::OwnershipTransferred { previous: OWNER(), new: OTHER() },
                    ),
                ),
            ],
        );
}

#[test]
#[feature("safe_dispatcher")]
fn failed_ownership_calls_emit_nothing() {
    let (s, _tree, _vault_id) = funded();
    let v = s.vault.contract_address;
    let mut spy = spy_events();
    start_cheat_caller_address(v, ALICE());
    expect_err(s.safe.propose_owner(ALICE()), 'Vault: caller is not owner');
    expect_err(s.safe.accept_ownership(), 'Vault: caller is not pending');
    stop_cheat_caller_address(v);
    assert_eq!(spy.get_events().events.len(), 0);
}

// ---------------------------------------------------------------------------
// 4. a hand over never touches funds or keys
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn a_transfer_changes_no_balance_and_earlier_deposits_withdraw_normally() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let info_before = s.vault.get_vault(vault_id);
    let held_before = balance(s.token, v);
    let held2_before = balance(s.token2, v);

    as_caller(s.vault, OWNER());
    s.vault.propose_owner(NEXT());
    stop_cheat_caller_address(v);
    assert_eq!(s.vault.balance_of(vault_id, s.token), 1000);
    assert_eq!(s.vault.balance_of(vault_id, s.token2), 500);

    start_cheat_caller_address(v, NEXT());
    s.vault.accept_ownership();
    stop_cheat_caller_address(v);

    let info = s.vault.get_vault(vault_id);
    assert_eq!(info.root, info_before.root);
    assert_eq!(info.pub_seed, info_before.pub_seed);
    assert_eq!(info.h, info_before.h);
    assert_eq!(info.next_leaf, info_before.next_leaf);
    assert_eq!(info.nonce, info_before.nonce);
    assert_eq!(s.vault.balance_of(vault_id, s.token), 1000);
    assert_eq!(s.vault.balance_of(vault_id, s.token2), 500);
    assert_eq!(s.vault.get_token_info(s.token).total_deposited, 1000);
    assert_eq!(s.vault.get_token_info(s.token2).total_deposited, 500);
    assert_eq!(balance(s.token, v), held_before);
    assert_eq!(balance(s.token2, v), held2_before);
    assert_eq!(balance(s.token, NEXT()), 0);
    assert_eq!(balance(s.token, OWNER()), 0);

    // The new owner cannot withdraw: an owner signature is no tree signature.
    start_cheat_caller_address(v, NEXT());
    expect_err(
        s.safe.withdraw(vault_id, s.token, NEXT(), 1000, EXPIRY, [].span()),
        'Vault: malformed signature',
    );
    // A pause by the new owner blocks deposits only.
    s.vault.pause();
    stop_cheat_caller_address(v);

    // The deposit made under the old owner leaves with the tree signature,
    // through any relayer, paused or not.
    let sig = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 1000, 0);
    start_cheat_caller_address(v, RELAYER());
    s.vault.withdraw(vault_id, s.token, BOB(), 1000, EXPIRY, sig.span());
    stop_cheat_caller_address(v);
    assert_eq!(balance(s.token, BOB()), 1000);
    assert_eq!(s.vault.balance_of(vault_id, s.token), 0);
    assert_eq!(s.vault.balance_of(vault_id, s.token2), 500);

    // Rotation works too, and the rest leaves with the new tree.
    let next = tree_b();
    let rot = sign_rotate(@tree, 1, v, vault_id, @next, 1);
    s.vault.rotate_root(vault_id, next.pub_seed, next.root, next.h, EXPIRY, rot.span());
    let sig2 = sign_withdraw(@next, 0, v, vault_id, s.token2, BOB(), 500, 2);
    s.vault.withdraw(vault_id, s.token2, BOB(), 500, EXPIRY, sig2.span());
    assert_eq!(balance(s.token2, BOB()), 500);
    assert_eq!(balance(s.token2, v), 0);
}

#[test]
fn a_signature_made_before_the_transfer_is_still_valid_after_it() {
    // The owner is not part of any signed message, so a hand over cannot
    // invalidate or redirect a withdrawal the user already signed.
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let sig = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 400, 0);
    hand_over(s, OWNER(), NEXT());
    s.vault.withdraw(vault_id, s.token, BOB(), 400, EXPIRY, sig.span());
    assert_eq!(balance(s.token, BOB()), 400);
    assert_eq!(s.vault.balance_of(vault_id, s.token), 600);
}

// ---------------------------------------------------------------------------
// 5. fuzz
// ---------------------------------------------------------------------------

#[test]
#[fuzzer(runs: 128, seed: 4663)]
#[feature("safe_dispatcher")]
fn fuzz_only_the_pending_address_can_accept(candidate: felt252, caller: felt252) {
    let s = setup();
    let v = s.vault.contract_address;
    let candidate: ContractAddress = match candidate.try_into() {
        Some(a) => a,
        None => addr('fallback candidate'),
    };
    let caller: ContractAddress = match caller.try_into() {
        Some(a) => a,
        None => addr('fallback caller'),
    };
    as_caller(s.vault, OWNER());
    s.vault.propose_owner(candidate);
    assert_eq!(s.vault.pending_owner(), candidate);
    assert_eq!(s.vault.owner(), OWNER());

    start_cheat_caller_address(v, caller);
    let result = s.safe.accept_ownership();
    stop_cheat_caller_address(v);
    if caller == candidate && candidate != zero() {
        assert!(result.is_ok(), "the pending address was refused");
        assert_eq!(s.vault.owner(), candidate);
        assert_eq!(s.vault.pending_owner(), zero());
    } else {
        expect_err(result, 'Vault: caller is not pending');
        assert_eq!(s.vault.owner(), OWNER());
        assert_eq!(s.vault.pending_owner(), candidate);
        // The real candidate can still accept afterwards.
        if candidate != zero() {
            start_cheat_caller_address(v, candidate);
            s.vault.accept_ownership();
            stop_cheat_caller_address(v);
            assert_eq!(s.vault.owner(), candidate);
        }
    }
}
