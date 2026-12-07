//! Admin powers of QuantumVault (hardening list, items 1 to 3).
//!
//! The owner can pause or unpause new deposits, change caps and name a
//! successor (two steps, tests/test_ownership.cairo). Nothing here can move,
//! freeze or redirect user funds, and withdrawals and root rotation keep
//! working while paused.

use openzeppelin_interfaces::token::erc20::{IERC20Dispatcher, IERC20DispatcherTrait};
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

/// A vault for tree A holding 1000 of `token` and 500 of `token2`.
fn funded() -> (Setup, Tree, felt252) {
    let s = setup();
    let tree = tree_a();
    let vault_id = open(s.vault, @tree);
    fund_and_deposit(s.vault, s.token, vault_id, ALICE(), 1000);
    fund_and_deposit(s.vault, s.token2, vault_id, ALICE(), 500);
    (s, tree, vault_id)
}

/// Everything that describes user funds and keys, as one comparable value.
#[derive(Drop, Copy, PartialEq, Debug)]
struct Funds {
    vault_token: u256,
    vault_token2: u256,
    total_token: u256,
    total_token2: u256,
    held_token: u256,
    held_token2: u256,
    root: felt252,
    pub_seed: felt252,
    h: u32,
    next_leaf: u32,
    nonce: u64,
}

fn funds(s: Setup, vault_id: felt252) -> Funds {
    let info = s.vault.get_vault(vault_id);
    Funds {
        vault_token: s.vault.balance_of(vault_id, s.token),
        vault_token2: s.vault.balance_of(vault_id, s.token2),
        total_token: s.vault.get_token_info(s.token).total_deposited,
        total_token2: s.vault.get_token_info(s.token2).total_deposited,
        held_token: balance(s.token, s.vault.contract_address),
        held_token2: balance(s.token2, s.vault.contract_address),
        root: info.root,
        pub_seed: info.pub_seed,
        h: info.h,
        next_leaf: info.next_leaf,
        nonce: info.nonce,
    }
}

// ---------------------------------------------------------------------------
// 1. the owner has pause, caps and the two-step hand over, nothing else
// ---------------------------------------------------------------------------

#[test]
fn owner_is_set_by_the_constructor_and_has_no_one_step_transfer() {
    let (s, _tree, _vault_id) = funded();
    let v = s.vault.contract_address;
    assert_eq!(s.vault.owner(), OWNER());
    // The getter is there, and the probe can tell an existing entry point from
    // a missing one. Probed as a stranger, so `pause` is found but not run.
    assert!(has_entry_point(v, selector!("owner")));
    assert!(has_entry_point(v, selector!("pause")));

    // Ownership moves only through `propose_owner` and `accept_ownership`.
    // No entry point hands it over in one step or drops it, under any of the
    // usual names. Checked as the owner, so a missing entry point is the only
    // possible reason for the failure.
    assert!(has_entry_point(v, selector!("propose_owner")));
    assert!(has_entry_point(v, selector!("accept_ownership")));
    as_caller(s.vault, OWNER());
    let absent: Array<felt252> = array![
        selector!("transfer_ownership"), selector!("transferOwnership"),
        selector!("renounce_ownership"), selector!("renounceOwnership"),
        selector!("acceptOwnership"), selector!("set_owner"), selector!("setOwner"),
        selector!("set_pending_owner"),
        selector!("change_owner"), selector!("set_admin"), selector!("grant_role"),
        selector!("revoke_role"), selector!("renounce_role"), selector!("initializer"),
        selector!("initialize"),
    ];
    for selector in absent {
        assert!(!has_entry_point(v, selector), "ownership entry point exists");
    }
    // Everything the owner can do leaves the owner unchanged.
    s.vault.pause();
    assert_eq!(s.vault.owner(), OWNER());
    s.vault.unpause();
    assert_eq!(s.vault.owner(), OWNER());
    s.vault.set_caps(s.token, 1, 2);
    assert_eq!(s.vault.owner(), OWNER());
    // Naming a successor does not move it either: the successor has to accept.
    s.vault.propose_owner(ALICE());
    assert_eq!(s.vault.owner(), OWNER());
    assert_eq!(s.vault.pending_owner(), ALICE());
}

#[test]
fn the_class_has_no_admin_entry_point_besides_pause_caps_and_the_hand_over() {
    let (s, _tree, _vault_id) = funded();
    let v = s.vault.contract_address;
    // The complete external surface, by name. `scripts/check_surface.py`
    // checks the same list against the compiled class, where nothing can hide.
    // Probed as a stranger and without arguments, so nothing is executed.
    let present: Array<felt252> = array![
        selector!("open_vault"), selector!("deposit"), selector!("withdraw"),
        selector!("rotate_root"), selector!("pause"), selector!("unpause"), selector!("set_caps"),
        selector!("get_vault"), selector!("balance_of"), selector!("get_token_info"),
        selector!("get_tokens"), selector!("is_paused"), selector!("owner"), selector!("is_low"),
        selector!("compute_vault_id"), selector!("get_withdraw_hash"),
        selector!("get_rotate_hash"), selector!("propose_owner"), selector!("accept_ownership"),
        selector!("pending_owner"),
    ];
    for selector in present {
        assert!(has_entry_point(v, selector), "expected entry point is missing");
    }
    assert!(!s.vault.is_paused());
    // Probed as the owner: only a missing entry point can make these fail.
    as_caller(s.vault, OWNER());
    let absent: Array<felt252> = array![
        selector!("upgrade"), selector!("replace_class"), selector!("set_implementation"),
        selector!("upgrade_and_call"), selector!("set_class_hash"), selector!("migrate"),
        selector!("sweep"), selector!("skim"), selector!("rescue"), selector!("rescue_tokens"),
        selector!("recover"), selector!("recover_tokens"), selector!("emergency_withdraw"),
        selector!("admin_withdraw"), selector!("owner_withdraw"), selector!("withdraw_all"),
        selector!("collect_fees"), selector!("set_fee"), selector!("set_fee_recipient"),
        selector!("set_root"), selector!("force_rotate"), selector!("set_vault"),
        selector!("close_vault"), selector!("freeze"), selector!("freeze_vault"),
        selector!("block_vault"), selector!("blacklist"), selector!("set_balance"),
        selector!("add_token"), selector!("remove_token"), selector!("set_token_allowed"),
        selector!("pause_withdrawals"), selector!("pause_vault"), selector!("set_nonce"),
        selector!("set_leaf"), selector!("transfer"), selector!("transfer_from"),
        selector!("approve"), selector!("execute"), selector!("multicall"),
        selector!("__execute__"), selector!("__validate__"),
    ];
    for selector in absent {
        assert!(!has_entry_point(v, selector), "unexpected entry point");
    }
}

#[test]
#[feature("safe_dispatcher")]
fn pause_unpause_and_set_caps_are_owner_only_for_every_other_caller() {
    let (s, _tree, vault_id) = funded();
    let v = s.vault.contract_address;
    // Depositor, recipient, relayer, the vault itself, a token and the zero address.
    let strangers: Array<ContractAddress> = array![
        ALICE(), BOB(), RELAYER(), v, s.token, addr(0), addr('anyone'),
    ];
    for who in strangers {
        start_cheat_caller_address(v, who);
        expect_err(s.safe.pause(), 'Vault: caller is not owner');
        expect_err(s.safe.unpause(), 'Vault: caller is not owner');
        expect_err(s.safe.set_caps(s.token, 0, 0), 'Vault: caller is not owner');
        expect_err(s.safe.propose_owner(who), 'Vault: caller is not owner');
        expect_err(
            s.safe.set_caps(s.token, VAULT_CAP * 2, GLOBAL_CAP * 2), 'Vault: caller is not owner',
        );
    }
    stop_cheat_caller_address(v);
    assert!(!s.vault.is_paused());
    assert_eq!(s.vault.get_token_info(s.token).vault_cap, VAULT_CAP);
    assert_eq!(s.vault.get_token_info(s.token).global_cap, GLOBAL_CAP);
    assert_eq!(s.vault.balance_of(vault_id, s.token), 1000);
    assert_eq!(s.vault.owner(), OWNER());
    assert_eq!(s.vault.pending_owner(), addr(0));
}

// ---------------------------------------------------------------------------
// 2. nothing the owner can call touches funds or keys
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn owner_calls_never_change_balances_keys_or_token_holdings() {
    let (s, _tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let before = funds(s, vault_id);
    let alice_before = balance(s.token, ALICE());
    let owner_before = balance(s.token, OWNER());
    let mut spy = spy_events();

    as_caller(s.vault, OWNER());
    s.vault.pause();
    assert_eq!(funds(s, vault_id), before);
    s.vault.set_caps(s.token, 0, 0);
    assert_eq!(funds(s, vault_id), before);
    s.vault.set_caps(s.token2, 1, 1);
    assert_eq!(funds(s, vault_id), before);
    s.vault.unpause();
    assert_eq!(funds(s, vault_id), before);
    let max: u256 = 0xffffffffffffffffffffffffffffffff;
    s.vault.set_caps(s.token, max, max);
    assert_eq!(funds(s, vault_id), before);
    s.vault.pause();
    assert_eq!(funds(s, vault_id), before);
    s.vault.propose_owner(BOB());
    assert_eq!(funds(s, vault_id), before);
    s.vault.propose_owner(addr(0));
    assert_eq!(funds(s, vault_id), before);

    // The owner's own calls emitted only pause, cap and proposal events.
    let events = spy.get_events().events;
    assert_eq!(events.len(), 8);
    spy
        .assert_not_emitted(
            @array![
                (
                    v,
                    QuantumVault::Event::Withdrawn(
                        QuantumVault::Withdrawn {
                            vault_id,
                            token: s.token,
                            recipient: OWNER(),
                            amount: 1000,
                            leaf: 0,
                            nonce: 0,
                            expiry: EXPIRY,
                            relayer: OWNER(),
                        },
                    ),
                ),
            ],
        );
    // No token moved and the vault never approved anyone.
    assert_eq!(balance(s.token, ALICE()), alice_before);
    assert_eq!(balance(s.token, OWNER()), owner_before);
    assert_eq!(IERC20Dispatcher { contract_address: s.token }.allowance(v, OWNER()), 0);
    assert_eq!(IERC20Dispatcher { contract_address: s.token2 }.allowance(v, OWNER()), 0);
}

#[test]
#[feature("safe_dispatcher")]
fn owner_cannot_withdraw_or_rotate_without_the_tree() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let before = funds(s, vault_id);
    let stranger = tree_b();
    as_caller(s.vault, OWNER());

    // no signature
    expect_err(
        s.safe.withdraw(vault_id, s.token, OWNER(), 1000, EXPIRY, [].span()),
        'Vault: malformed signature',
    );
    expect_err(
        s.safe.rotate_root(vault_id, stranger.pub_seed, stranger.root, 2, EXPIRY, [].span()),
        'Vault: malformed signature',
    );
    // a signature of a tree the owner controls
    let own = sign_withdraw(@stranger, 0, v, vault_id, s.token, OWNER(), 1000, 0);
    expect_err(
        s.safe.withdraw(vault_id, s.token, OWNER(), 1000, EXPIRY, own.span()),
        'Vault: invalid signature',
    );
    let own_rot = sign_rotate(@stranger, 0, v, vault_id, @stranger, 0);
    expect_err(
        s
            .safe
            .rotate_root(vault_id, stranger.pub_seed, stranger.root, 2, EXPIRY, own_rot.span()),
        'Vault: invalid signature',
    );
    // a real signature of the user, pointed at the owner instead of Bob
    let users = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 1000, 0);
    expect_err(
        s.safe.withdraw(vault_id, s.token, OWNER(), 1000, EXPIRY, users.span()),
        'Vault: invalid signature',
    );
    assert_eq!(funds(s, vault_id), before);
    // The owner can only do what any relayer can: deliver it as signed.
    s.vault.withdraw(vault_id, s.token, BOB(), 1000, EXPIRY, users.span());
    assert_eq!(balance(s.token, BOB()), 1000);
    assert_eq!(balance(s.token, OWNER()), 0);
}

// ---------------------------------------------------------------------------
// 2. withdrawals and rotation work while paused, with any caps
// ---------------------------------------------------------------------------

#[test]
fn withdraw_works_while_paused() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    as_caller(s.vault, OWNER());
    s.vault.pause();
    stop_cheat_caller_address(v);
    assert!(s.vault.is_paused());

    let sig = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 250, 0);
    start_cheat_caller_address(v, RELAYER());
    s.vault.withdraw(vault_id, s.token, BOB(), 250, EXPIRY, sig.span());
    stop_cheat_caller_address(v);
    assert_eq!(balance(s.token, BOB()), 250);
    assert_eq!(s.vault.balance_of(vault_id, s.token), 750);
    assert!(s.vault.is_paused());
}

#[test]
fn rotate_root_works_while_paused() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    as_caller(s.vault, OWNER());
    s.vault.pause();
    stop_cheat_caller_address(v);

    let new_tree = tree_b();
    let rot = sign_rotate(@tree, 0, v, vault_id, @new_tree, 0);
    start_cheat_caller_address(v, RELAYER());
    s.vault.rotate_root(vault_id, new_tree.pub_seed, new_tree.root, new_tree.h, EXPIRY, rot.span());
    stop_cheat_caller_address(v);
    let info = s.vault.get_vault(vault_id);
    assert_eq!(info.root, new_tree.root);
    assert_eq!(info.next_leaf, 0);
    assert_eq!(info.nonce, 1);
    assert!(s.vault.is_paused());
    // The rotated key withdraws, still paused.
    let sig = sign_withdraw(@new_tree, 0, v, vault_id, s.token, BOB(), 1000, 1);
    s.vault.withdraw(vault_id, s.token, BOB(), 1000, EXPIRY, sig.span());
    assert_eq!(balance(s.token, BOB()), 1000);
}

#[test]
#[feature("safe_dispatcher")]
fn full_exit_while_paused_with_caps_at_zero() {
    // The worst the owner can do: pause and set every cap to zero. Every
    // token still leaves, through the old tree and through a rotated one.
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    as_caller(s.vault, OWNER());
    s.vault.pause();
    s.vault.set_caps(s.token, 0, 0);
    s.vault.set_caps(s.token2, 0, 0);
    stop_cheat_caller_address(v);

    // deposits are off
    expect_err(s.safe.deposit(vault_id, s.token, 1), 'Vault: paused');
    expect_err(s.safe.open_vault(1, 2, 2), 'Vault: paused');

    let sig = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 1000, 0);
    s.vault.withdraw(vault_id, s.token, BOB(), 1000, EXPIRY, sig.span());
    let new_tree = tree_b();
    let rot = sign_rotate(@tree, 3, v, vault_id, @new_tree, 1);
    s.vault.rotate_root(vault_id, new_tree.pub_seed, new_tree.root, new_tree.h, EXPIRY, rot.span());
    let sig = sign_withdraw(@new_tree, 0, v, vault_id, s.token2, BOB(), 500, 2);
    s.vault.withdraw(vault_id, s.token2, BOB(), 500, EXPIRY, sig.span());

    assert_eq!(balance(s.token, BOB()), 1000);
    assert_eq!(balance(s.token2, BOB()), 500);
    assert_eq!(balance(s.token, v), 0);
    assert_eq!(balance(s.token2, v), 0);
    assert_eq!(s.vault.get_token_info(s.token).total_deposited, 0);
    assert_eq!(s.vault.get_token_info(s.token2).total_deposited, 0);
}

#[test]
#[feature("safe_dispatcher")]
fn pause_state_and_caps_never_change_what_a_withdrawal_pays() {
    // The same signed withdrawal pays the same amount whatever the owner did
    // in between signing and landing.
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let first = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 300, 0);
    let second = sign_withdraw(@tree, 1, v, vault_id, s.token, BOB(), 300, 1);
    let third = sign_withdraw(@tree, 2, v, vault_id, s.token, BOB(), 400, 2);

    s.vault.withdraw(vault_id, s.token, BOB(), 300, EXPIRY, first.span());
    as_caller(s.vault, OWNER());
    s.vault.pause();
    s.vault.set_caps(s.token, 1, 1);
    stop_cheat_caller_address(v);
    s.vault.withdraw(vault_id, s.token, BOB(), 300, EXPIRY, second.span());
    as_caller(s.vault, OWNER());
    s.vault.unpause();
    s.vault.pause();
    s.vault.set_caps(s.token, 0, 0);
    stop_cheat_caller_address(v);
    s.vault.withdraw(vault_id, s.token, BOB(), 400, EXPIRY, third.span());
    assert_eq!(balance(s.token, BOB()), 1000);
    assert_eq!(s.vault.balance_of(vault_id, s.token), 0);
}
