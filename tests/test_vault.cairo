//! QuantumVault tests.

use snforge_std::{
    ContractClassTrait, DeclareResultTrait, EventSpyAssertionsTrait, declare, spy_events,
    start_cheat_caller_address, start_cheat_chain_id, stop_cheat_caller_address,
};
use openzeppelin_interfaces::token::erc20::{IERC20Dispatcher, IERC20DispatcherTrait};
use starknet::syscalls::call_contract_syscall;
use starknet::ContractAddress;
use winternitz::interfaces::{
    IQuantumVaultDispatcher, IQuantumVaultDispatcherTrait, IQuantumVaultSafeDispatcher,
    IQuantumVaultSafeDispatcherTrait, TokenConfig,
};
use winternitz::vault::QuantumVault;
use winternitz::wots;
use crate::mocks::{IEvilTokenDispatcher, IEvilTokenDispatcherTrait, attack};
use crate::signer;
use crate::utils::{
    ALICE, BOB, CHAIN_ID, EXPIRY, GLOBAL_CAP, OTHER_CHAIN_ID, OWNER, RELAYER, Setup, VAULT_CAP, addr,
    balance, expect_err, fund_and_deposit, open, setup, sign_rotate, sign_withdraw,
    sign_withdraw_for, tree_a, tree_b, tree_c, tree_h4, vault_calldata,
};
use crate::vectors::basic;

// ---------------------------------------------------------------------------
// construction
// ---------------------------------------------------------------------------

#[test]
fn constructor_sets_allowlist_caps_and_owner() {
    let s = setup();
    assert_eq!(s.vault.owner(), OWNER());
    assert!(!s.vault.is_paused());
    assert_eq!(s.vault.get_tokens(), array![s.token, s.token2]);
    let info = s.vault.get_token_info(s.token);
    assert!(info.allowed);
    assert_eq!(info.vault_cap, VAULT_CAP);
    assert_eq!(info.global_cap, GLOBAL_CAP);
    assert_eq!(info.total_deposited, 0);
    assert!(!s.vault.get_token_info(addr('not a token')).allowed);
}

#[test]
fn constructor_rejects_bad_input() {
    let class = declare("QuantumVault").unwrap().contract_class();
    let t = TokenConfig { token: addr('t'), vault_cap: 1, global_cap: 1 };
    // zero owner
    expect_err(class.deploy(@vault_calldata(addr(0), array![t])), 'Vault: owner is zero');
    // no tokens
    expect_err(class.deploy(@vault_calldata(OWNER(), array![])), 'Vault: no tokens');
    // zero token
    let zero = TokenConfig { token: addr(0), vault_cap: 1, global_cap: 1 };
    expect_err(class.deploy(@vault_calldata(OWNER(), array![zero])), 'Vault: token is zero');
    // duplicate token
    expect_err(class.deploy(@vault_calldata(OWNER(), array![t, t])), 'Vault: duplicate token');
}

// ---------------------------------------------------------------------------
// open_vault
// ---------------------------------------------------------------------------

#[test]
fn open_vault_uses_key_id_and_emits() {
    let s = setup();
    let tree = tree_a();
    let mut spy = spy_events();
    start_cheat_caller_address(s.vault.contract_address, ALICE());
    let vault_id = s.vault.open_vault(tree.pub_seed, tree.root, tree.h);
    stop_cheat_caller_address(s.vault.contract_address);

    assert_eq!(vault_id, basic::tree_h2().key_id);
    assert_eq!(vault_id, wots::key_id(tree.pub_seed, tree.root, tree.h));
    assert_eq!(vault_id, s.vault.compute_vault_id(tree.pub_seed, tree.root, tree.h));
    let v = s.vault.get_vault(vault_id);
    assert!(v.exists);
    assert_eq!(v.pub_seed, tree.pub_seed);
    assert_eq!(v.root, tree.root);
    assert_eq!(v.h, 2);
    assert_eq!(v.next_leaf, 0);
    assert_eq!(v.nonce, 0);
    assert_eq!(v.leaves_left, 4);
    assert_eq!(v.withdrawals_left, 3);
    assert!(!s.vault.is_low(vault_id));
    spy
        .assert_emitted(
            @array![
                (
                    s.vault.contract_address,
                    QuantumVault::Event::VaultOpened(
                        QuantumVault::VaultOpened {
                            vault_id,
                            pub_seed: tree.pub_seed,
                            root: tree.root,
                            h: 2,
                            opener: ALICE(),
                        },
                    ),
                ),
            ],
        );
}

#[test]
#[feature("safe_dispatcher")]
fn open_vault_cannot_be_reopened_or_squatted() {
    let s = setup();
    let tree = tree_a();
    start_cheat_caller_address(s.vault.contract_address, ALICE());
    let vault_id = open(s.vault, @tree);
    // The same caller cannot open it twice.
    expect_err(s.safe.open_vault(tree.pub_seed, tree.root, tree.h), 'Vault: already exists');
    // Nobody else can either. The id is the hash of the tree, so whoever opens
    // it first only creates the vault that the key holder controls anyway.
    start_cheat_caller_address(s.vault.contract_address, BOB());
    expect_err(s.safe.open_vault(tree.pub_seed, tree.root, tree.h), 'Vault: already exists');
    assert!(s.vault.get_vault(vault_id).exists);
    // A different height gives a different id.
    let other = s.vault.open_vault(tree.pub_seed, tree.root, 3);
    assert!(other != vault_id);
}

#[test]
#[feature("safe_dispatcher")]
fn open_vault_rejects_bad_parameters() {
    let s = setup();
    expect_err(s.safe.open_vault(1, 2, 1), 'Vault: h out of range');
    expect_err(s.safe.open_vault(1, 2, 21), 'Vault: h out of range');
    expect_err(s.safe.open_vault(1, 2, 0), 'Vault: h out of range');
    expect_err(s.safe.open_vault(1, 0, 4), 'Vault: root is zero');
    s.vault.open_vault(1, 2, 2);
    s.vault.open_vault(1, 2, 20);
}

#[test]
fn unknown_vault_reads_as_empty() {
    let s = setup();
    let v = s.vault.get_vault('nothing');
    assert!(!v.exists);
    assert_eq!(v.leaves_left, 0);
    assert_eq!(v.withdrawals_left, 0);
    assert!(!s.vault.is_low('nothing'));
}

// ---------------------------------------------------------------------------
// deposit
// ---------------------------------------------------------------------------

#[test]
fn deposit_moves_tokens_and_emits() {
    let s = setup();
    let tree = tree_a();
    let vault_id = open(s.vault, @tree);
    let mut spy = spy_events();
    fund_and_deposit(s.vault, s.token, vault_id, ALICE(), 500);
    fund_and_deposit(s.vault, s.token, vault_id, BOB(), 250);

    assert_eq!(s.vault.balance_of(vault_id, s.token), 750);
    assert_eq!(s.vault.balance_of(vault_id, s.token2), 0);
    assert_eq!(s.vault.get_token_info(s.token).total_deposited, 750);
    assert_eq!(balance(s.token, s.vault.contract_address), 750);
    assert_eq!(balance(s.token, ALICE()), 0);
    spy
        .assert_emitted(
            @array![
                (
                    s.vault.contract_address,
                    QuantumVault::Event::Deposited(
                        QuantumVault::Deposited {
                            vault_id, token: s.token, from: ALICE(), amount: 500, balance: 500,
                        },
                    ),
                ),
                (
                    s.vault.contract_address,
                    QuantumVault::Event::Deposited(
                        QuantumVault::Deposited {
                            vault_id, token: s.token, from: BOB(), amount: 250, balance: 750,
                        },
                    ),
                ),
            ],
        );
}

#[test]
#[feature("safe_dispatcher")]
fn deposit_rejects_bad_input() {
    let s = setup();
    let vault_id = open(s.vault, @tree_a());
    expect_err(s.safe.deposit('nothing', s.token, 1), 'Vault: unknown vault');
    expect_err(s.safe.deposit(vault_id, addr('other token'), 1), 'Vault: token not allowed');
    expect_err(s.safe.deposit(vault_id, s.token, 0), 'Vault: amount is zero');
    // no allowance: the token itself refuses
    assert!(s.safe.deposit(vault_id, s.token, 1).is_err());
    assert_eq!(s.vault.balance_of(vault_id, s.token), 0);
}

#[test]
#[feature("safe_dispatcher")]
fn deposit_respects_vault_cap_and_global_cap() {
    let s = setup();
    let id_a = open(s.vault, @tree_a());
    let id_b = s.vault.open_vault(11, 12, 2);
    let id_c = s.vault.open_vault(21, 22, 2);
    let id_d = s.vault.open_vault(31, 32, 2);

    // per vault cap: exactly the cap is fine, one more is not
    fund_and_deposit(s.vault, s.token, id_a, ALICE(), VAULT_CAP);
    expect_err(s.safe.deposit(id_a, s.token, 1), 'Vault: vault cap exceeded');
    // the cap is per token
    fund_and_deposit(s.vault, s.token2, id_a, ALICE(), 5);

    // global cap: three full vaults reach it
    fund_and_deposit(s.vault, s.token, id_b, ALICE(), VAULT_CAP);
    fund_and_deposit(s.vault, s.token, id_c, ALICE(), VAULT_CAP);
    assert_eq!(s.vault.get_token_info(s.token).total_deposited, GLOBAL_CAP);
    expect_err(s.safe.deposit(id_d, s.token, 1), 'Vault: global cap exceeded');
}

// ---------------------------------------------------------------------------
// withdraw
// ---------------------------------------------------------------------------

/// A vault for tree A holding 1000 of `token`.
fn funded() -> (Setup, signer::Tree, felt252) {
    let s = setup();
    let tree = tree_a();
    let vault_id = open(s.vault, @tree);
    fund_and_deposit(s.vault, s.token, vault_id, ALICE(), 1000);
    (s, tree, vault_id)
}

#[test]
fn withdraw_by_relayer_pays_recipient_and_emits() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let sig = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 300, 0);
    // The contract's own view gives the hash that was signed.
    assert_eq!(
        s.vault.get_withdraw_hash(vault_id, s.token, BOB(), 300, 0, EXPIRY),
        winternitz::hashes::vault_withdraw_hash(CHAIN_ID, v, vault_id, s.token, BOB(), 300, 0, EXPIRY),
    );

    let mut spy = spy_events();
    // Someone who is neither depositor nor recipient submits it.
    start_cheat_caller_address(v, RELAYER());
    s.vault.withdraw(vault_id, s.token, BOB(), 300, EXPIRY, sig.span());
    stop_cheat_caller_address(v);

    assert_eq!(balance(s.token, BOB()), 300);
    assert_eq!(balance(s.token, RELAYER()), 0);
    assert_eq!(balance(s.token, v), 700);
    assert_eq!(s.vault.balance_of(vault_id, s.token), 700);
    assert_eq!(s.vault.get_token_info(s.token).total_deposited, 700);
    let info = s.vault.get_vault(vault_id);
    assert_eq!(info.next_leaf, 1);
    assert_eq!(info.nonce, 1);
    assert_eq!(info.leaves_left, 3);
    assert_eq!(info.withdrawals_left, 2);
    spy
        .assert_emitted(
            @array![
                (
                    v,
                    QuantumVault::Event::Withdrawn(
                        QuantumVault::Withdrawn {
                            vault_id,
                            token: s.token,
                            recipient: BOB(),
                            amount: 300,
                            leaf: 0,
                            nonce: 0,
                            expiry: EXPIRY,
                            relayer: RELAYER(),
                        },
                    ),
                ),
            ],
        );
}

#[test]
#[feature("safe_dispatcher")]
fn withdraw_replay_fails() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let sig = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 300, 0);
    s.vault.withdraw(vault_id, s.token, BOB(), 300, EXPIRY, sig.span());
    // Same signature again: the leaf is spent (and the nonce moved on).
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 300, EXPIRY, sig.span()), 'Vault: leaf already used',
    );
    assert_eq!(balance(s.token, BOB()), 300);
}

#[test]
#[feature("safe_dispatcher")]
fn withdraw_binds_recipient_amount_token_and_vault() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    fund_and_deposit(s.vault, s.token2, vault_id, ALICE(), 1000);
    let other_id = s.vault.open_vault(11, 12, 2);
    fund_and_deposit(s.vault, s.token, other_id, ALICE(), 1000);
    let sig = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 300, 0);

    // a relayer cannot redirect it
    expect_err(
        s.safe.withdraw(vault_id, s.token, RELAYER(), 300, EXPIRY, sig.span()), 'Vault: invalid signature',
    );
    // or change the amount, in either direction
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 301, EXPIRY, sig.span()), 'Vault: invalid signature',
    );
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 299, EXPIRY, sig.span()), 'Vault: invalid signature',
    );
    // or the token
    expect_err(
        s.safe.withdraw(vault_id, s.token2, BOB(), 300, EXPIRY, sig.span()), 'Vault: invalid signature',
    );
    // or use it on another vault
    expect_err(
        s.safe.withdraw(other_id, s.token, BOB(), 300, EXPIRY, sig.span()), 'Vault: invalid signature',
    );
    // untouched
    assert_eq!(s.vault.get_vault(vault_id).nonce, 0);
    assert_eq!(s.vault.get_vault(vault_id).next_leaf, 0);
    // and the original still works
    s.vault.withdraw(vault_id, s.token, BOB(), 300, EXPIRY, sig.span());
    assert_eq!(balance(s.token, BOB()), 300);
}

#[test]
#[feature("safe_dispatcher")]
fn withdraw_binds_nonce() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    // signed for a future nonce
    let early = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 100, 1);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, early.span()), 'Vault: invalid signature',
    );
    // two signatures for the same nonce: only one can land
    let first = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 100, 0);
    let second = sign_withdraw(@tree, 1, v, vault_id, s.token, BOB(), 100, 0);
    s.vault.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, first.span());
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, second.span()), 'Vault: invalid signature',
    );
    assert_eq!(balance(s.token, BOB()), 100);
}

#[test]
#[feature("safe_dispatcher")]
fn withdraw_binds_chain_id() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    // signed for another chain
    let foreign = sign_withdraw_for(
        @tree, 0, OTHER_CHAIN_ID, v, vault_id, s.token, BOB(), 100, 0,
    );
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, foreign.span()), 'Vault: invalid signature',
    );
    // signed for this chain, replayed where the chain id differs
    let local = sign_withdraw(@tree, 1, v, vault_id, s.token, BOB(), 100, 0);
    start_cheat_chain_id(v, OTHER_CHAIN_ID);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, local.span()), 'Vault: invalid signature',
    );
    // while the foreign one is valid there
    s.vault.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, foreign.span());
    assert_eq!(balance(s.token, BOB()), 100);
}

#[test]
#[feature("safe_dispatcher")]
fn withdraw_binds_contract_address() {
    let (s, tree, vault_id) = funded();
    // A second vault contract with the same tree and the same vault id.
    let class = declare("QuantumVault").unwrap().contract_class();
    let calldata = vault_calldata(
        OWNER(),
        array![TokenConfig { token: s.token, vault_cap: VAULT_CAP, global_cap: GLOBAL_CAP }],
    );
    let (second, _) = class.deploy(@calldata).unwrap();
    let vault2 = IQuantumVaultDispatcher { contract_address: second };
    let safe2 = IQuantumVaultSafeDispatcher { contract_address: second };
    assert_eq!(open(vault2, @tree), vault_id);
    fund_and_deposit(vault2, s.token, vault_id, ALICE(), 1000);

    let sig = sign_withdraw(@tree, 0, s.vault.contract_address, vault_id, s.token, BOB(), 100, 0);
    expect_err(
        safe2.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, sig.span()), 'Vault: invalid signature',
    );
    s.vault.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, sig.span());
    assert_eq!(vault2.balance_of(vault_id, s.token), 1000);
}

#[test]
#[feature("safe_dispatcher")]
fn withdraw_leaf_reuse_fails_and_skip_ahead_works() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    // skip leaf 0, use leaf 1
    let sig = sign_withdraw(@tree, 1, v, vault_id, s.token, BOB(), 100, 0);
    s.vault.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, sig.span());
    assert_eq!(s.vault.get_vault(vault_id).next_leaf, 2);
    // leaf 1 again, with a fresh and otherwise valid message
    let reuse = sign_withdraw(@tree, 1, v, vault_id, s.token, BOB(), 100, 1);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, reuse.span()), 'Vault: leaf already used',
    );
    // the skipped leaf 0 is burned too
    let old = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 100, 1);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, old.span()), 'Vault: leaf already used',
    );
    // leaf 2 is fine
    let next = sign_withdraw(@tree, 2, v, vault_id, s.token, BOB(), 100, 1);
    s.vault.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, next.span());
    assert_eq!(balance(s.token, BOB()), 200);
}

#[test]
#[feature("safe_dispatcher")]
fn withdraw_rejects_bad_input() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let sig = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 100, 0);
    expect_err(
        s.safe.withdraw('nothing', s.token, BOB(), 100, EXPIRY, sig.span()), 'Vault: unknown vault',
    );
    expect_err(s.safe.withdraw(vault_id, s.token, BOB(), 0, EXPIRY, sig.span()), 'Vault: amount is zero');
    expect_err(
        s.safe.withdraw(vault_id, s.token, addr(0), 100, EXPIRY, sig.span()), 'Vault: bad recipient',
    );
    expect_err(s.safe.withdraw(vault_id, s.token, v, 100, EXPIRY, sig.span()), 'Vault: bad recipient');
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 1001, EXPIRY, sig.span()), 'Vault: insufficient balance',
    );
    // token that holds nothing in this vault
    expect_err(
        s.safe.withdraw(vault_id, s.token2, BOB(), 1, EXPIRY, sig.span()), 'Vault: insufficient balance',
    );
    // malformed signatures
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, [].span()), 'Vault: malformed signature',
    );
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, sig.span().slice(0, 67)),
        'Vault: malformed signature',
    );
    let huge_leaf = signer::tamper(sig.span(), 0, 0x100000000);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, huge_leaf.span()),
        'Vault: malformed signature',
    );
    let leaf_4 = signer::tamper(sig.span(), 0, 4);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, leaf_4.span()), 'Vault: leaf out of range',
    );
}

#[test]
#[feature("safe_dispatcher")]
fn withdraw_with_a_stranger_key_fails() {
    let (s, _tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let stranger = tree_b();
    let sig = sign_withdraw(@stranger, 0, v, vault_id, s.token, BOB(), 100, 0);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, sig.span()), 'Vault: invalid signature',
    );
}

// ---------------------------------------------------------------------------
// last leaf, exhaustion, 90% event
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn last_leaf_is_reserved_for_rotation() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    // A withdraw signed with the last leaf (3 of 4) is refused even though the
    // signature is valid.
    let last = sign_withdraw(@tree, 3, v, vault_id, s.token, BOB(), 100, 0);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, last.span()),
        'Vault: last leaf rotates only',
    );
    // Use the three withdraw leaves.
    for leaf in 0..3_u32 {
        let sig = sign_withdraw(@tree, leaf, v, vault_id, s.token, BOB(), 100, leaf.into());
        s.vault.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, sig.span());
    }
    let info = s.vault.get_vault(vault_id);
    assert_eq!(info.next_leaf, 3);
    assert_eq!(info.leaves_left, 1);
    assert_eq!(info.withdrawals_left, 0);
    // Exhausted for withdrawals: nothing below the last leaf is left.
    let again = sign_withdraw(@tree, 3, v, vault_id, s.token, BOB(), 100, 3);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, again.span()),
        'Vault: last leaf rotates only',
    );
    let spent = sign_withdraw(@tree, 2, v, vault_id, s.token, BOB(), 100, 3);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, spent.span()), 'Vault: leaf already used',
    );

    // The last leaf can still install a new tree. The vault is not stuck.
    let new_tree = tree_b();
    let rot = sign_rotate(@tree, 3, v, vault_id, @new_tree, 3);
    s.vault.rotate_root(vault_id, new_tree.pub_seed, new_tree.root, new_tree.h, EXPIRY, rot.span());
    let info = s.vault.get_vault(vault_id);
    assert_eq!(info.root, new_tree.root);
    assert_eq!(info.next_leaf, 0);
    assert_eq!(info.nonce, 4);
    // And the new tree withdraws the rest.
    let sig = sign_withdraw(@new_tree, 0, v, vault_id, s.token, BOB(), 700, 4);
    s.vault.withdraw(vault_id, s.token, BOB(), 700, EXPIRY, sig.span());
    assert_eq!(balance(s.token, BOB()), 1000);
    assert_eq!(s.vault.balance_of(vault_id, s.token), 0);
}

#[test]
fn key_tree_low_event_at_90_percent() {
    let s = setup();
    let tree = tree_h4();
    let vault_id = open(s.vault, @tree);
    let v = s.vault.contract_address;
    fund_and_deposit(s.vault, s.token, vault_id, ALICE(), 1000);

    // 16 leaves. Low means next_leaf * 10 >= 144, so next_leaf >= 15.
    let mut spy = spy_events();
    let sig = sign_withdraw(@tree, 12, v, vault_id, s.token, BOB(), 1, 0);
    s.vault.withdraw(vault_id, s.token, BOB(), 1, EXPIRY, sig.span());
    assert_eq!(s.vault.get_vault(vault_id).next_leaf, 13);
    assert!(!s.vault.is_low(vault_id));
    let sig = sign_withdraw(@tree, 13, v, vault_id, s.token, BOB(), 1, 1);
    s.vault.withdraw(vault_id, s.token, BOB(), 1, EXPIRY, sig.span());
    assert!(!s.vault.is_low(vault_id));
    spy
        .assert_not_emitted(
            @array![
                (
                    v,
                    QuantumVault::Event::KeyTreeLow(
                        QuantumVault::KeyTreeLow { vault_id, next_leaf: 14, leaves_left: 2 },
                    ),
                ),
            ],
        );

    let sig = sign_withdraw(@tree, 14, v, vault_id, s.token, BOB(), 1, 2);
    s.vault.withdraw(vault_id, s.token, BOB(), 1, EXPIRY, sig.span());
    assert!(s.vault.is_low(vault_id));
    spy
        .assert_emitted(
            @array![
                (
                    v,
                    QuantumVault::Event::KeyTreeLow(
                        QuantumVault::KeyTreeLow { vault_id, next_leaf: 15, leaves_left: 1 },
                    ),
                ),
            ],
        );
}

// ---------------------------------------------------------------------------
// rotate_root
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn rotate_root_installs_new_tree_and_keeps_vault_id() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let new_tree = tree_b();
    let w = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 100, 0);
    s.vault.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, w.span());

    let rot = sign_rotate(@tree, 1, v, vault_id, @new_tree, 1);
    assert_eq!(
        s.vault.get_rotate_hash(vault_id, new_tree.pub_seed, new_tree.root, new_tree.h, 1, EXPIRY),
        winternitz::hashes::vault_rotate_hash(
            CHAIN_ID, v, vault_id, new_tree.pub_seed, new_tree.root, new_tree.h, 1, EXPIRY,
        ),
    );
    let mut spy = spy_events();
    start_cheat_caller_address(v, RELAYER());
    s.vault.rotate_root(vault_id, new_tree.pub_seed, new_tree.root, new_tree.h, EXPIRY, rot.span());
    stop_cheat_caller_address(v);

    let info = s.vault.get_vault(vault_id);
    assert!(info.exists);
    assert_eq!(info.pub_seed, new_tree.pub_seed);
    assert_eq!(info.root, new_tree.root);
    assert_eq!(info.h, 2);
    assert_eq!(info.next_leaf, 0);
    assert_eq!(info.nonce, 2);
    assert_eq!(s.vault.balance_of(vault_id, s.token), 900);
    spy
        .assert_emitted(
            @array![
                (
                    v,
                    QuantumVault::Event::RootRotated(
                        QuantumVault::RootRotated {
                            vault_id,
                            old_root: tree.root,
                            new_pub_seed: new_tree.pub_seed,
                            new_root: new_tree.root,
                            new_h: 2,
                            leaf: 1,
                            nonce: 1,
                            expiry: EXPIRY,
                        },
                    ),
                ),
            ],
        );

    // The old tree has no power any more.
    let old = sign_withdraw(@tree, 2, v, vault_id, s.token, BOB(), 100, 2);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, old.span()), 'Vault: invalid signature',
    );
    // The rotation signature cannot be replayed.
    expect_err(
        s.safe.rotate_root(vault_id, new_tree.pub_seed, new_tree.root, new_tree.h, EXPIRY, rot.span()),
        'Vault: tree already used',
    );
    // The new tree does.
    let sig = sign_withdraw(@new_tree, 0, v, vault_id, s.token, BOB(), 100, 2);
    s.vault.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, sig.span());
    assert_eq!(balance(s.token, BOB()), 200);
}

#[test]
#[feature("safe_dispatcher")]
fn rotate_root_rejects_bad_input() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let new_tree = tree_b();
    let rot = sign_rotate(@tree, 0, v, vault_id, @new_tree, 0);
    let (ps, root, h) = (new_tree.pub_seed, new_tree.root, new_tree.h);

    expect_err(s.safe.rotate_root('nothing', ps, root, h, EXPIRY, rot.span()), 'Vault: unknown vault');
    expect_err(s.safe.rotate_root(vault_id, ps, root, 1, EXPIRY, rot.span()), 'Vault: h out of range');
    expect_err(s.safe.rotate_root(vault_id, ps, root, 21, EXPIRY, rot.span()), 'Vault: h out of range');
    expect_err(s.safe.rotate_root(vault_id, ps, 0, h, EXPIRY, rot.span()), 'Vault: root is zero');
    // any change to the new tree breaks the signature
    expect_err(s.safe.rotate_root(vault_id, ps + 1, root, h, EXPIRY, rot.span()), 'Vault: invalid signature');
    expect_err(s.safe.rotate_root(vault_id, ps, root + 1, h, EXPIRY, rot.span()), 'Vault: invalid signature');
    expect_err(s.safe.rotate_root(vault_id, ps, root, h + 1, EXPIRY, rot.span()), 'Vault: invalid signature');
    // a stranger cannot rotate
    let forged = sign_rotate(@new_tree, 0, v, vault_id, @new_tree, 0);
    expect_err(s.safe.rotate_root(vault_id, ps, root, h, EXPIRY, forged.span()), 'Vault: invalid signature');
    // wrong nonce
    let early = sign_rotate(@tree, 0, v, vault_id, @new_tree, 1);
    expect_err(s.safe.rotate_root(vault_id, ps, root, h, EXPIRY, early.span()), 'Vault: invalid signature');
    expect_err(s.safe.rotate_root(vault_id, ps, root, h, EXPIRY, [].span()), 'Vault: malformed signature');
    // a withdraw signature is not a rotation signature
    let w = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 100, 0);
    expect_err(s.safe.rotate_root(vault_id, ps, root, h, EXPIRY, w.span()), 'Vault: invalid signature');
    assert_eq!(s.vault.get_vault(vault_id).root, tree.root);
}

#[test]
#[feature("safe_dispatcher")]
fn rotate_root_never_reinstalls_a_used_tree() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    // rotating to the current tree would rewind its leaf counter
    let same = sign_rotate(@tree, 0, v, vault_id, @tree, 0);
    expect_err(
        s.safe.rotate_root(vault_id, tree.pub_seed, tree.root, tree.h, EXPIRY, same.span()),
        'Vault: tree already used',
    );
    // A -> B, then B -> A is refused, B -> C is fine
    let b = tree_b();
    let c = tree_c();
    let to_b = sign_rotate(@tree, 0, v, vault_id, @b, 0);
    s.vault.rotate_root(vault_id, b.pub_seed, b.root, b.h, EXPIRY, to_b.span());
    let back = sign_rotate(@b, 0, v, vault_id, @tree, 1);
    expect_err(
        s.safe.rotate_root(vault_id, tree.pub_seed, tree.root, tree.h, EXPIRY, back.span()),
        'Vault: tree already used',
    );
    let to_c = sign_rotate(@b, 1, v, vault_id, @c, 1);
    s.vault.rotate_root(vault_id, c.pub_seed, c.root, c.h, EXPIRY, to_c.span());
    assert_eq!(s.vault.get_vault(vault_id).root, c.root);
    assert_eq!(s.vault.get_vault(vault_id).nonce, 2);
}

#[test]
fn rotation_is_not_blocked_by_someone_opening_the_new_tree_first() {
    // The new tree is public once a rotation is in the mempool. A third party
    // opening a vault for it must not stop the rotation.
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let b = tree_b();
    start_cheat_caller_address(v, BOB());
    let squatted = s.vault.open_vault(b.pub_seed, b.root, b.h);
    stop_cheat_caller_address(v);
    assert!(squatted != vault_id);
    let rot = sign_rotate(@tree, 0, v, vault_id, @b, 0);
    s.vault.rotate_root(vault_id, b.pub_seed, b.root, b.h, EXPIRY, rot.span());
    assert_eq!(s.vault.get_vault(vault_id).root, b.root);
    // Signatures stay bound to their own vault id.
    let sig = sign_withdraw(@b, 0, v, vault_id, s.token, BOB(), 100, 1);
    s.vault.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, sig.span());
    assert_eq!(s.vault.get_vault(squatted).next_leaf, 0);
}

// ---------------------------------------------------------------------------
// owner powers: pause and caps, nothing else
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn pause_blocks_open_and_deposit_but_never_withdraw_or_rotate() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let mut spy = spy_events();
    start_cheat_caller_address(v, OWNER());
    s.vault.pause();
    stop_cheat_caller_address(v);
    assert!(s.vault.is_paused());
    spy
        .assert_emitted(
            @array![(v, QuantumVault::Event::Paused(QuantumVault::Paused { by: OWNER() }))],
        );

    expect_err(s.safe.open_vault(1, 2, 2), 'Vault: paused');
    expect_err(s.safe.deposit(vault_id, s.token, 1), 'Vault: paused');

    // withdraw works while paused
    let sig = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 400, 0);
    s.vault.withdraw(vault_id, s.token, BOB(), 400, EXPIRY, sig.span());
    assert_eq!(balance(s.token, BOB()), 400);
    // rotate works while paused
    let b = tree_b();
    let rot = sign_rotate(@tree, 1, v, vault_id, @b, 1);
    s.vault.rotate_root(vault_id, b.pub_seed, b.root, b.h, EXPIRY, rot.span());
    // and the new tree withdraws while paused
    let sig = sign_withdraw(@b, 0, v, vault_id, s.token, BOB(), 600, 2);
    s.vault.withdraw(vault_id, s.token, BOB(), 600, EXPIRY, sig.span());
    assert_eq!(balance(s.token, BOB()), 1000);

    start_cheat_caller_address(v, OWNER());
    s.vault.unpause();
    stop_cheat_caller_address(v);
    assert!(!s.vault.is_paused());
    spy
        .assert_emitted(
            @array![(v, QuantumVault::Event::Unpaused(QuantumVault::Unpaused { by: OWNER() }))],
        );
    fund_and_deposit(s.vault, s.token, vault_id, ALICE(), 5);
}

#[test]
#[feature("safe_dispatcher")]
fn only_owner_can_pause_and_set_caps() {
    let s = setup();
    let v = s.vault.contract_address;
    start_cheat_caller_address(v, ALICE());
    expect_err(s.safe.pause(), 'Vault: caller is not owner');
    expect_err(s.safe.unpause(), 'Vault: caller is not owner');
    expect_err(s.safe.set_caps(s.token, 1, 1), 'Vault: caller is not owner');

    start_cheat_caller_address(v, OWNER());
    expect_err(s.safe.unpause(), 'Vault: not paused');
    s.vault.pause();
    expect_err(s.safe.pause(), 'Vault: paused');
    expect_err(s.safe.set_caps(addr('other token'), 1, 1), 'Vault: token not allowed');
    s.vault.unpause();
    // Ownership cannot move: see tests/test_admin.cairo.
    assert_eq!(s.vault.owner(), OWNER());
}

#[test]
#[feature("safe_dispatcher")]
fn caps_only_affect_future_deposits() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let mut spy = spy_events();
    // lower both caps far below what is already deposited
    start_cheat_caller_address(v, OWNER());
    s.vault.set_caps(s.token, 10, 20);
    stop_cheat_caller_address(v);
    spy
        .assert_emitted(
            @array![
                (
                    v,
                    QuantumVault::Event::CapChanged(
                        QuantumVault::CapChanged { token: s.token, vault_cap: 10, global_cap: 20 },
                    ),
                ),
            ],
        );
    let info = s.vault.get_token_info(s.token);
    assert_eq!(info.vault_cap, 10);
    assert_eq!(info.global_cap, 20);
    // balances are untouched
    assert_eq!(s.vault.balance_of(vault_id, s.token), 1000);
    assert_eq!(info.total_deposited, 1000);
    // new deposits are blocked
    expect_err(s.safe.deposit(vault_id, s.token, 1), 'Vault: vault cap exceeded');
    // the full balance can still leave
    let sig = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 1000, 0);
    s.vault.withdraw(vault_id, s.token, BOB(), 1000, EXPIRY, sig.span());
    assert_eq!(balance(s.token, BOB()), 1000);
    // cap of zero switches deposits off, raising it switches them back on
    start_cheat_caller_address(v, OWNER());
    s.vault.set_caps(s.token, 0, 0);
    stop_cheat_caller_address(v);
    expect_err(s.safe.deposit(vault_id, s.token, 1), 'Vault: vault cap exceeded');
    start_cheat_caller_address(v, OWNER());
    s.vault.set_caps(s.token, 5000, 9000);
    stop_cheat_caller_address(v);
    fund_and_deposit(s.vault, s.token, vault_id, ALICE(), 5000);
    assert_eq!(s.vault.balance_of(vault_id, s.token), 5000);
}

#[test]
#[feature("safe_dispatcher")]
fn amounts_above_u128_are_rejected() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let max: u256 = 0xffffffffffffffffffffffffffffffff;
    let too_big: u256 = max + 1;
    // caps
    start_cheat_caller_address(v, OWNER());
    expect_err(s.safe.set_caps(s.token, too_big, too_big), 'Vault: amount above 2^128');
    expect_err(s.safe.set_caps(s.token, 1, too_big), 'Vault: amount above 2^128');
    s.vault.set_caps(s.token, max, max);
    stop_cheat_caller_address(v);
    assert_eq!(s.vault.get_token_info(s.token).vault_cap, max);
    let class = declare("QuantumVault").unwrap().contract_class();
    expect_err(
        class
            .deploy(
                @vault_calldata(
                    OWNER(),
                    array![TokenConfig { token: s.token, vault_cap: too_big, global_cap: 1 }],
                ),
            ),
        'Vault: amount above 2^128',
    );
    // With the largest caps a deposit that would pass 2^128 - 1 stops at the
    // cap check, before any token moves.
    start_cheat_caller_address(v, ALICE());
    expect_err(s.safe.deposit(vault_id, s.token, max), 'Vault: vault cap exceeded');
    expect_err(s.safe.deposit(vault_id, s.token, too_big), 'Vault: vault cap exceeded');
    stop_cheat_caller_address(v);
    // a withdraw above the balance never reaches the conversion
    let sig = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), too_big, 0);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), too_big, EXPIRY, sig.span()),
        'Vault: insufficient balance',
    );
    assert_eq!(s.vault.balance_of(vault_id, s.token), 1000);
}

fn has_entry_point(target: ContractAddress, selector: felt252) -> bool {
    match call_contract_syscall(target, selector, [].span()) {
        Ok(_) => true,
        Err(data) => {
            let mut missing = false;
            for item in data.span() {
                if *item == 'ENTRYPOINT_NOT_FOUND' {
                    missing = true;
                }
            }
            !missing
        },
    }
}

#[test]
#[feature("safe_dispatcher")]
fn owner_has_no_way_to_move_freeze_or_redirect_funds() {
    let (s, _tree, vault_id) = funded();
    let v = s.vault.contract_address;
    start_cheat_caller_address(v, OWNER());

    // The class has none of the usual admin escape hatches.
    let absent: Array<felt252> = array![
        selector!("upgrade"), selector!("replace_class"), selector!("set_implementation"),
        selector!("sweep"), selector!("rescue"), selector!("rescue_tokens"),
        selector!("emergency_withdraw"), selector!("admin_withdraw"), selector!("owner_withdraw"),
        selector!("recover"), selector!("migrate"), selector!("set_root"),
        selector!("force_rotate"), selector!("set_vault"), selector!("freeze"),
        selector!("freeze_vault"), selector!("block_vault"), selector!("blacklist"),
        selector!("set_balance"), selector!("add_token"), selector!("remove_token"),
        selector!("set_token_allowed"), selector!("pause_withdrawals"), selector!("set_fee"),
        selector!("transfer"), selector!("transfer_from"), selector!("approve"),
        selector!("initialize"), selector!("renounce_ownership"), selector!("transfer_ownership"),
        selector!("transferOwnership"), selector!("renounceOwnership"), selector!("set_owner"),
    ];
    for selector in absent {
        assert!(!has_entry_point(v, selector), "unexpected entry point");
    }
    // A selector that does exist is reported as existing, so the check has teeth.
    assert!(has_entry_point(v, selector!("pause")));

    // The entry points that do move funds or keys demand a tree signature
    // from everyone, the owner included.
    expect_err(
        s.safe.withdraw(vault_id, s.token, OWNER(), 1000, EXPIRY, [].span()), 'Vault: malformed signature',
    );
    expect_err(s.safe.rotate_root(vault_id, 1, 2, 2, EXPIRY, [].span()), 'Vault: malformed signature');
    // The owner cannot approve itself on the token either: only the vault
    // contract can, and it never calls approve.
    assert_eq!(IERC20Dispatcher { contract_address: s.token }.allowance(v, OWNER()), 0);
    assert_eq!(s.vault.balance_of(vault_id, s.token), 1000);
}

// ---------------------------------------------------------------------------
// hostile tokens
// ---------------------------------------------------------------------------

fn evil_setup() -> (IQuantumVaultDispatcher, IQuantumVaultSafeDispatcher, IEvilTokenDispatcher) {
    snforge_std::start_cheat_chain_id_global(CHAIN_ID);
    let (evil, _) = declare("EvilToken").unwrap().contract_class().deploy(@array![]).unwrap();
    let class = declare("QuantumVault").unwrap().contract_class();
    let calldata = vault_calldata(
        OWNER(), array![TokenConfig { token: evil, vault_cap: VAULT_CAP, global_cap: GLOBAL_CAP }],
    );
    let (address, _) = class.deploy(@calldata).unwrap();
    let token = IEvilTokenDispatcher { contract_address: evil };
    // The tests below deposit from the test contract itself.
    token.mint(starknet::get_contract_address(), 1_000);
    (
        IQuantumVaultDispatcher { contract_address: address },
        IQuantumVaultSafeDispatcher { contract_address: address },
        token,
    )
}

#[test]
#[feature("safe_dispatcher")]
fn reentrancy_from_deposit_is_blocked() {
    let (vault, safe, evil) = evil_setup();
    let tree = tree_a();
    let vault_id = open(vault, @tree);
    let token = evil.contract_address;
    // well behaved at first
    vault.deposit(vault_id, token, 10);
    // transfer_from now calls deposit again
    evil.set_attack(attack::REENTER_DEPOSIT, vault.contract_address, vault_id);
    expect_err(safe.deposit(vault_id, token, 10), 'ReentrancyGuard: reentrant call');
    // transfer_from now calls withdraw
    evil.set_attack(attack::REENTER_WITHDRAW, vault.contract_address, vault_id);
    expect_err(safe.deposit(vault_id, token, 10), 'ReentrancyGuard: reentrant call');
    assert_eq!(vault.balance_of(vault_id, token), 10);
}

#[test]
#[feature("safe_dispatcher")]
fn reentrancy_from_withdraw_is_blocked() {
    let (vault, safe, evil) = evil_setup();
    let tree = tree_a();
    let vault_id = open(vault, @tree);
    let token = evil.contract_address;
    let v = vault.contract_address;
    vault.deposit(vault_id, token, 100);
    let sig = sign_withdraw(@tree, 0, v, vault_id, token, BOB(), 10, 0);

    // transfer calls withdraw again
    evil.set_attack(attack::REENTER_WITHDRAW, v, vault_id);
    expect_err(
        safe.withdraw(vault_id, token, BOB(), 10, EXPIRY, sig.span()), 'ReentrancyGuard: reentrant call',
    );
    // transfer calls deposit
    evil.set_attack(attack::REENTER_DEPOSIT, v, vault_id);
    expect_err(
        safe.withdraw(vault_id, token, BOB(), 10, EXPIRY, sig.span()), 'ReentrancyGuard: reentrant call',
    );
    // The failed attempts changed nothing: the same signature still works
    // once the token behaves.
    assert_eq!(vault.get_vault(vault_id).next_leaf, 0);
    evil.set_attack(attack::NONE, v, vault_id);
    vault.withdraw(vault_id, token, BOB(), 10, EXPIRY, sig.span());
    assert_eq!(vault.balance_of(vault_id, token), 90);
    assert_eq!(vault.get_vault(vault_id).next_leaf, 1);
}

#[test]
#[feature("safe_dispatcher")]
fn token_returning_false_reverts() {
    let (vault, safe, evil) = evil_setup();
    let tree = tree_a();
    let vault_id = open(vault, @tree);
    let token = evil.contract_address;
    let v = vault.contract_address;
    vault.deposit(vault_id, token, 100);
    evil.set_attack(attack::RETURN_FALSE, v, vault_id);
    expect_err(safe.deposit(vault_id, token, 1), 'Vault: transfer failed');
    let sig = sign_withdraw(@tree, 0, v, vault_id, token, BOB(), 10, 0);
    expect_err(safe.withdraw(vault_id, token, BOB(), 10, EXPIRY, sig.span()), 'Vault: transfer failed');
    assert_eq!(vault.balance_of(vault_id, token), 100);
    assert_eq!(vault.get_vault(vault_id).nonce, 0);
}

// ---------------------------------------------------------------------------
// fuzz
// ---------------------------------------------------------------------------

#[test]
#[fuzzer(runs: 48)]
fn fuzz_deposit_then_withdraw(deposit: u64, take: u64, recipient_seed: u128, leaf_seed: u8) {
    let s = setup();
    let tree = tree_a();
    let vault_id = open(s.vault, @tree);
    let v = s.vault.contract_address;
    let deposit: u256 = (deposit % 1_000_000).into() + 1;
    let take: u256 = (take.into() % deposit) + 1;
    let recipient = addr(recipient_seed.into() + 0x1000);
    let leaf: u32 = (leaf_seed % 3).into();
    fund_and_deposit(s.vault, s.token, vault_id, ALICE(), deposit);

    let sig = sign_withdraw(@tree, leaf, v, vault_id, s.token, recipient, take, 0);
    start_cheat_caller_address(v, RELAYER());
    s.vault.withdraw(vault_id, s.token, recipient, take, EXPIRY, sig.span());
    stop_cheat_caller_address(v);

    assert_eq!(balance(s.token, recipient), take);
    assert_eq!(s.vault.balance_of(vault_id, s.token), deposit - take);
    assert_eq!(s.vault.get_token_info(s.token).total_deposited, deposit - take);
    assert_eq!(balance(s.token, v), deposit - take);
    let info = s.vault.get_vault(vault_id);
    assert_eq!(info.next_leaf, leaf + 1);
    assert_eq!(info.nonce, 1);
}

#[test]
#[fuzzer(runs: 48)]
#[feature("safe_dispatcher")]
fn fuzz_tampered_withdraw_signature_reverts(index_seed: u16, delta: felt252, leaf_seed: u8) {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let leaf: u32 = (leaf_seed % 3).into();
    let sig = sign_withdraw(@tree, leaf, v, vault_id, s.token, BOB(), 100, 0);
    let index: u32 = (index_seed % 68).into();
    let delta = if delta == 0 {
        1
    } else {
        delta
    };
    let bad = signer::tamper(sig.span(), index, delta);
    assert!(s.safe.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, bad.span()).is_err());
    assert_eq!(s.vault.balance_of(vault_id, s.token), 1000);
    assert_eq!(s.vault.get_vault(vault_id).nonce, 0);
    assert_eq!(balance(s.token, BOB()), 0);
}

#[test]
#[fuzzer(runs: 48)]
#[feature("safe_dispatcher")]
fn fuzz_wrong_recipient_or_amount_reverts(recipient_seed: u128, amount: u64) {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let sig = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 100, 0);
    let recipient = addr(recipient_seed.into() + 0x1000);
    let amount: u256 = (amount % 1000).into() + 1;
    if recipient != BOB() || amount != 100 {
        assert!(s.safe.withdraw(vault_id, s.token, recipient, amount, EXPIRY, sig.span()).is_err());
        assert_eq!(s.vault.balance_of(vault_id, s.token), 1000);
    }
}

// ---------------------------------------------------------------------------
// views agree with the Rust message hashes
// ---------------------------------------------------------------------------

#[test]
fn hash_views_match_rust_vectors() {
    snforge_std::start_cheat_chain_id_global(CHAIN_ID);
    let class = declare("QuantumVault").unwrap().contract_class();
    let calldata = vault_calldata(
        OWNER(), array![TokenConfig { token: addr('token'), vault_cap: 1, global_cap: 1 }],
    );
    let (address, _) = class.deploy_at(@calldata, addr('vault_address')).unwrap();
    let vault = IQuantumVaultDispatcher { contract_address: address };
    let amount = u256 {
        low: 0x0123456789abcdef0123456789abcdef, high: 0x0fedcba9876543210fedcba987654321,
    };
    assert_eq!(
        vault
            .get_withdraw_hash(
                'vault_id', addr('token'), addr('recipient'), amount, 7, basic::MSG_EXPIRY,
            ),
        basic::WITHDRAW_HASH,
    );
    assert_eq!(
        vault.get_rotate_hash('vault_id', 'new_pub_seed', 'new_root', 10, 7, basic::MSG_EXPIRY),
        basic::ROTATE_HASH,
    );
}
