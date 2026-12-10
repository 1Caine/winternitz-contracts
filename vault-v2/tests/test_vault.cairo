//! Everything the v1 tests covered for open, deposit, withdraw and rotate,
//! carried over and run against v2: signature safety, replay, expiry, leaf
//! reuse, the reserved last leaf, caps and the pause rules.

use snforge_std::{
    EventSpyAssertionsTrait, spy_events, start_cheat_caller_address, start_cheat_chain_id_global,
    stop_cheat_caller_address,
};
use winternitz::wots;
use winternitz_vault_v2::interfaces::{
    IQuantumVaultV2DispatcherTrait, IQuantumVaultV2SafeDispatcherTrait, TokenKind,
};
use winternitz_vault_v2::vault::QuantumVaultV2;
use crate::signer;
use crate::signer::Tree;
use crate::utils::{
    ALICE, BOB, CAROL, CHAIN_ID, EXPIRY, GLOBAL_CAP, OTHER_CHAIN_ID, OWNER, RELAYER, Setup, T0,
    VAULT_CAP, addr, assert_ledger, balance, deploy_mock_token, deploy_mock_v1, deploy_v2,
    expect_err, fund_and_deposit, open, plain, safe, set_time, setup, sign_rotate, sign_rotate_full,
    sign_withdraw, sign_withdraw_full, tree_a, tree_b, tree_c, tree_h4, v2_calldata,
    withdraw_as_relayer, zero,
};
use snforge_std::{ContractClassTrait, DeclareResultTrait, declare};

/// A vault for `tree_a` holding 100,000 of `token`.
fn funded() -> (Setup, Tree, felt252) {
    let s = setup();
    let tree = tree_a();
    let id = open(s.vault, @tree);
    fund_and_deposit(s.vault, s.token, id, ALICE(), 100_000);
    (s, tree, id)
}

// ---------------------------------------------------------------------------
// construction
// ---------------------------------------------------------------------------

#[test]
fn constructor_sets_allowlist_kinds_caps_fees_and_owner() {
    let s = setup();
    assert_eq!(s.vault.owner(), OWNER());
    assert_eq!(s.vault.pending_owner(), zero());
    assert!(!s.vault.is_paused());
    assert_eq!(s.vault.get_tokens(), array![s.token, s.token2, s.xtoken]);
    let info = s.vault.get_token_info(s.token);
    assert!(info.allowed);
    assert_eq!(info.kind, TokenKind::Plain);
    assert_eq!((info.vault_cap, info.global_cap), (VAULT_CAP, GLOBAL_CAP));
    assert_eq!((info.total_deposited, info.fees_accrued, info.rate, info.rate_at), (0, 0, 0, 0));
    assert!(!info.early_only);
    let x = s.vault.get_token_info(s.xtoken);
    assert_eq!(x.kind, TokenKind::Yield4626);
    // The first stored rate is the live one, read in the constructor.
    assert_eq!((x.rate, x.rate_at), (1_000_000_000_000_000_000, T0));
    assert!(!s.vault.get_token_info(addr('other')).allowed);

    let fees = s.vault.get_fees();
    assert_eq!((fees.withdraw_fee_bps, fees.yield_fee_bps), (25, 1000));
    assert_eq!(fees.min_stake_age, 7 * 86_400);
    assert_eq!((fees.tier1_ppm, fees.tier2_ppm), (100, 1000));
    assert_eq!(s.vault.get_pending_fees(), (fees, 0));
    assert_eq!(s.vault.get_fee_wallets(), (zero(), zero(), 3000));
    let wots = s.vault.get_wots();
    assert_eq!(wots.token, zero());
    assert_eq!((wots.supply, wots.tier1_amount, wots.tier2_amount, wots.total_staked), (0, 0, 0, 0));
}

#[test]
fn constructor_rejects_bad_input() {
    start_cheat_chain_id_global(CHAIN_ID);
    let token = deploy_mock_token();
    let v1 = deploy_mock_v1();
    let class = declare("QuantumVaultV2").unwrap().contract_class();
    // Zero owner, no tokens, a zero token, the same token twice.
    assert!(class.deploy(@v2_calldata(zero(), v1, array![plain(token)])).is_err());
    assert!(class.deploy(@v2_calldata(OWNER(), v1, array![])).is_err());
    assert!(class.deploy(@v2_calldata(OWNER(), v1, array![plain(zero())])).is_err());
    assert!(class.deploy(@v2_calldata(OWNER(), v1, array![plain(token), plain(token)])).is_err());
    // A cap above 2^128 - 1.
    let mut big = plain(token);
    big.vault_cap = 0x100000000000000000000000000000000;
    assert!(class.deploy(@v2_calldata(OWNER(), v1, array![big])).is_err());
    // A yield token that has no rate view.
    let mut not_a_share = plain(token);
    not_a_share.kind = TokenKind::Yield4626;
    assert!(class.deploy(@v2_calldata(OWNER(), v1, array![not_a_share])).is_err());
    // The good case deploys.
    assert!(class.deploy(@v2_calldata(OWNER(), v1, array![plain(token)])).is_ok());
}

// ---------------------------------------------------------------------------
// open
// ---------------------------------------------------------------------------

#[test]
fn open_vault_uses_key_id_and_emits() {
    let s = setup();
    let t = tree_a();
    let mut spy = spy_events();
    start_cheat_caller_address(s.vault.contract_address, ALICE());
    let id = s.vault.open_vault(t.pub_seed, t.root, t.h);
    stop_cheat_caller_address(s.vault.contract_address);
    assert_eq!(id, wots::key_id(t.pub_seed, t.root, t.h));
    let info = s.vault.get_vault(id);
    assert!(info.exists);
    assert_eq!((info.pub_seed, info.root, info.h), (t.pub_seed, t.root, 2));
    assert_eq!((info.next_leaf, info.nonce, info.leaves_left, info.withdrawals_left), (0, 0, 4, 3));
    assert!(!s.vault.is_low(id));
    spy
        .assert_emitted(
            @array![
                (
                    s.vault.contract_address,
                    QuantumVaultV2::Event::VaultOpened(
                        QuantumVaultV2::VaultOpened {
                            vault_id: id, pub_seed: t.pub_seed, root: t.root, h: 2, opener: ALICE(),
                        },
                    ),
                ),
            ],
        );
}

#[test]
#[feature("safe_dispatcher")]
fn open_vault_rejects_reopening_and_bad_parameters() {
    let s = setup();
    let t = tree_a();
    open(s.vault, @t);
    expect_err(s.safe.open_vault(t.pub_seed, t.root, t.h), 'Vault: already exists');
    expect_err(s.safe.open_vault(t.pub_seed, 0, 2), 'Vault: root is zero');
    expect_err(s.safe.open_vault(t.pub_seed, t.root, 1), 'Vault: h out of range');
    expect_err(s.safe.open_vault(t.pub_seed, t.root, 0), 'Vault: h out of range');
    expect_err(s.safe.open_vault(t.pub_seed, t.root, 21), 'Vault: h out of range');
    // The same seed and root under another height is another vault.
    assert!(s.vault.open_vault(t.pub_seed, t.root, 3) != wots::key_id(t.pub_seed, t.root, 2));
}

#[test]
fn unknown_vault_reads_as_empty() {
    let s = setup();
    let info = s.vault.get_vault(123);
    assert!(!info.exists);
    assert_eq!((info.h, info.leaves_left, info.withdrawals_left), (0, 0, 0));
    assert_eq!(s.vault.balance_of(123, s.token), 0);
    assert_eq!(s.vault.basis_of(123, s.xtoken), 0);
    assert!(!s.vault.is_low(123));
}

// ---------------------------------------------------------------------------
// deposit
// ---------------------------------------------------------------------------

#[test]
fn deposit_moves_tokens_and_emits() {
    let s = setup();
    let id = open(s.vault, @tree_a());
    let mut spy = spy_events();
    fund_and_deposit(s.vault, s.token, id, ALICE(), 1000);
    fund_and_deposit(s.vault, s.token, id, BOB(), 500);
    assert_eq!(s.vault.balance_of(id, s.token), 1500);
    assert_eq!(s.vault.get_token_info(s.token).total_deposited, 1500);
    assert_eq!(balance(s.token, s.vault.contract_address), 1500);
    assert_eq!(balance(s.token, ALICE()), 0);
    // A plain token keeps no basis and no fee appears on the way in.
    assert_eq!(s.vault.basis_of(id, s.token), 0);
    assert_eq!(s.vault.get_token_info(s.token).fees_accrued, 0);
    spy
        .assert_emitted(
            @array![
                (
                    s.vault.contract_address,
                    QuantumVaultV2::Event::Deposited(
                        QuantumVaultV2::Deposited {
                            vault_id: id, token: s.token, from: BOB(), amount: 500, balance: 1500,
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
    let id = open(s.vault, @tree_a());
    expect_err(s.safe.deposit(id, addr('other token'), 1), 'Vault: token not allowed');
    expect_err(s.safe.deposit(123, s.token, 1), 'Vault: unknown vault');
    expect_err(s.safe.deposit(id, s.token, 0), 'Vault: amount is zero');
}

#[test]
#[feature("safe_dispatcher")]
fn deposit_respects_vault_cap_and_global_cap_exactly() {
    let s = setup();
    let v = s.vault.contract_address;
    let a = open(s.vault, @tree_a());
    let b = open(s.vault, @tree_b());
    start_cheat_caller_address(v, OWNER());
    s.vault.set_caps(s.token, 1000, 1500);
    stop_cheat_caller_address(v);

    fund_and_deposit(s.vault, s.token, a, ALICE(), 999);
    start_cheat_caller_address(v, ALICE());
    expect_err(s.safe.deposit(a, s.token, 2), 'Vault: vault cap exceeded');
    stop_cheat_caller_address(v);
    fund_and_deposit(s.vault, s.token, a, ALICE(), 1);
    // The second vault runs into the global cap: 1000 + 500 is the limit.
    fund_and_deposit(s.vault, s.token, b, ALICE(), 499);
    start_cheat_caller_address(v, ALICE());
    expect_err(s.safe.deposit(b, s.token, 2), 'Vault: global cap exceeded');
    // The largest amounts overflow nothing.
    let max: u256 = core::num::traits::Bounded::MAX;
    expect_err(s.safe.deposit(b, s.token, max), 'Vault: vault cap exceeded');
    expect_err(
        s.safe.deposit(b, s.token, 0x100000000000000000000000000000000), 'Vault: vault cap exceeded',
    );
    stop_cheat_caller_address(v);
    fund_and_deposit(s.vault, s.token, b, ALICE(), 1);
    assert_eq!(s.vault.get_token_info(s.token).total_deposited, 1500);
    // The other token has its own caps.
    fund_and_deposit(s.vault, s.token2, b, ALICE(), 5000);
}

#[test]
#[feature("safe_dispatcher")]
fn caps_only_affect_future_deposits_and_never_a_withdrawal() {
    let (s, tree, id) = funded();
    let v = s.vault.contract_address;
    start_cheat_caller_address(v, OWNER());
    s.vault.set_caps(s.token, 0, 0);
    expect_err(s.safe.set_caps(addr('other'), 1, 1), 'Vault: token not allowed');
    expect_err(
        s.safe.set_caps(s.token, 0x100000000000000000000000000000000, 1), 'Vault: amount above 2^128',
    );
    stop_cheat_caller_address(v);
    assert_eq!(s.vault.balance_of(id, s.token), 100_000);
    start_cheat_caller_address(v, ALICE());
    expect_err(s.safe.deposit(id, s.token, 1), 'Vault: vault cap exceeded');
    stop_cheat_caller_address(v);
    // Everything still comes out: 100,000 less 0.25%.
    withdraw_as_relayer(s.vault, @tree, id, s.token, BOB(), 100_000, 99_750, zero());
    assert_eq!(balance(s.token, BOB()), 99_750);
    assert_eq!(s.vault.balance_of(id, s.token), 0);
}

// ---------------------------------------------------------------------------
// withdraw
// ---------------------------------------------------------------------------

#[test]
fn withdraw_by_relayer_pays_recipient_keeps_the_fee_and_emits() {
    let (s, tree, id) = funded();
    let v = s.vault.contract_address;
    let sig = sign_withdraw(@tree, 0, v, id, s.token, BOB(), 40_000, 39_900, 0);
    // The contract's own view gives the hash that was signed.
    assert_eq!(
        s.vault.get_withdraw_hash(id, s.token, BOB(), 40_000, 39_900, 0, EXPIRY),
        winternitz_vault_v2::hashes::vault_withdraw_hash(
            CHAIN_ID, v, id, s.token, BOB(), 40_000, 39_900, 0, EXPIRY,
        ),
    );
    let quote = s.vault.quote_withdraw(id, s.token, 40_000, zero());
    assert_eq!((quote.fee_withdraw, quote.fee_yield, quote.received), (100, 0, 39_900));

    let mut spy = spy_events();
    // Someone who is neither depositor nor recipient submits it.
    start_cheat_caller_address(v, RELAYER());
    s.vault.withdraw(id, s.token, BOB(), 40_000, 39_900, EXPIRY, zero(), sig.span());
    stop_cheat_caller_address(v);

    // 0.25% of 40,000 is 100. It stays in the contract, in the fee ledger.
    assert_eq!(balance(s.token, BOB()), 39_900);
    assert_eq!(balance(s.token, RELAYER()), 0);
    assert_eq!(balance(s.token, v), 60_100);
    assert_eq!(s.vault.balance_of(id, s.token), 60_000);
    let token = s.vault.get_token_info(s.token);
    assert_eq!((token.total_deposited, token.fees_accrued), (60_000, 100));
    assert_ledger(s.vault, s.token);
    let info = s.vault.get_vault(id);
    assert_eq!((info.next_leaf, info.nonce, info.leaves_left, info.withdrawals_left), (1, 1, 3, 2));
    spy
        .assert_emitted(
            @array![
                (
                    v,
                    QuantumVaultV2::Event::Withdrawn(
                        QuantumVaultV2::Withdrawn {
                            vault_id: id,
                            token: s.token,
                            recipient: BOB(),
                            amount: 40_000,
                            leaf: 0,
                            nonce: 0,
                            expiry: EXPIRY,
                            relayer: RELAYER(),
                            received: 39_900,
                            fee_withdraw: 100,
                            fee_yield: 0,
                            staker: zero(),
                            discount_bps: 0,
                        },
                    ),
                ),
            ],
        );
}

#[test]
#[feature("safe_dispatcher")]
fn withdraw_replay_fails() {
    let (s, tree, id) = funded();
    let v = s.vault.contract_address;
    let sig = sign_withdraw(@tree, 0, v, id, s.token, BOB(), 1000, 0, 0);
    s.vault.withdraw(id, s.token, BOB(), 1000, 0, EXPIRY, zero(), sig.span());
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 1000, 0, EXPIRY, zero(), sig.span()),
        'Vault: leaf already used',
    );
    // The same message under a fresh leaf is also dead: the nonce moved on.
    let again = sign_withdraw(@tree, 1, v, id, s.token, BOB(), 1000, 0, 0);
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 1000, 0, EXPIRY, zero(), again.span()),
        'Vault: invalid signature',
    );
    assert_eq!(balance(s.token, BOB()), 998);
}

/// Every field of the message is bound: change any argument the relayer
/// controls and the signature no longer verifies.
#[test]
#[feature("safe_dispatcher")]
fn withdraw_binds_every_signed_field() {
    let (s, tree, id) = funded();
    let v = s.vault.contract_address;
    fund_and_deposit(s.vault, s.token2, id, ALICE(), 100_000);
    let other = open(s.vault, @tree_b());
    fund_and_deposit(s.vault, s.token, other, ALICE(), 100_000);
    let sig = sign_withdraw(@tree, 0, v, id, s.token, BOB(), 1000, 990, 0);
    let bad = 'Vault: invalid signature';
    let z = zero();
    // recipient, amount, token
    expect_err(s.safe.withdraw(id, s.token, CAROL(), 1000, 990, EXPIRY, z, sig.span()), bad);
    expect_err(s.safe.withdraw(id, s.token, BOB(), 1001, 990, EXPIRY, z, sig.span()), bad);
    expect_err(s.safe.withdraw(id, s.token, BOB(), 999, 990, EXPIRY, z, sig.span()), bad);
    expect_err(s.safe.withdraw(id, s.token2, BOB(), 1000, 990, EXPIRY, z, sig.span()), bad);
    // min_received, up and down
    expect_err(s.safe.withdraw(id, s.token, BOB(), 1000, 0, EXPIRY, z, sig.span()), bad);
    expect_err(s.safe.withdraw(id, s.token, BOB(), 1000, 989, EXPIRY, z, sig.span()), bad);
    expect_err(s.safe.withdraw(id, s.token, BOB(), 1000, 991, EXPIRY, z, sig.span()), bad);
    // amount and min_received swapped between the low and the high half
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 1000, 990 + 0x100000000000000000000000000000000, EXPIRY, z, sig.span()),
        bad,
    );
    // expiry
    expect_err(s.safe.withdraw(id, s.token, BOB(), 1000, 990, EXPIRY + 1, z, sig.span()), bad);
    expect_err(s.safe.withdraw(id, s.token, BOB(), 1000, 990, EXPIRY - 1, z, sig.span()), bad);
    // another vault with another key
    expect_err(s.safe.withdraw(other, s.token, BOB(), 1000, 990, EXPIRY, z, sig.span()), bad);
    // nonce: a signature for nonce 1 while the vault is at 0
    let early = sign_withdraw(@tree, 0, v, id, s.token, BOB(), 1000, 990, 1);
    expect_err(s.safe.withdraw(id, s.token, BOB(), 1000, 990, EXPIRY, z, early.span()), bad);
    // chain id and contract address
    let elsewhere = sign_withdraw_full(
        @tree, 0, OTHER_CHAIN_ID, v, id, s.token, BOB(), 1000, 990, 0, EXPIRY,
    );
    expect_err(s.safe.withdraw(id, s.token, BOB(), 1000, 990, EXPIRY, z, elsewhere.span()), bad);
    let other_contract = sign_withdraw(@tree, 0, addr('other vault'), id, s.token, BOB(), 1000, 990, 0);
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 1000, 990, EXPIRY, z, other_contract.span()), bad,
    );
    // Nothing moved, and the untouched signature still works. The one free
    // argument, `staker`, can be anything.
    assert_eq!(s.vault.get_vault(id).next_leaf, 0);
    s.vault.withdraw(id, s.token, BOB(), 1000, 990, EXPIRY, CAROL(), sig.span());
    assert_eq!(balance(s.token, BOB()), 998);
}

#[test]
#[feature("safe_dispatcher")]
fn a_message_for_one_v2_vault_contract_does_not_work_on_another() {
    let (s, tree, id) = funded();
    // A second v2 deployment with the same tree opened and funded.
    let twin = deploy_v2(s.v1.contract_address, array![plain(s.token)]);
    assert_eq!(open(twin, @tree), id);
    fund_and_deposit(twin, s.token, id, ALICE(), 100_000);
    let sig = sign_withdraw(@tree, 0, s.vault.contract_address, id, s.token, BOB(), 1000, 0, 0);
    expect_err(
        safe(twin).withdraw(id, s.token, BOB(), 1000, 0, EXPIRY, zero(), sig.span()),
        'Vault: invalid signature',
    );
    s.vault.withdraw(id, s.token, BOB(), 1000, 0, EXPIRY, zero(), sig.span());
}

#[test]
#[feature("safe_dispatcher")]
fn withdraw_leaf_reuse_fails_and_skip_ahead_works() {
    let (s, tree, id) = funded();
    let v = s.vault.contract_address;
    // Leaf 1 first: leaf 0 is then lost for good.
    let sig = sign_withdraw(@tree, 1, v, id, s.token, BOB(), 1000, 0, 0);
    s.vault.withdraw(id, s.token, BOB(), 1000, 0, EXPIRY, zero(), sig.span());
    assert_eq!(s.vault.get_vault(id).next_leaf, 2);
    let old = sign_withdraw(@tree, 0, v, id, s.token, BOB(), 1000, 0, 1);
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 1000, 0, EXPIRY, zero(), old.span()),
        'Vault: leaf already used',
    );
    let same = sign_withdraw(@tree, 1, v, id, s.token, BOB(), 1000, 0, 1);
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 1000, 0, EXPIRY, zero(), same.span()),
        'Vault: leaf already used',
    );
    let next = sign_withdraw(@tree, 2, v, id, s.token, BOB(), 1000, 0, 1);
    s.vault.withdraw(id, s.token, BOB(), 1000, 0, EXPIRY, zero(), next.span());
    assert_eq!(s.vault.get_vault(id).next_leaf, 3);
}

#[test]
#[feature("safe_dispatcher")]
fn withdraw_rejects_bad_input() {
    let (s, tree, id) = funded();
    let v = s.vault.contract_address;
    let z = zero();
    let sig = sign_withdraw(@tree, 0, v, id, s.token, BOB(), 1000, 0, 0);
    expect_err(
        s.safe.withdraw(123, s.token, BOB(), 1000, 0, EXPIRY, z, sig.span()), 'Vault: unknown vault',
    );
    expect_err(
        s.safe.withdraw(id, addr('other'), BOB(), 1000, 0, EXPIRY, z, sig.span()),
        'Vault: token not allowed',
    );
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 0, 0, EXPIRY, z, sig.span()), 'Vault: amount is zero',
    );
    expect_err(
        s.safe.withdraw(id, s.token, z, 1000, 0, EXPIRY, z, sig.span()), 'Vault: bad recipient',
    );
    expect_err(
        s.safe.withdraw(id, s.token, v, 1000, 0, EXPIRY, z, sig.span()), 'Vault: bad recipient',
    );
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 100_001, 0, EXPIRY, z, sig.span()),
        'Vault: insufficient balance',
    );
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 0x100000000000000000000000000000000, 0, EXPIRY, z, sig.span()),
        'Vault: insufficient balance',
    );
    // A token the vault does not hold.
    expect_err(
        s.safe.withdraw(id, s.token2, BOB(), 1, 0, EXPIRY, z, sig.span()),
        'Vault: insufficient balance',
    );
    // Malformed signatures: empty, one felt short, one felt long.
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 1000, 0, EXPIRY, z, [].span()),
        'Vault: malformed signature',
    );
    let short = sig.span().slice(0, sig.len() - 1);
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 1000, 0, EXPIRY, z, short), 'Vault: malformed signature',
    );
    let mut long = sig.clone();
    long.append(1);
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 1000, 0, EXPIRY, z, long.span()),
        'Vault: malformed signature',
    );
    // A leaf index beyond the tree, and one that is no u32.
    let beyond = signer::replace(sig.span(), 0, 4);
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 1000, 0, EXPIRY, z, beyond.span()),
        'Vault: leaf out of range',
    );
    let huge = signer::replace(sig.span(), 0, 0x100000000);
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 1000, 0, EXPIRY, z, huge.span()),
        'Vault: malformed signature',
    );
    // Every tampered felt of the signature body breaks it.
    for index in array![1_u32, 2, 33, 65, 66, 67] {
        let tampered = signer::tamper(sig.span(), index, 1);
        expect_err(
            s.safe.withdraw(id, s.token, BOB(), 1000, 0, EXPIRY, z, tampered.span()),
            'Vault: invalid signature',
        );
    }
    assert_eq!(s.vault.get_vault(id).next_leaf, 0);
}

#[test]
#[feature("safe_dispatcher")]
fn withdraw_with_a_stranger_key_fails() {
    let (s, _tree, id) = funded();
    let stranger = tree_b();
    let sig = sign_withdraw(@stranger, 0, s.vault.contract_address, id, s.token, BOB(), 1000, 0, 0);
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 1000, 0, EXPIRY, zero(), sig.span()),
        'Vault: invalid signature',
    );
}

#[test]
#[feature("safe_dispatcher")]
fn withdraw_expires_and_an_expired_message_does_not_burn_the_leaf() {
    let (s, tree, id) = funded();
    let v = s.vault.contract_address;
    let until = T0 + 600;
    let sig = sign_withdraw_full(@tree, 0, CHAIN_ID, v, id, s.token, BOB(), 1000, 0, 0, until);
    set_time(until + 1);
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 1000, 0, until, zero(), sig.span()),
        'Vault: signature expired',
    );
    // The relayer cannot stretch it.
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 1000, 0, until + 10, zero(), sig.span()),
        'Vault: invalid signature',
    );
    assert_eq!(s.vault.get_vault(id).next_leaf, 0);
    // At the last second it is still good.
    set_time(until);
    s.vault.withdraw(id, s.token, BOB(), 1000, 0, until, zero(), sig.span());
    assert_eq!(balance(s.token, BOB()), 998);
}

#[test]
#[feature("safe_dispatcher")]
fn last_leaf_is_reserved_for_rotation() {
    let (s, tree, id) = funded();
    let v = s.vault.contract_address;
    // A withdrawal signed with the last leaf is refused, at any point.
    let sig = sign_withdraw(@tree, 3, v, id, s.token, BOB(), 1000, 0, 0);
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 1000, 0, EXPIRY, zero(), sig.span()),
        'Vault: last leaf rotates only',
    );
    for _ in 0..3_u32 {
        withdraw_as_relayer(s.vault, @tree, id, s.token, BOB(), 1000, 0, zero());
    }
    let info = s.vault.get_vault(id);
    assert_eq!((info.next_leaf, info.leaves_left, info.withdrawals_left), (3, 1, 0));
    let sig = sign_withdraw(@tree, 3, v, id, s.token, BOB(), 1000, 0, 3);
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 1000, 0, EXPIRY, zero(), sig.span()),
        'Vault: last leaf rotates only',
    );
    // The last leaf rotates, and the new tree withdraws again.
    let next = tree_b();
    let sig = sign_rotate(@tree, 3, v, id, @next, 3);
    s.vault.rotate_root(id, next.pub_seed, next.root, next.h, EXPIRY, sig.span());
    withdraw_as_relayer(s.vault, @next, id, s.token, BOB(), 1000, 0, zero());
    assert_eq!(balance(s.token, BOB()), 4 * 998);
}

#[test]
fn key_tree_low_event_at_90_percent() {
    let s = setup();
    let tree = tree_h4();
    let id = open(s.vault, @tree);
    let v = s.vault.contract_address;
    fund_and_deposit(s.vault, s.token, id, ALICE(), 100_000);
    // 16 leaves: low from next_leaf = 15 on (15 * 10 >= 9 * 16).
    for _ in 0..14_u32 {
        withdraw_as_relayer(s.vault, @tree, id, s.token, BOB(), 10, 0, zero());
    }
    assert!(!s.vault.is_low(id));
    let mut spy = spy_events();
    withdraw_as_relayer(s.vault, @tree, id, s.token, BOB(), 10, 0, zero());
    assert!(s.vault.is_low(id));
    spy
        .assert_emitted(
            @array![
                (
                    v,
                    QuantumVaultV2::Event::KeyTreeLow(
                        QuantumVaultV2::KeyTreeLow { vault_id: id, next_leaf: 15, leaves_left: 1 },
                    ),
                ),
            ],
        );
}

// ---------------------------------------------------------------------------
// rotate
// ---------------------------------------------------------------------------

#[test]
fn rotate_root_installs_new_tree_and_keeps_vault_id_and_balances() {
    let (s, tree, id) = funded();
    let v = s.vault.contract_address;
    let next = tree_b();
    assert_eq!(
        s.vault.get_rotate_hash(id, next.pub_seed, next.root, next.h, 0, EXPIRY),
        winternitz_vault_v2::hashes::vault_rotate_hash(
            CHAIN_ID, v, id, next.pub_seed, next.root, next.h, 0, EXPIRY,
        ),
    );
    let sig = sign_rotate(@tree, 0, v, id, @next, 0);
    let mut spy = spy_events();
    s.vault.rotate_root(id, next.pub_seed, next.root, next.h, EXPIRY, sig.span());
    let info = s.vault.get_vault(id);
    assert_eq!((info.pub_seed, info.root, info.h), (next.pub_seed, next.root, 2));
    assert_eq!((info.next_leaf, info.nonce), (0, 1));
    assert_eq!(s.vault.balance_of(id, s.token), 100_000);
    spy
        .assert_emitted(
            @array![
                (
                    v,
                    QuantumVaultV2::Event::RootRotated(
                        QuantumVaultV2::RootRotated {
                            vault_id: id,
                            old_root: tree.root,
                            new_pub_seed: next.pub_seed,
                            new_root: next.root,
                            new_h: 2,
                            leaf: 0,
                            nonce: 0,
                            expiry: EXPIRY,
                        },
                    ),
                ),
            ],
        );
    // The new tree spends, the old one is dead.
    withdraw_as_relayer(s.vault, @next, id, s.token, BOB(), 1000, 0, zero());
    assert_eq!(balance(s.token, BOB()), 998);
}

#[test]
#[feature("safe_dispatcher")]
fn rotate_root_rejects_bad_input_replays_and_old_trees() {
    let (s, tree, id) = funded();
    let v = s.vault.contract_address;
    let next = tree_b();
    let third = tree_c();
    let sig = sign_rotate(@tree, 0, v, id, @next, 0);
    let bad = 'Vault: invalid signature';
    expect_err(
        s.safe.rotate_root(123, next.pub_seed, next.root, next.h, EXPIRY, sig.span()),
        'Vault: unknown vault',
    );
    expect_err(
        s.safe.rotate_root(id, next.pub_seed, 0, next.h, EXPIRY, sig.span()), 'Vault: root is zero',
    );
    expect_err(
        s.safe.rotate_root(id, next.pub_seed, next.root, 1, EXPIRY, sig.span()),
        'Vault: h out of range',
    );
    expect_err(
        s.safe.rotate_root(id, next.pub_seed, next.root, 21, EXPIRY, sig.span()),
        'Vault: h out of range',
    );
    // Each field of the message is bound.
    expect_err(s.safe.rotate_root(id, next.pub_seed, third.root, next.h, EXPIRY, sig.span()), bad);
    expect_err(s.safe.rotate_root(id, third.pub_seed, next.root, next.h, EXPIRY, sig.span()), bad);
    expect_err(s.safe.rotate_root(id, next.pub_seed, next.root, 3, EXPIRY, sig.span()), bad);
    expect_err(s.safe.rotate_root(id, next.pub_seed, next.root, next.h, EXPIRY - 1, sig.span()), bad);
    let elsewhere = sign_rotate_full(@tree, 0, OTHER_CHAIN_ID, v, id, @next, 0, EXPIRY);
    expect_err(
        s.safe.rotate_root(id, next.pub_seed, next.root, next.h, EXPIRY, elsewhere.span()), bad,
    );
    let other_contract = sign_rotate(@tree, 0, addr('other vault'), id, @next, 0);
    expect_err(
        s.safe.rotate_root(id, next.pub_seed, next.root, next.h, EXPIRY, other_contract.span()), bad,
    );
    // Its own public seed again: refused before any signature check.
    let onto_self = sign_rotate(@tree, 0, v, id, @tree, 0);
    expect_err(
        s.safe.rotate_root(id, tree.pub_seed, tree.root, tree.h, EXPIRY, onto_self.span()),
        'Vault: tree already used',
    );
    // Expired.
    let soon = sign_rotate_full(@tree, 0, CHAIN_ID, v, id, @next, 0, T0 + 10);
    set_time(T0 + 11);
    expect_err(
        s.safe.rotate_root(id, next.pub_seed, next.root, next.h, T0 + 10, soon.span()),
        'Vault: signature expired',
    );

    s.vault.rotate_root(id, next.pub_seed, next.root, next.h, EXPIRY, sig.span());
    // Replay, a later signature of the old tree, and going back to the old tree.
    expect_err(
        s.safe.rotate_root(id, next.pub_seed, next.root, next.h, EXPIRY, sig.span()),
        'Vault: tree already used',
    );
    let late = sign_rotate(@tree, 1, v, id, @third, 1);
    expect_err(s.safe.rotate_root(id, third.pub_seed, third.root, third.h, EXPIRY, late.span()), bad);
    let back = sign_rotate(@next, 0, v, id, @tree, 1);
    expect_err(
        s.safe.rotate_root(id, tree.pub_seed, tree.root, tree.h, EXPIRY, back.span()),
        'Vault: tree already used',
    );
    let old_withdraw = sign_withdraw(@tree, 1, v, id, s.token, BOB(), 1000, 0, 1);
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 1000, 0, EXPIRY, zero(), old_withdraw.span()), bad,
    );
    assert_eq!(s.vault.get_vault(id).root, next.root);
}

// ---------------------------------------------------------------------------
// pause
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn pause_blocks_open_deposit_and_stake_but_never_withdraw_or_rotate() {
    let (s, tree, id) = funded();
    let v = s.vault.contract_address;
    let mut spy = spy_events();
    start_cheat_caller_address(v, OWNER());
    s.vault.pause();
    expect_err(s.safe.pause(), 'Vault: paused');
    stop_cheat_caller_address(v);
    assert!(s.vault.is_paused());
    spy
        .assert_emitted(
            @array![(v, QuantumVaultV2::Event::Paused(QuantumVaultV2::Paused { by: OWNER() }))],
        );
    let other = tree_b();
    expect_err(s.safe.open_vault(other.pub_seed, other.root, other.h), 'Vault: paused');
    expect_err(s.safe.deposit(id, s.token, 1), 'Vault: paused');
    expect_err(s.safe.stake(id, 1), 'Vault: paused');

    withdraw_as_relayer(s.vault, @tree, id, s.token, BOB(), 1000, 998, zero());
    let sig = sign_rotate(@tree, 1, v, id, @other, 1);
    s.vault.rotate_root(id, other.pub_seed, other.root, other.h, EXPIRY, sig.span());
    withdraw_as_relayer(s.vault, @other, id, s.token, BOB(), 99_000, 0, zero());
    assert_eq!(s.vault.balance_of(id, s.token), 0);

    start_cheat_caller_address(v, OWNER());
    s.vault.unpause();
    expect_err(s.safe.unpause(), 'Vault: not paused');
    stop_cheat_caller_address(v);
    fund_and_deposit(s.vault, s.token, id, ALICE(), 5);
}

#[test]
#[feature("safe_dispatcher")]
fn amounts_above_u128_are_rejected_without_overflow() {
    let (s, tree, id) = funded();
    let v = s.vault.contract_address;
    let big: u256 = 0x100000000000000000000000000000000;
    let max: u256 = core::num::traits::Bounded::MAX;
    for amount in array![big, big + 1000, max] {
        let sig = sign_withdraw(@tree, 0, v, id, s.token, BOB(), amount, 0, 0);
        expect_err(
            s.safe.withdraw(id, s.token, BOB(), amount, 0, EXPIRY, zero(), sig.span()),
            'Vault: insufficient balance',
        );
    }
    // A `min_received` nothing can reach, signed properly, fails cleanly.
    let sig = sign_withdraw(@tree, 0, v, id, s.token, BOB(), 1000, max, 0);
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 1000, max, EXPIRY, zero(), sig.span()), 'MIN_RECEIVED',
    );
}

/// The largest amount a vault can hold goes in and comes out.
#[test]
fn the_largest_amount_goes_in_and_out() {
    let s = setup();
    let tree = tree_a();
    let id = open(s.vault, @tree);
    let v = s.vault.contract_address;
    let max: u256 = 0xffffffffffffffffffffffffffffffff;
    start_cheat_caller_address(v, OWNER());
    s.vault.set_caps(s.token, max, max);
    stop_cheat_caller_address(v);
    fund_and_deposit(s.vault, s.token, id, ALICE(), max);
    let quote = s.vault.quote_withdraw(id, s.token, max, zero());
    assert_eq!(quote.fee_withdraw, max * 25 / 10_000);
    withdraw_as_relayer(s.vault, @tree, id, s.token, BOB(), max, quote.received, zero());
    assert_eq!(balance(s.token, BOB()), max - max * 25 / 10_000);
    assert_ledger(s.vault, s.token);
}


