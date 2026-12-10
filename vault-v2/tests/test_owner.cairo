//! The owner surface (docs/SPEC-V2.md section 2): every external function is
//! listed, and the owner, a proposed owner and a stranger try each one.
//!
//! What must hold whatever the owner does: no vault balance goes down, no key
//! tree changes, no stake moves, no withdrawal is blocked, and fees stay
//! under their caps and never rise without the notice. The exact list of
//! entry points of the compiled class is checked by `scripts/check_surface.py`.

use snforge_std::{
    EventSpyAssertionsTrait, spy_events, start_cheat_caller_address, stop_cheat_caller_address,
};
use starknet::ContractAddress;
use winternitz_vault_v2::interfaces::{
    FeeParams, IQuantumVaultV2DispatcherTrait, IQuantumVaultV2SafeDispatcherTrait, StakeInfo,
    VaultInfo,
};
use winternitz_vault_v2::vault::QuantumVaultV2;
use crate::mocks::ITestTokenDispatcherTrait;
use crate::signer::Tree;
use crate::utils::{
    ALICE, BOB, CAROL, DAY, EXPIRY, ONE, OWNER, Setup, T0, TIER1, addr, assert_ledger,
    assert_stake_ledger, balance, expect_err, fund_and_deposit,
    fund_and_deposit_x, fund_and_stake, has_entry_point, open, set_time, setup, setup_full,
    sign_rotate, sign_withdraw, tree_b, tree_h4, tree_h4_other, withdraw_as_relayer, xt, zero,
};

const WEEK: u64 = 7 * DAY;

fn NEXT() -> ContractAddress {
    addr('next owner')
}

/// Everything a user has in the contract, and everything the contract holds.
#[derive(Drop, Copy, PartialEq, Debug)]
struct Snapshot {
    vault: VaultInfo,
    plain: u256,
    plain2: u256,
    shares: u256,
    basis: u256,
    stake: StakeInfo,
    total_staked: u256,
    held_plain: u256,
    held_plain2: u256,
    held_shares: u256,
    held_wots: u256,
    owner_plain: u256,
    owner_shares: u256,
    next_plain: u256,
}

fn snapshot(s: Setup, id: felt252) -> Snapshot {
    let v = s.vault.contract_address;
    Snapshot {
        vault: s.vault.get_vault(id),
        plain: s.vault.balance_of(id, s.token),
        plain2: s.vault.balance_of(id, s.token2),
        shares: s.vault.balance_of(id, s.xtoken),
        basis: s.vault.basis_of(id, s.xtoken),
        stake: s.vault.get_stake(id, CAROL()),
        total_staked: s.vault.get_wots().total_staked,
        held_plain: balance(s.token, v),
        held_plain2: balance(s.token2, v),
        held_shares: balance(s.xtoken, v),
        held_wots: balance(s.wots, v),
        owner_plain: balance(s.token, OWNER()),
        owner_shares: balance(s.xtoken, OWNER()),
        next_plain: balance(s.token, NEXT()),
    }
}

/// A vault with both kinds of token, a stake on it, and some fees accrued.
fn loaded() -> (Setup, Tree, felt252) {
    let s = setup_full();
    let tree = tree_h4();
    let id = open(s.vault, @tree);
    fund_and_deposit(s.vault, s.token, id, ALICE(), 1_000_000);
    fund_and_deposit(s.vault, s.token2, id, ALICE(), 1_000_000);
    fund_and_deposit_x(s.vault, s.xtoken, id, ALICE(), 1000 * ONE);
    fund_and_stake(s, id, CAROL(), TIER1);
    withdraw_as_relayer(s.vault, @tree, id, s.token, BOB(), 100_000, 0, zero());
    (s, tree, id)
}

// ---------------------------------------------------------------------------
// the list
// ---------------------------------------------------------------------------

#[test]
fn every_external_function_is_one_of_these() {
    let s = setup();
    let v = s.vault.contract_address;
    let users = array![
        selector!("open_vault"), selector!("deposit"), selector!("withdraw"), selector!("rotate_root"),
        selector!("stake"), selector!("unstake"), selector!("poke_rate"), selector!("sweep_fees"),
        selector!("sync_wots_supply"),
    ];
    let owner = array![
        selector!("pause"), selector!("unpause"), selector!("set_caps"), selector!("open_to_public"),
        selector!("schedule_fees"), selector!("set_fee_wallets"), selector!("set_buyback_bps"),
        selector!("set_wots_token"), selector!("propose_owner"),
    ];
    let other = array![selector!("accept_ownership")];
    let views = array![
        selector!("get_vault"), selector!("balance_of"), selector!("basis_of"),
        selector!("get_token_info"), selector!("get_tokens"), selector!("get_fees"),
        selector!("get_pending_fees"), selector!("get_fee_wallets"), selector!("get_wots"),
        selector!("get_stake"), selector!("quote_withdraw"), selector!("is_paused"),
        selector!("owner"), selector!("pending_owner"), selector!("is_low"), selector!("v1_vault"),
        selector!("compute_vault_id"), selector!("get_withdraw_hash"), selector!("get_rotate_hash"),
    ];
    for list in array![users, owner, other, views] {
        for selector in list {
            assert!(has_entry_point(v, selector), "missing entry point");
        }
    }
    // None of the usual escape hatches, and no way to touch what is fixed.
    let absent: Array<felt252> = array![
        selector!("upgrade"), selector!("replace_class"), selector!("set_implementation"),
        selector!("sweep"), selector!("sweep_token"), selector!("rescue"), selector!("rescue_tokens"),
        selector!("emergency_withdraw"), selector!("admin_withdraw"), selector!("owner_withdraw"),
        selector!("recover"), selector!("migrate"), selector!("set_root"), selector!("force_rotate"),
        selector!("set_vault"), selector!("freeze"), selector!("freeze_vault"),
        selector!("block_vault"), selector!("blacklist"), selector!("set_balance"),
        selector!("add_token"), selector!("remove_token"), selector!("set_token_allowed"),
        selector!("set_token_kind"), selector!("pause_withdrawals"), selector!("set_fee"),
        selector!("set_fees"), selector!("set_withdraw_fee"), selector!("set_yield_fee"),
        selector!("apply_fees"), selector!("set_rate"), selector!("set_basis"),
        selector!("set_fee_notice"), selector!("set_caps_fee"), selector!("unstake_for"),
        selector!("stake_for"), selector!("slash"), selector!("set_stake"),
        selector!("withdraw_fees"), selector!("claim_fees"), selector!("collect_fees"),
        selector!("set_treasury"), selector!("transfer"), selector!("transfer_from"),
        selector!("approve"), selector!("initialize"), selector!("renounce_ownership"),
        selector!("transfer_ownership"), selector!("transferOwnership"),
        selector!("renounceOwnership"), selector!("set_owner"), selector!("set_v1_vault"),
        selector!("set_wots_supply"), selector!("unset_wots_token"),
    ];
    for selector in absent {
        assert!(!has_entry_point(v, selector), "unexpected entry point");
    }
}

#[test]
#[feature("safe_dispatcher")]
fn owner_functions_refuse_everyone_but_the_owner() {
    let (s, _tree, _id) = loaded();
    let v = s.vault.contract_address;
    start_cheat_caller_address(v, OWNER());
    s.vault.propose_owner(NEXT());
    stop_cheat_caller_address(v);
    let denied = 'Vault: caller is not owner';
    // A stranger, a user with funds, a staker, the proposed owner, a fee
    // wallet, the zero address and the contract itself.
    for who in array![addr('stranger'), ALICE(), CAROL(), NEXT(), addr('buyback wallet'), zero(), v] {
        start_cheat_caller_address(v, who);
        expect_err(s.safe.pause(), denied);
        expect_err(s.safe.unpause(), denied);
        expect_err(s.safe.set_caps(s.token, 0, 0), denied);
        expect_err(s.safe.open_to_public(s.token), denied);
        expect_err(s.safe.schedule_fees(0, 0, DAY, 10, 100), denied);
        expect_err(s.safe.set_fee_wallets(who, who), denied);
        expect_err(s.safe.set_buyback_bps(10_000), denied);
        expect_err(s.safe.set_wots_token(s.token), denied);
        expect_err(s.safe.propose_owner(who), denied);
        stop_cheat_caller_address(v);
    }
    assert_eq!(s.vault.owner(), OWNER());
    assert_eq!(s.vault.pending_owner(), NEXT());
    assert!(!s.vault.is_paused());
}

// ---------------------------------------------------------------------------
// what the owner cannot do
// ---------------------------------------------------------------------------

/// Every owner call, with the most hostile arguments it accepts, by the
/// owner and then again by a successor. After each one the snapshot of what
/// users have is compared with the one before.
#[test]
fn no_owner_call_changes_a_balance_a_key_a_stake_or_a_token_holding() {
    let (s, _tree, id) = loaded();
    let v = s.vault.contract_address;
    let before = snapshot(s, id);
    let max: u256 = 0xffffffffffffffffffffffffffffffff;

    let mut round: u32 = 0;
    let mut who = OWNER();
    while round != 2 {
        start_cheat_caller_address(v, who);
        s.vault.pause();
        assert_eq!(snapshot(s, id), before);
        for token in array![s.token, s.token2, s.xtoken] {
            s.vault.set_caps(token, 0, 0);
            assert_eq!(snapshot(s, id), before);
            s.vault.set_caps(token, max, max);
            assert_eq!(snapshot(s, id), before);
            s.vault.set_caps(token, 1, 1);
            assert_eq!(snapshot(s, id), before);
        }
        s.vault.schedule_fees(50, 2000, 30 * DAY, 1000, 10_000);
        assert_eq!(snapshot(s, id), before);
        s.vault.schedule_fees(0, 0, DAY, 10, 100);
        s.vault.schedule_fees(50, 2000, DAY, 10, 100);
        assert_eq!(snapshot(s, id), before);
        // The owner makes itself both fee wallets and takes the whole split.
        s.vault.set_fee_wallets(who, who);
        s.vault.set_buyback_bps(10_000);
        s.vault.set_buyback_bps(3000);
        assert_eq!(snapshot(s, id), before);
        s.vault.unpause();
        assert_eq!(snapshot(s, id), before);
        s.vault.propose_owner(NEXT());
        assert_eq!(snapshot(s, id), before);
        stop_cheat_caller_address(v);
        // The successor takes over and tries the same.
        start_cheat_caller_address(v, NEXT());
        s.vault.accept_ownership();
        stop_cheat_caller_address(v);
        assert_eq!(snapshot(s, id), before);
        who = NEXT();
        round += 1;
    }
    assert_eq!(s.vault.owner(), NEXT());
    for token in array![s.token, s.token2, s.xtoken] {
        assert_ledger(s.vault, token);
    }
    assert_stake_ledger(s.vault);
}

#[test]
fn set_wots_token_and_open_to_public_change_no_balance_either() {
    let s = setup();
    let tree = tree_h4();
    let id = open(s.vault, @tree);
    fund_and_deposit(s.vault, s.token, id, ALICE(), 1_000_000);
    fund_and_deposit_x(s.vault, s.xtoken, id, ALICE(), 1000 * ONE);
    let before = snapshot(s, id);
    crate::utils::with_wots(s);
    assert_eq!(snapshot(s, id), before);
}

#[test]
#[feature("safe_dispatcher")]
fn the_owner_has_no_way_to_withdraw_rotate_or_unstake_for_anyone() {
    let (s, tree, id) = loaded();
    let v = s.vault.contract_address;
    let before = snapshot(s, id);
    let next = tree_b();
    // Signatures the user did make, for the user's own purposes.
    let user_sig = sign_withdraw(@tree, 1, v, id, s.token, BOB(), 1000, 0, 1);
    start_cheat_caller_address(v, OWNER());
    // Without a signature.
    expect_err(
        s.safe.withdraw(id, s.token, OWNER(), 1000, 0, EXPIRY, zero(), [].span()),
        'Vault: malformed signature',
    );
    expect_err(
        s.safe.rotate_root(id, next.pub_seed, next.root, next.h, EXPIRY, [].span()),
        'Vault: malformed signature',
    );
    // With the user's signature, bent towards the owner in each argument.
    expect_err(
        s.safe.withdraw(id, s.token, OWNER(), 1000, 0, EXPIRY, zero(), user_sig.span()),
        'Vault: invalid signature',
    );
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 900_000, 0, EXPIRY, zero(), user_sig.span()),
        'Vault: invalid signature',
    );
    expect_err(
        s.safe.withdraw(id, s.token2, BOB(), 1000, 0, EXPIRY, zero(), user_sig.span()),
        'Vault: invalid signature',
    );
    expect_err(
        s.safe.rotate_root(id, next.pub_seed, next.root, next.h, EXPIRY, user_sig.span()),
        'Vault: invalid signature',
    );
    // With its own key, a tree of the same height as the vault's.
    let mine = tree_h4_other();
    let own = sign_withdraw(@mine, 1, v, id, s.token, OWNER(), 1000, 0, 1);
    expect_err(
        s.safe.withdraw(id, s.token, OWNER(), 1000, 0, EXPIRY, zero(), own.span()),
        'Vault: invalid signature',
    );
    let own = sign_rotate(@mine, 1, v, id, @next, 1);
    expect_err(
        s.safe.rotate_root(id, next.pub_seed, next.root, next.h, EXPIRY, own.span()),
        'Vault: invalid signature',
    );
    // Carol's stake is Carol's.
    expect_err(s.safe.unstake(id, 1), 'Vault: stake too low');
    expect_err(s.safe.unstake(id, TIER1), 'Vault: stake too low');
    // Sweeping needs no permission and gives the caller nothing.
    s.vault.sweep_fees(s.token);
    stop_cheat_caller_address(v);
    assert_eq!(balance(s.token, OWNER()), 0);
    let after = snapshot(s, id);
    assert_eq!(after.held_plain + 250, before.held_plain);
    assert_eq!((after.plain, after.vault, after.stake), (before.plain, before.vault, before.stake));
    // The user's signature is untouched by all of this.
    s.vault.withdraw(id, s.token, BOB(), 1000, 0, EXPIRY, zero(), user_sig.span());
}

/// The owner turns every dial against the users, waits out the notice, and
/// makes itself the receiver of all fees. The users then leave. The owner
/// ends up with the capped fees and not one unit more.
#[test]
fn the_most_the_owner_can_get_is_the_capped_fee_on_what_users_withdraw() {
    let (s, tree, id) = loaded();
    let v = s.vault.contract_address;
    // The fee from `loaded()` goes out first, so the count starts clean.
    s.vault.sweep_fees(s.token);
    start_cheat_caller_address(v, OWNER());
    s.vault.pause();
    for token in array![s.token, s.token2, s.xtoken] {
        s.vault.set_caps(token, 0, 0);
    }
    s.vault.schedule_fees(50, 2000, 30 * DAY, 1000, 10_000);
    s.vault.set_fee_wallets(OWNER(), OWNER());
    s.vault.set_buyback_bps(10_000);
    stop_cheat_caller_address(v);
    // 200 days pass. The share token is worth 1.2 and the owner pokes it in.
    set_time(T0 + 200 * DAY);
    xt(s.xtoken).set_rate(12 * ONE / 10);
    s.vault.poke_rate(s.xtoken);

    let payee = addr('payee');
    let plain = s.vault.balance_of(id, s.token);
    let plain2 = s.vault.balance_of(id, s.token2);
    let shares = s.vault.balance_of(id, s.xtoken);
    withdraw_as_relayer(s.vault, @tree, id, s.token, payee, plain, 0, zero());
    withdraw_as_relayer(s.vault, @tree, id, s.token2, payee, plain2, 0, zero());
    withdraw_as_relayer(s.vault, @tree, id, s.xtoken, payee, shares, 0, zero());
    start_cheat_caller_address(v, CAROL());
    s.vault.unstake(id, TIER1);
    stop_cheat_caller_address(v);
    for token in array![s.token, s.token2, s.xtoken] {
        s.vault.sweep_fees(token);
        // Nothing is left behind and nothing is missing.
        assert_eq!(balance(token, v), 0);
    }
    // Plain tokens: exactly 0.5%.
    assert_eq!(balance(s.token, OWNER()), plain * 50 / 10_000);
    assert_eq!(balance(s.token, payee), plain - plain * 50 / 10_000);
    assert_eq!(balance(s.token2, payee), plain2 - plain2 * 50 / 10_000);
    // The share token: 0.5% of the shares, plus a fifth of the gain. 1000
    // shares bought for 1000 are worth 1200: gain 200, a fifth is 40 in the
    // asset, which is 33.33 shares at 1.2.
    let fee_yield: u256 = 33_333_333_333_333_333_333;
    assert_eq!(balance(s.xtoken, OWNER()), shares * 50 / 10_000 + fee_yield);
    assert_eq!(balance(s.xtoken, payee) + balance(s.xtoken, OWNER()), shares);
    // What was deposited is whole: the payee's shares are worth more than
    // the 1000 that went in, even after both fees.
    assert!(balance(s.xtoken, payee) * 12 / 10 > 1000 * ONE);
    // The stake came back in full and the owner got none of it.
    assert_eq!(balance(s.wots, CAROL()), TIER1);
    assert_eq!(balance(s.wots, v), 0);
}

/// No sequence of owner calls puts a higher fee in force before seven days
/// have passed since the call that announced it.
#[test]
fn the_owner_cannot_raise_a_fee_without_the_notice_by_any_sequence() {
    let (s, _tree, id) = loaded();
    let v = s.vault.contract_address;
    let fee_now = || s.vault.quote_withdraw(id, s.token, 100_000, zero()).fee_withdraw;
    let start: FeeParams = s.vault.get_fees();
    start_cheat_caller_address(v, OWNER());
    // The same rise announced again and again: each call restarts the clock.
    let mut now = T0;
    for _ in 0..10_u32 {
        s.vault.schedule_fees(50, 2000, WEEK, 100, 1000);
        now += WEEK - 1;
        set_time(now);
        assert_eq!(s.vault.get_fees(), start);
        assert_eq!(fee_now(), 250);
    }
    // A favourable change and a rise in the same block: the rise waits.
    s.vault.schedule_fees(0, 0, DAY, 10, 100);
    s.vault.schedule_fees(50, 2000, DAY, 10, 100);
    assert_eq!(fee_now(), 0);
    set_time(now + WEEK - 1);
    assert_eq!(fee_now(), 0);
    // Pausing, unpausing, changing caps, wallets, the split or the owner in
    // between changes nothing about the clock.
    s.vault.pause();
    s.vault.unpause();
    s.vault.set_caps(s.token, 5, 5);
    s.vault.set_fee_wallets(OWNER(), OWNER());
    s.vault.set_buyback_bps(10_000);
    s.vault.propose_owner(NEXT());
    stop_cheat_caller_address(v);
    start_cheat_caller_address(v, NEXT());
    s.vault.accept_ownership();
    assert_eq!(fee_now(), 0);
    // A lower rise swapped in at the last second also starts from zero.
    s.vault.schedule_fees(1, 0, DAY, 10, 100);
    set_time(now + WEEK);
    assert_eq!(fee_now(), 0);
    set_time(now + 2 * WEEK - 2);
    assert_eq!(fee_now(), 0);
    set_time(now + 2 * WEEK - 1);
    assert_eq!(fee_now(), 10);
    stop_cheat_caller_address(v);
}

// ---------------------------------------------------------------------------
// ownership, two steps, as in v1
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn ownership_moves_in_two_steps() {
    let s = setup();
    let v = s.vault.contract_address;
    // Nothing pending: nobody can accept, the zero address included.
    for who in array![OWNER(), NEXT(), zero()] {
        start_cheat_caller_address(v, who);
        expect_err(s.safe.accept_ownership(), 'Vault: caller is not pending');
        stop_cheat_caller_address(v);
    }
    let mut spy = spy_events();
    start_cheat_caller_address(v, OWNER());
    s.vault.propose_owner(addr('first pick'));
    // A proposal can be replaced. The replaced candidate cannot accept.
    s.vault.propose_owner(NEXT());
    stop_cheat_caller_address(v);
    start_cheat_caller_address(v, addr('first pick'));
    expect_err(s.safe.accept_ownership(), 'Vault: caller is not pending');
    stop_cheat_caller_address(v);
    // The candidate has no powers before accepting.
    start_cheat_caller_address(v, NEXT());
    expect_err(s.safe.pause(), 'Vault: caller is not owner');
    s.vault.accept_ownership();
    // It has them now, and the old owner has none.
    s.vault.pause();
    stop_cheat_caller_address(v);
    assert_eq!((s.vault.owner(), s.vault.pending_owner()), (NEXT(), zero()));
    start_cheat_caller_address(v, OWNER());
    expect_err(s.safe.unpause(), 'Vault: caller is not owner');
    expect_err(s.safe.propose_owner(OWNER()), 'Vault: caller is not owner');
    expect_err(s.safe.accept_ownership(), 'Vault: caller is not pending');
    stop_cheat_caller_address(v);
    spy
        .assert_emitted(
            @array![
                (
                    v,
                    QuantumVaultV2::Event::OwnershipProposed(
                        QuantumVaultV2::OwnershipProposed { current: OWNER(), proposed: NEXT() },
                    ),
                ),
                (
                    v,
                    QuantumVaultV2::Event::OwnershipTransferred(
                        QuantumVaultV2::OwnershipTransferred { previous: OWNER(), new: NEXT() },
                    ),
                ),
            ],
        );
    // A proposal can be cleared.
    start_cheat_caller_address(v, NEXT());
    s.vault.propose_owner(OWNER());
    s.vault.propose_owner(zero());
    stop_cheat_caller_address(v);
    start_cheat_caller_address(v, OWNER());
    expect_err(s.safe.accept_ownership(), 'Vault: caller is not pending');
    stop_cheat_caller_address(v);
    assert_eq!(s.vault.owner(), NEXT());
}
