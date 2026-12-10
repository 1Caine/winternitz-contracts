//! $WOTS staking, discounts and early access (docs/SPEC-V2.md sections 4, 6, 7).

use snforge_std::{
    EventSpyAssertionsTrait, spy_events, start_cheat_caller_address, stop_cheat_caller_address,
};
use openzeppelin_interfaces::token::erc20::{IERC20Dispatcher, IERC20DispatcherTrait};
use winternitz_vault_v2::interfaces::{
    IQuantumVaultV2Dispatcher, IQuantumVaultV2DispatcherTrait, IQuantumVaultV2SafeDispatcher,
    IQuantumVaultV2SafeDispatcherTrait, TokenConfig, TokenKind,
};
use winternitz_vault_v2::vault::QuantumVaultV2;
use crate::mocks::{IMintableDispatcher, IMintableDispatcherTrait, ITestTokenDispatcherTrait};
use crate::signer::Tree;
use crate::utils::{
    ALICE, BOB, CAROL, DAY, EXPIRY, GLOBAL_CAP, OWNER, RELAYER, Setup, T0, TIER1, TIER2, VAULT_CAP,
    WOTS_SUPPLY, addr, assert_ledger, assert_stake_ledger, balance, deploy_mock_token,
    deploy_test_token, deploy_v2, expect_err, fund_and_deposit, fund_and_stake, open, plain, safe,
    schedule, set_time, setup, setup_full, sign_withdraw, tree_a, tree_b, tree_h4,
    withdraw_as_relayer, with_wots, xt, zero,
};

const WEEK: u64 = 7 * DAY;

/// Two vaults, the first with 1,000,000 of the plain token.
fn funded() -> (Setup, Tree, felt252, felt252) {
    let s = setup_full();
    let tree = tree_h4();
    let id = open(s.vault, @tree);
    let other = open(s.vault, @tree_a());
    fund_and_deposit(s.vault, s.token, id, ALICE(), 1_000_000);
    fund_and_deposit(s.vault, s.token, other, ALICE(), 1_000_000);
    (s, tree, id, other)
}

fn unstake(s: Setup, vault_id: felt252, who: starknet::ContractAddress, amount: u256) {
    start_cheat_caller_address(s.vault.contract_address, who);
    s.vault.unstake(vault_id, amount);
    stop_cheat_caller_address(s.vault.contract_address);
}

// ---------------------------------------------------------------------------
// the token
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn before_the_token_is_set_there_are_no_stakes_and_no_discounts() {
    let s = setup();
    let tree = tree_h4();
    let id = open(s.vault, @tree);
    fund_and_deposit(s.vault, s.token, id, ALICE(), 1_000_000);
    let wots = s.vault.get_wots();
    assert_eq!((wots.token, wots.supply, wots.tier1_amount, wots.tier2_amount), (zero(), 0, 0, 0));
    expect_err(s.safe.stake(id, 1), 'Vault: wots token not set');
    expect_err(s.safe.sync_wots_supply(), 'Vault: wots token not set');
    expect_err(s.safe.unstake(id, 1), 'Vault: stake too low');
    // Tier amounts of zero do not hand out a discount: an empty position has none.
    for staker in array![zero(), ALICE(), OWNER()] {
        let stake = s.vault.get_stake(id, staker);
        assert_eq!((stake.amount, stake.since, stake.mature, stake.discount_bps), (0, 0, false, 0));
        assert_eq!(s.vault.quote_withdraw(id, s.token, 100_000, staker).fee_withdraw, 250);
    }
    set_time(T0 + 100 * DAY);
    assert_eq!(s.vault.get_stake(id, ALICE()).discount_bps, 0);
    // Withdrawals work as always.
    withdraw_as_relayer(s.vault, @tree, id, s.token, BOB(), 100_000, 99_750, ALICE());
}

#[test]
#[feature("safe_dispatcher")]
fn the_wots_token_is_set_once_by_the_owner() {
    let s = setup();
    let v = s.vault.contract_address;
    IMintableDispatcher { contract_address: s.wots }.mint(OWNER(), WOTS_SUPPLY);
    start_cheat_caller_address(v, ALICE());
    expect_err(s.safe.set_wots_token(s.wots), 'Vault: caller is not owner');
    stop_cheat_caller_address(v);
    start_cheat_caller_address(v, OWNER());
    expect_err(s.safe.set_wots_token(zero()), 'Vault: token is zero');
    // A vault token cannot double as the stake token.
    expect_err(s.safe.set_wots_token(s.token), 'Vault: wots is a vault token');
    expect_err(s.safe.set_wots_token(s.xtoken), 'Vault: wots is a vault token');
    // A token without a supply.
    let empty = deploy_mock_token();
    expect_err(s.safe.set_wots_token(empty), 'Vault: bad wots supply');
    let mut spy = spy_events();
    s.vault.set_wots_token(s.wots);
    spy
        .assert_emitted(
            @array![
                (
                    v,
                    QuantumVaultV2::Event::WotsTokenSet(
                        QuantumVaultV2::WotsTokenSet { token: s.wots, supply: WOTS_SUPPLY },
                    ),
                ),
            ],
        );
    // Once. Not to another token, not to the same one again.
    expect_err(s.safe.set_wots_token(empty), 'Vault: wots token already set');
    expect_err(s.safe.set_wots_token(s.wots), 'Vault: wots token already set');
    stop_cheat_caller_address(v);
    let wots = s.vault.get_wots();
    assert_eq!(wots.token, s.wots);
    // 0.01% and 0.1% of one billion tokens.
    assert_eq!((wots.supply, wots.tier1_amount, wots.tier2_amount), (WOTS_SUPPLY, TIER1, TIER2));
    assert_eq!(wots.total_staked, 0);
}

/// The supply the tiers are a share of can only be synced downwards. A
/// larger supply would raise both tier amounts at once, which is a fee rise
/// without notice for every vault that holds a stake.
#[test]
fn sync_wots_supply_only_lowers_the_tiers() {
    let s = setup();
    let v = s.vault.contract_address;
    // A stake token whose supply the test can move.
    let wots = deploy_test_token();
    xt(wots).mint(ALICE(), WOTS_SUPPLY);
    start_cheat_caller_address(v, OWNER());
    s.vault.set_wots_token(wots);
    stop_cheat_caller_address(v);
    assert_eq!(s.vault.get_wots().supply, WOTS_SUPPLY);

    // Minting more changes nothing, whoever syncs.
    xt(wots).set_supply(10 * WOTS_SUPPLY);
    s.vault.sync_wots_supply();
    start_cheat_caller_address(v, OWNER());
    s.vault.sync_wots_supply();
    stop_cheat_caller_address(v);
    assert_eq!(s.vault.get_wots().tier1_amount, TIER1);
    // A burn is taken, by anyone.
    xt(wots).set_supply(WOTS_SUPPLY / 2);
    let mut spy = spy_events();
    start_cheat_caller_address(v, CAROL());
    s.vault.sync_wots_supply();
    stop_cheat_caller_address(v);
    let info = s.vault.get_wots();
    assert_eq!((info.supply, info.tier1_amount, info.tier2_amount), (WOTS_SUPPLY / 2, TIER1 / 2, TIER2 / 2));
    spy
        .assert_emitted(
            @array![
                (
                    v,
                    QuantumVaultV2::Event::WotsSupplySynced(
                        QuantumVaultV2::WotsSupplySynced { supply: WOTS_SUPPLY / 2 },
                    ),
                ),
            ],
        );
    // A reading of zero or above 2^128 is ignored.
    xt(wots).set_supply(0);
    s.vault.sync_wots_supply();
    xt(wots).set_supply(0x100000000000000000000000000000000);
    s.vault.sync_wots_supply();
    assert_eq!(s.vault.get_wots().supply, WOTS_SUPPLY / 2);
}

// ---------------------------------------------------------------------------
// stake and unstake
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn stake_moves_tokens_and_belongs_to_one_vault_and_one_staker() {
    let (s, _tree, id, other) = funded();
    let v = s.vault.contract_address;
    let mut spy = spy_events();
    fund_and_stake(s, id, ALICE(), 500);
    spy
        .assert_emitted(
            @array![
                (
                    v,
                    QuantumVaultV2::Event::Staked(
                        QuantumVaultV2::Staked {
                            vault_id: id, staker: ALICE(), amount: 500, total: 500, since: T0,
                        },
                    ),
                ),
            ],
        );
    assert_eq!(balance(s.wots, v), 500);
    assert_eq!(balance(s.wots, ALICE()), 0);
    let stake = s.vault.get_stake(id, ALICE());
    assert_eq!((stake.amount, stake.since, stake.mature, stake.discount_bps), (500, T0, false, 0));
    // Not on the other vault, not for another staker.
    assert_eq!(s.vault.get_stake(other, ALICE()).amount, 0);
    assert_eq!(s.vault.get_stake(id, BOB()).amount, 0);
    assert_eq!(s.vault.get_wots().total_staked, 500);
    assert_stake_ledger(s.vault);

    start_cheat_caller_address(v, ALICE());
    expect_err(s.safe.stake(123, 1), 'Vault: unknown vault');
    expect_err(s.safe.stake(id, 0), 'Vault: amount is zero');
    // No allowance, no stake.
    expect_any(s.safe.stake(id, 1));
    stop_cheat_caller_address(v);
}

fn expect_any(result: Result<(), Array<felt252>>) {
    assert!(result.is_err(), "call did not revert");
}

#[test]
fn adding_to_a_position_resets_its_clock() {
    let (s, _tree, id, _other) = funded();
    fund_and_stake(s, id, ALICE(), TIER1);
    set_time(T0 + WEEK);
    assert_eq!(s.vault.get_stake(id, ALICE()).discount_bps, 5000);
    // One more wei, and the whole position is new again.
    fund_and_stake(s, id, ALICE(), 1);
    let stake = s.vault.get_stake(id, ALICE());
    assert_eq!((stake.amount, stake.since), (TIER1 + 1, T0 + WEEK));
    assert_eq!((stake.mature, stake.discount_bps), (false, 0));
    set_time(T0 + 2 * WEEK - 1);
    assert_eq!(s.vault.get_stake(id, ALICE()).discount_bps, 0);
    set_time(T0 + 2 * WEEK);
    assert_eq!(s.vault.get_stake(id, ALICE()).discount_bps, 5000);
}

#[test]
#[feature("safe_dispatcher")]
fn third_parties_cannot_reset_or_reduce_a_position() {
    let (s, _tree, id, _other) = funded();
    let v = s.vault.contract_address;
    fund_and_stake(s, id, ALICE(), TIER1);
    set_time(T0 + WEEK);
    assert_eq!(s.vault.get_stake(id, ALICE()).discount_bps, 5000);

    // Bob stakes on the same vault. That is Bob's position. Alice's clock
    // and amount are untouched.
    fund_and_stake(s, id, BOB(), 10);
    let alice = s.vault.get_stake(id, ALICE());
    assert_eq!((alice.amount, alice.since, alice.discount_bps), (TIER1, T0, 5000));
    assert_eq!(s.vault.get_stake(id, BOB()).since, T0 + WEEK);

    // Nobody but Alice can take from Alice's position: `unstake` has no
    // staker argument, it reads the caller.
    for who in array![BOB(), OWNER(), RELAYER(), v] {
        start_cheat_caller_address(v, who);
        expect_err(s.safe.unstake(id, 11), 'Vault: stake too low');
        expect_err(s.safe.unstake(id, TIER1), 'Vault: stake too low');
        stop_cheat_caller_address(v);
    }
    unstake(s, id, BOB(), 10);
    assert_eq!(balance(s.wots, BOB()), 10);
    assert_eq!(s.vault.get_stake(id, ALICE()).amount, TIER1);
    assert_eq!(s.vault.get_wots().total_staked, TIER1);
    assert_stake_ledger(s.vault);
}

#[test]
#[feature("safe_dispatcher")]
fn unstake_returns_exactly_what_was_staked_at_any_time() {
    let (s, _tree, id, _other) = funded();
    let v = s.vault.contract_address;
    fund_and_stake(s, id, ALICE(), 1000);
    // In the same block, in part.
    let mut spy = spy_events();
    unstake(s, id, ALICE(), 400);
    spy
        .assert_emitted(
            @array![
                (
                    v,
                    QuantumVaultV2::Event::Unstaked(
                        QuantumVaultV2::Unstaked {
                            vault_id: id, staker: ALICE(), amount: 400, total: 600,
                        },
                    ),
                ),
            ],
        );
    assert_eq!(balance(s.wots, ALICE()), 400);
    // The clock of what stays is unchanged.
    set_time(T0 + 3 * DAY);
    unstake(s, id, ALICE(), 100);
    assert_eq!(s.vault.get_stake(id, ALICE()).since, T0);
    start_cheat_caller_address(v, ALICE());
    expect_err(s.safe.unstake(id, 501), 'Vault: stake too low');
    expect_err(s.safe.unstake(id, 0), 'Vault: amount is zero');
    stop_cheat_caller_address(v);

    // While paused, with the fees at their caps and the tiers at their
    // highest: it still comes out, to the last unit.
    schedule(s.vault, 50, 2000, 30 * DAY, 1000, 10_000);
    start_cheat_caller_address(v, OWNER());
    s.vault.pause();
    stop_cheat_caller_address(v);
    set_time(T0 + 60 * DAY);
    unstake(s, id, ALICE(), 500);
    assert_eq!(balance(s.wots, ALICE()), 1000);
    assert_eq!(balance(s.wots, v), 0);
    let stake = s.vault.get_stake(id, ALICE());
    assert_eq!((stake.amount, stake.mature, stake.discount_bps), (0, false, 0));
    assert_eq!(s.vault.get_wots().total_staked, 0);
}

// ---------------------------------------------------------------------------
// discounts
// ---------------------------------------------------------------------------

#[test]
fn discount_is_0_5000_or_10000_by_tier_and_only_when_mature() {
    let (s, _tree, id, _other) = funded();
    fund_and_stake(s, id, addr('below'), TIER1 - 1);
    fund_and_stake(s, id, addr('tier1'), TIER1);
    fund_and_stake(s, id, addr('almost2'), TIER2 - 1);
    fund_and_stake(s, id, addr('tier2'), TIER2);
    fund_and_stake(s, id, addr('whale'), 50 * TIER2);
    let discount = |who: felt252| s.vault.get_stake(id, addr(who)).discount_bps;
    // Same block, and every second before the age is reached: nothing.
    for at in array![T0, T0 + 1, T0 + DAY, T0 + WEEK - 1] {
        set_time(at);
        for who in array!['below', 'tier1', 'almost2', 'tier2', 'whale'] {
            assert_eq!(discount(who), 0);
            assert!(!s.vault.get_stake(id, addr(who)).mature);
        }
    }
    set_time(T0 + WEEK);
    assert_eq!(discount('below'), 0);
    assert!(s.vault.get_stake(id, addr('below')).mature);
    assert_eq!(discount('tier1'), 5000);
    assert_eq!(discount('almost2'), 5000);
    assert_eq!(discount('tier2'), 10_000);
    assert_eq!(discount('whale'), 10_000);
    // Dropping one unit below a tier drops the discount at once.
    unstake(s, id, addr('tier2'), 1);
    assert_eq!(discount('tier2'), 5000);
    unstake(s, id, addr('tier1'), 1);
    assert_eq!(discount('tier1'), 0);
}

#[test]
#[feature("safe_dispatcher")]
fn a_position_gives_no_discount_on_another_vault() {
    let (s, tree, id, other) = funded();
    let other_tree = tree_a();
    fund_and_stake(s, id, ALICE(), TIER2);
    set_time(T0 + WEEK);
    assert_eq!(s.vault.quote_withdraw(id, s.token, 100_000, ALICE()).fee_withdraw, 0);
    // The same staker named on the other vault: full fee.
    assert_eq!(s.vault.get_stake(other, ALICE()).discount_bps, 0);
    assert_eq!(s.vault.quote_withdraw(other, s.token, 100_000, ALICE()).fee_withdraw, 250);
    let sig = sign_withdraw(
        @other_tree, 0, s.vault.contract_address, other, s.token, BOB(), 100_000, 100_000, 0,
    );
    expect_err(
        s.safe.withdraw(other, s.token, BOB(), 100_000, 100_000, EXPIRY, ALICE(), sig.span()),
        'MIN_RECEIVED',
    );
    withdraw_as_relayer(s.vault, @other_tree, other, s.token, BOB(), 100_000, 99_750, ALICE());
    withdraw_as_relayer(s.vault, @tree, id, s.token, BOB(), 100_000, 100_000, ALICE());
    assert_eq!(balance(s.token, BOB()), 199_750);
}

/// Tokens that arrive in the same transaction, borrowed or not, give no
/// discount: stake, withdraw and unstake at one block time pays the full fee.
#[test]
#[feature("safe_dispatcher")]
fn a_flash_stake_gives_no_discount() {
    let (s, tree, id, _other) = funded();
    let v = s.vault.contract_address;
    // Even on the shortest age the owner can set.
    schedule(s.vault, 25, 1000, DAY, 100, 1000);
    set_time(T0 + 50 * DAY);
    fund_and_stake(s, id, CAROL(), 100 * TIER2);
    assert_eq!(s.vault.get_stake(id, CAROL()).discount_bps, 0);
    assert_eq!(s.vault.quote_withdraw(id, s.token, 100_000, CAROL()).fee_withdraw, 250);
    let greedy = sign_withdraw(@tree, 0, v, id, s.token, BOB(), 100_000, 99_751, 0);
    expect_err(
        s.safe.withdraw(id, s.token, BOB(), 100_000, 99_751, EXPIRY, CAROL(), greedy.span()),
        'MIN_RECEIVED',
    );
    withdraw_as_relayer(s.vault, @tree, id, s.token, BOB(), 100_000, 99_750, CAROL());
    unstake(s, id, CAROL(), 100 * TIER2);
    assert_eq!(balance(s.token, BOB()), 99_750);
    assert_eq!(balance(s.wots, CAROL()), 100 * TIER2);
    // One second short of a day is still nothing. Topping up an old position
    // inside the transaction makes it young again.
    fund_and_stake(s, id, ALICE(), TIER2);
    set_time(T0 + 51 * DAY - 1);
    assert_eq!(s.vault.get_stake(id, ALICE()).discount_bps, 0);
    set_time(T0 + 51 * DAY);
    assert_eq!(s.vault.get_stake(id, ALICE()).discount_bps, 10_000);
    fund_and_stake(s, id, ALICE(), 1);
    assert_eq!(s.vault.quote_withdraw(id, s.token, 100_000, ALICE()).fee_withdraw, 250);
}

#[test]
fn the_staker_argument_is_free_and_only_ever_lowers_the_fee_it_earned() {
    let (s, tree, id, _other) = funded();
    fund_and_stake(s, id, CAROL(), TIER1);
    set_time(T0 + WEEK);
    // The message says nothing about a staker. Any relayer may name the
    // position, and the signer gets the better price.
    withdraw_as_relayer(s.vault, @tree, id, s.token, BOB(), 100_000, 99_750, CAROL());
    assert_eq!(balance(s.token, BOB()), 99_880);
    // Naming nobody still satisfies the same signed minimum, at the full fee.
    withdraw_as_relayer(s.vault, @tree, id, s.token, BOB(), 100_000, 99_750, zero());
    assert_eq!(balance(s.token, BOB()), 99_880 + 99_750);
    assert_ledger(s.vault, s.token);
}

// ---------------------------------------------------------------------------
// early access
// ---------------------------------------------------------------------------

#[derive(Drop)]
struct Early {
    s: Setup,
    vault: IQuantumVaultV2Dispatcher,
    safe: IQuantumVaultV2SafeDispatcher,
    early: starknet::ContractAddress,
    tree: Tree,
    id: felt252,
}

/// A vault contract with one open token and one `early_only` token.
fn early_setup() -> Early {
    let base = setup();
    let early = deploy_mock_token();
    let vault = deploy_v2(
        base.v1.contract_address,
        array![
            plain(base.token),
            TokenConfig {
                token: early,
                kind: TokenKind::Plain,
                vault_cap: VAULT_CAP,
                global_cap: GLOBAL_CAP,
                early_only: true,
            },
        ],
    );
    let s = Setup { vault, safe: safe(vault), ..base };
    with_wots(s);
    let tree = tree_h4();
    let id = open(vault, @tree);
    Early { s, vault, safe: safe(vault), early, tree, id }
}

#[feature("safe_dispatcher")]
fn try_deposit(e: @Early, who: starknet::ContractAddress, amount: u256) -> Result<(), Array<felt252>> {
    let token = *e.early;
    let v = *e.vault.contract_address;
    IMintableDispatcher { contract_address: token }.mint(who, amount);
    start_cheat_caller_address(token, who);
    IERC20Dispatcher { contract_address: token }.approve(v, amount);
    stop_cheat_caller_address(token);
    start_cheat_caller_address(v, who);
    let result = (*e.safe).deposit(*e.id, token, amount);
    stop_cheat_caller_address(v);
    result
}

#[test]
#[feature("safe_dispatcher")]
fn early_only_deposits_need_the_callers_mature_tier_1_position_on_that_vault() {
    let e = early_setup();
    let s = e.s;
    assert!(e.vault.get_token_info(e.early).early_only);
    assert!(!e.vault.get_token_info(s.token).early_only);
    let denied = 'Vault: early access only';
    // No stake at all.
    expect_err(try_deposit(@e, ALICE(), 100), denied);
    // A stake below tier 1, however old.
    fund_and_stake(s, e.id, BOB(), TIER1 - 1);
    // A tier 1 stake that is not yet mature.
    fund_and_stake(s, e.id, ALICE(), TIER1);
    expect_err(try_deposit(@e, ALICE(), 100), denied);
    set_time(T0 + WEEK - 1);
    expect_err(try_deposit(@e, ALICE(), 100), denied);
    set_time(T0 + WEEK);
    expect_err(try_deposit(@e, BOB(), 100), denied);
    // Carol has a mature tier 2 position, but on ANOTHER vault.
    let other = open(e.vault, @tree_b());
    fund_and_stake(s, other, CAROL(), TIER2);
    set_time(T0 + 2 * WEEK);
    expect_err(try_deposit(@e, CAROL(), 100), denied);
    // Alice: mature, tier 1, this vault. She is in.
    assert!(try_deposit(@e, ALICE(), 100).is_ok());
    assert_eq!(e.vault.balance_of(e.id, e.early), 100);
    // It is the CALLER's position that counts: Alice's stake does not let
    // Bob or a stranger deposit into her vault.
    expect_err(try_deposit(@e, BOB(), 100), denied);
    expect_err(try_deposit(@e, addr('stranger'), 100), denied);
    // Without the stake she is out again.
    start_cheat_caller_address(e.vault.contract_address, ALICE());
    e.vault.unstake(e.id, 1);
    stop_cheat_caller_address(e.vault.contract_address);
    expect_err(try_deposit(@e, ALICE(), 100), denied);

    // The open token was never affected, and what is in comes out freely.
    fund_and_deposit(e.vault, s.token, e.id, addr('stranger'), 1000);
    withdraw_as_relayer(e.vault, @e.tree, e.id, e.early, addr('payee'), 100, 100, zero());
    assert_eq!(balance(e.early, addr('payee')), 100);
}

#[test]
#[feature("safe_dispatcher")]
fn open_to_public_is_owner_only_and_one_way() {
    let e = early_setup();
    let v = e.vault.contract_address;
    start_cheat_caller_address(v, ALICE());
    expect_err(e.safe.open_to_public(e.early), 'Vault: caller is not owner');
    stop_cheat_caller_address(v);
    start_cheat_caller_address(v, OWNER());
    expect_err(e.safe.open_to_public(addr('other')), 'Vault: token not allowed');
    // A token that was never early-only.
    expect_err(e.safe.open_to_public(e.s.token), 'Vault: already public');
    let mut spy = spy_events();
    e.vault.open_to_public(e.early);
    spy
        .assert_emitted(
            @array![
                (
                    v,
                    QuantumVaultV2::Event::OpenedToPublic(
                        QuantumVaultV2::OpenedToPublic { token: e.early },
                    ),
                ),
            ],
        );
    expect_err(e.safe.open_to_public(e.early), 'Vault: already public');
    stop_cheat_caller_address(v);
    assert!(!e.vault.get_token_info(e.early).early_only);
    // Anyone deposits now.
    assert!(try_deposit(@e, addr('stranger'), 100).is_ok());
    // There is no way back.
    for selector in array![
        selector!("set_early_only"), selector!("close_to_public"), selector!("set_early"),
        selector!("restrict"), selector!("set_token_config"),
    ] {
        assert!(!crate::utils::has_entry_point(v, selector));
    }
}
