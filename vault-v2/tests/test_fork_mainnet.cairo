//! Fork tests against Starknet MAINNET (hard requirement 10). The fork is
//! configured in Scarb.toml (`MAINNET`). Everything runs in the local fork:
//! nothing is declared, deployed or sent to the network.
//!
//! Real in these tests:
//! - the STRK, USDC and xSTRK contracts, with their own code and storage;
//! - the deployed v1 vault and its first vault, as they are on chain;
//! - xSTRK's `convert_to_assets`, before and after a rate rise that xSTRK's
//!   own code computes;
//! - the xSTRK shares: minted by depositing STRK into xSTRK.
//!
//! Made up by the test:
//! - who pays: test accounts get their STRK and USDC by a transfer from a
//!   large holder whose address the test impersonates;
//! - the cause of the rate rise: a donation of STRK to Endur's validator
//!   registry, also from an impersonated holder. On mainnet the same rise
//!   comes from staking rewards over time;
//! - the block time, moved forward so the stored rate is allowed to follow.

use openzeppelin_interfaces::token::erc20::{IERC20Dispatcher, IERC20DispatcherTrait};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_block_timestamp_global,
    start_cheat_caller_address, stop_cheat_caller_address,
};
use starknet::{ContractAddress, get_block_timestamp, get_tx_info};
use winternitz::wots;
use winternitz_vault_v2::interfaces::{
    IQuantumVaultV2Dispatcher, IQuantumVaultV2DispatcherTrait, IQuantumVaultV2SafeDispatcher,
    IQuantumVaultV2SafeDispatcherTrait, IRateSourceDispatcher, IRateSourceDispatcherTrait,
    IV1VaultDispatcher, IV1VaultDispatcherTrait, TokenConfig, TokenKind,
};
use crate::signer::Tree;
use crate::utils::{
    ALICE, BOB, BUYBACK, DAY, EXPIRY, ONE, OWNER, RELAYER, TREASURY, addr, assert_ledger,
    expect_err, expected_split, open, sign_rotate_full, sign_withdraw_full, tree_a, tree_b,
    v2_calldata, zero,
};

pub const MAINNET_CHAIN_ID: felt252 = 'SN_MAIN';

pub const STRK: felt252 = 0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d;
/// Native USDC, issued by Circle on Starknet.
pub const USDC: felt252 = 0x033068f6539f8e6e6b131e6b2b814e6c34a5224bc66947c47dab9dfee93b35fb;
/// Endur's liquid staking share of STRK, an ERC-4626 vault.
pub const XSTRK: felt252 = 0x028d709c875c0ceac3dce7065bec5328186dc89fe254527084d1689910954b0a;
/// Endur's validator registry. STRK it holds counts towards xSTRK's assets.
pub const VALIDATOR_REGISTRY: felt252 =
    0x029edbca81c979decd6ee02205127e8b10c011bca1d337141170095eba690931;
/// The deployed v1 vault and its first vault.
pub const V1_VAULT: felt252 = 0x04c45b7f3e0fa499ef3441c98a6f285093676000c338356c11ba0ab039189666;
pub const V1_FIRST_VAULT_ID: felt252 =
    0x7d97f069e3bed06bb3289c50a1297762e1858f57fd9e90710828701ca0c451e;
/// The tree that vault was opened with, from its `VaultOpened` event (block
/// 19138436). The test proves these values by hashing them to the vault id.
const V1_FIRST_PUB_SEED: felt252 = 0x174c729b299ff586a90d4fe5a138270f56a234532a77edada260612b07cb1ff;
const V1_FIRST_ROOT: felt252 = 0x1ed724c28200e94d6ea6348c26d6edf2b7292c3b3eb3a635100c9ae4cd54254;
const V1_FIRST_H: u32 = 6;

/// Two large holders, impersonated to hand out test balances: Starknet's
/// staking contract (STRK) and a large pool contract (USDC).
const STRK_HOLDER: felt252 = 0x00ca1702e64c81d9a07b86bd2c540188d92a2c73cf5cc0e508d949015e7e84a7;
const USDC_HOLDER: felt252 = 0x00000005dd3d2f4429af886cd1a3b08289dbcea99a294197e9eb43b0e0325b4b;

/// Launch caps: low, the share token lowest.
const STRK_CAP: u256 = 100_000_000_000_000_000_000_000; // 100,000 STRK
const USDC_CAP: u256 = 100_000_000_000; // 100,000 USDC
const XSTRK_CAP: u256 = 20_000_000_000_000_000_000_000; // 20,000 xSTRK

#[starknet::interface]
trait IErc4626<T> {
    fn asset(self: @T) -> ContractAddress;
    fn deposit(ref self: T, assets: u256, receiver: ContractAddress) -> u256;
}

pub fn strk() -> ContractAddress {
    addr(STRK)
}

fn usdc() -> ContractAddress {
    addr(USDC)
}

pub fn xstrk() -> ContractAddress {
    addr(XSTRK)
}

fn erc20(token: ContractAddress) -> IERC20Dispatcher {
    IERC20Dispatcher { contract_address: token }
}

fn v1() -> IV1VaultDispatcher {
    IV1VaultDispatcher { contract_address: addr(V1_VAULT) }
}

fn live_rate() -> u256 {
    IRateSourceDispatcher { contract_address: xstrk() }.convert_to_assets(ONE)
}

/// Moves `amount` of `token` from a holder to `to`, as the holder.
fn give(token: ContractAddress, holder: felt252, to: ContractAddress, amount: u256) {
    let before = erc20(token).balance_of(to);
    start_cheat_caller_address(token, addr(holder));
    assert!(erc20(token).transfer(to, amount));
    stop_cheat_caller_address(token);
    assert_eq!(erc20(token).balance_of(to), before + amount);
}

pub fn give_strk(to: ContractAddress, amount: u256) {
    give(strk(), STRK_HOLDER, to, amount);
}

/// Real xSTRK: `who` deposits `assets` STRK into xSTRK and gets the shares.
pub fn mint_xstrk(who: ContractAddress, assets: u256) -> u256 {
    give_strk(who, assets);
    start_cheat_caller_address(strk(), who);
    erc20(strk()).approve(xstrk(), assets);
    stop_cheat_caller_address(strk());
    start_cheat_caller_address(xstrk(), who);
    let shares = IErc4626Dispatcher { contract_address: xstrk() }.deposit(assets, who);
    stop_cheat_caller_address(xstrk());
    assert_eq!(erc20(xstrk()).balance_of(who), shares);
    shares
}

/// v2 as it would be deployed on mainnet: the real v1 vault, STRK and USDC
/// as plain tokens, xSTRK as the yield token.
pub fn deploy_vault() -> IQuantumVaultV2Dispatcher {
    let class = declare("QuantumVaultV2").unwrap().contract_class();
    let tokens = array![
        TokenConfig {
            token: strk(),
            kind: TokenKind::Plain,
            vault_cap: STRK_CAP,
            global_cap: STRK_CAP * 10,
            early_only: false,
        },
        TokenConfig {
            token: usdc(),
            kind: TokenKind::Plain,
            vault_cap: USDC_CAP,
            global_cap: USDC_CAP * 10,
            early_only: false,
        },
        TokenConfig {
            token: xstrk(),
            kind: TokenKind::Yield4626,
            vault_cap: XSTRK_CAP,
            global_cap: XSTRK_CAP * 5,
            early_only: false,
        },
    ];
    let (address, _) = class.deploy(@v2_calldata(OWNER(), addr(V1_VAULT), tokens)).unwrap();
    let vault = IQuantumVaultV2Dispatcher { contract_address: address };
    start_cheat_caller_address(address, OWNER());
    vault.set_fee_wallets(BUYBACK(), TREASURY());
    stop_cheat_caller_address(address);
    vault
}

pub fn deposit(
    vault: IQuantumVaultV2Dispatcher,
    id: felt252,
    from: ContractAddress,
    token: ContractAddress,
    amount: u256,
) {
    start_cheat_caller_address(token, from);
    erc20(token).approve(vault.contract_address, amount);
    stop_cheat_caller_address(token);
    start_cheat_caller_address(vault.contract_address, from);
    vault.deposit(id, token, amount);
    stop_cheat_caller_address(vault.contract_address);
}

/// Signs for mainnet and submits as the relayer, at the vault's leaf and nonce.
fn withdraw(
    vault: IQuantumVaultV2Dispatcher,
    tree: @Tree,
    id: felt252,
    token: ContractAddress,
    amount: u256,
    min_received: u256,
) {
    let v = vault.contract_address;
    let info = vault.get_vault(id);
    let sig = sign_withdraw_full(
        tree, info.next_leaf, MAINNET_CHAIN_ID, v, id, token, BOB(), amount, min_received, info.nonce,
        EXPIRY,
    );
    start_cheat_caller_address(v, RELAYER());
    vault.withdraw(id, token, BOB(), amount, min_received, EXPIRY, zero(), sig.span());
    stop_cheat_caller_address(v);
}

fn safe(vault: IQuantumVaultV2Dispatcher) -> IQuantumVaultV2SafeDispatcher {
    IQuantumVaultV2SafeDispatcher { contract_address: vault.contract_address }
}

// ---------------------------------------------------------------------------

#[test]
#[fork("MAINNET")]
fn mainnet_fork_v2_deploys_against_the_real_v1_and_the_real_rate() {
    assert_eq!(get_tx_info().unbox().chain_id, MAINNET_CHAIN_ID);
    assert_eq!(IErc4626Dispatcher { contract_address: xstrk() }.asset(), strk());
    let live = live_rate();
    // One xSTRK is worth more than one STRK and less than two.
    assert!(live > ONE && live < 2 * ONE);
    let vault = deploy_vault();
    assert_eq!(vault.v1_vault(), addr(V1_VAULT));
    assert_eq!(vault.get_tokens(), array![strk(), usdc(), xstrk()]);
    // The constructor read the live rate from xSTRK itself.
    let info = vault.get_token_info(xstrk());
    assert_eq!(info.kind, TokenKind::Yield4626);
    assert_eq!((info.rate, info.rate_at), (live, get_block_timestamp()));
    assert_eq!(vault.get_token_info(strk()).rate, 0);
}

/// The guard against the real v1 vault and the real first vault.
#[test]
#[fork("MAINNET")]
#[feature("safe_dispatcher")]
fn mainnet_fork_v1_tree_guard_against_the_real_first_vault() {
    let vault = deploy_vault();
    let v = vault.contract_address;
    let s = safe(vault);

    // The first tree of the real vault: its public values hash to the vault id.
    assert_eq!(wots::key_id(V1_FIRST_PUB_SEED, V1_FIRST_ROOT, V1_FIRST_H), V1_FIRST_VAULT_ID);
    assert_eq!(
        vault.compute_vault_id(V1_FIRST_PUB_SEED, V1_FIRST_ROOT, V1_FIRST_H), V1_FIRST_VAULT_ID,
    );
    let theirs = v1().get_vault(V1_FIRST_VAULT_ID);
    assert!(theirs.exists);
    // It has signed (withdrawals and a rotation), so its nonce is above zero.
    assert!(theirs.nonce >= 4);

    // (1) v2 refuses to open that tree.
    expect_err(s.open_vault(V1_FIRST_PUB_SEED, V1_FIRST_ROOT, V1_FIRST_H), 'V1_TREE');
    // (2) v2 refuses to rotate a v2 vault onto it.
    let mine = tree_a();
    let id = open(vault, @mine);
    let msg = winternitz_vault_v2::hashes::vault_rotate_hash(
        MAINNET_CHAIN_ID, v, id, V1_FIRST_PUB_SEED, V1_FIRST_ROOT, V1_FIRST_H, 0, EXPIRY,
    );
    let sig = crate::signer::sign(@mine, 0, msg);
    expect_err(
        s.rotate_root(id, V1_FIRST_PUB_SEED, V1_FIRST_ROOT, V1_FIRST_H, EXPIRY, sig.span()),
        'V1_TREE',
    );

    // (3) The tree that vault signs with TODAY is another one: the vault was
    // rotated. That tree has its own `key_id`, and v1 has no vault under it.
    assert!(theirs.pub_seed != V1_FIRST_PUB_SEED && theirs.root != V1_FIRST_ROOT);
    let current_id = wots::key_id(theirs.pub_seed, theirs.root, theirs.h);
    assert!(current_id != V1_FIRST_VAULT_ID);
    assert!(!v1().get_vault(current_id).exists);
    // So the guard does NOT catch the current tree. v2 opens it. For rotated
    // v1 trees the separation rests on the signer's derivation path alone.
    assert_eq!(vault.open_vault(theirs.pub_seed, theirs.root, theirs.h), current_id);

    // (4) A tree v1 has never seen opens, and rotates, as usual.
    let next = tree_b();
    let sig = sign_rotate_full(@mine, 1, MAINNET_CHAIN_ID, v, id, @next, 0, EXPIRY);
    vault.rotate_root(id, next.pub_seed, next.root, next.h, EXPIRY, sig.span());
    assert_eq!(vault.get_vault(id).root, next.root);
}

/// Deposit, relayed withdrawal with the fee, replay, and the sweep, with the
/// real STRK and USDC contracts on both sides of the exact balance checks.
#[test]
#[fork("MAINNET")]
#[feature("safe_dispatcher")]
fn mainnet_fork_strk_and_usdc_deposit_withdraw_and_sweep() {
    let vault = deploy_vault();
    let v = vault.contract_address;
    let tree = tree_a();
    let id = open(vault, @tree);
    let cases: Array<(ContractAddress, felt252, u256)> = array![
        (strk(), STRK_HOLDER, 1000 * ONE), (usdc(), USDC_HOLDER, 1_000_000_000),
    ];
    for (token, holder, amount) in cases {
        give(token, holder, ALICE(), amount);
        deposit(vault, id, ALICE(), token, amount);
        assert_eq!(erc20(token).balance_of(v), amount);
        assert_eq!(erc20(token).balance_of(ALICE()), 0);
        assert_eq!(vault.balance_of(id, token), amount);

        let before = erc20(token).balance_of(BOB());
        let take = amount * 4 / 10;
        let fee = take * 25 / 10_000;
        let info = vault.get_vault(id);
        let sig = sign_withdraw_full(
            @tree, info.next_leaf, MAINNET_CHAIN_ID, v, id, token, BOB(), take, take - fee,
            info.nonce, EXPIRY,
        );
        start_cheat_caller_address(v, RELAYER());
        vault.withdraw(id, token, BOB(), take, take - fee, EXPIRY, zero(), sig.span());
        // A replay is refused.
        expect_err(
            safe(vault).withdraw(id, token, BOB(), take, take - fee, EXPIRY, zero(), sig.span()),
            'Vault: leaf already used',
        );
        stop_cheat_caller_address(v);
        assert_eq!(erc20(token).balance_of(BOB()), before + take - fee);
        assert_eq!(erc20(token).balance_of(v), amount - take + fee);
        let token_info = vault.get_token_info(token);
        assert_eq!((token_info.total_deposited, token_info.fees_accrued), (amount - take, fee));
        assert_ledger(vault, token);

        // The sweep pays the two wallets and leaves the vault balances alone.
        let buyback = erc20(token).balance_of(BUYBACK());
        let treasury = erc20(token).balance_of(TREASURY());
        vault.sweep_fees(token);
        assert_eq!(erc20(token).balance_of(BUYBACK()), buyback + fee * 3 / 10);
        assert_eq!(erc20(token).balance_of(TREASURY()), treasury + fee - fee * 3 / 10);
        assert_eq!(erc20(token).balance_of(v), amount - take);
        assert_ledger(vault, token);
    }
    // A signature for another chain is refused on mainnet.
    let info = vault.get_vault(id);
    let sig = sign_withdraw_full(
        @tree, info.next_leaf, 'SN_SEPOLIA', v, id, strk(), BOB(), ONE, 0, info.nonce, EXPIRY,
    );
    expect_err(
        safe(vault).withdraw(id, strk(), BOB(), ONE, 0, EXPIRY, zero(), sig.span()),
        'Vault: invalid signature',
    );
}

/// The whole life of an xSTRK position against the real token: deposit of
/// real shares, a real rise of xSTRK's rate, the poke, and a withdrawal that
/// pays the yield fee out of the gain.
#[test]
#[fork("MAINNET")]
fn mainnet_fork_xstrk_deposit_poke_and_withdraw_with_a_yield_fee() {
    let vault = deploy_vault();
    let v = vault.contract_address;
    let tree = tree_a();
    let id = open(vault, @tree);
    let start = get_block_timestamp();
    let rate0 = live_rate();
    assert_eq!(vault.get_token_info(xstrk()).rate, rate0);

    // Alice turns 1000 STRK into xSTRK at Endur and deposits all the shares.
    let shares = mint_xstrk(ALICE(), 1000 * ONE);
    assert!(shares > 800 * ONE && shares < 1000 * ONE);
    deposit(vault, id, ALICE(), xstrk(), shares);
    assert_eq!(erc20(xstrk()).balance_of(v), shares);
    assert_eq!(vault.balance_of(id, xstrk()), shares);
    // The basis is the value of the shares in STRK at the live rate, rounded
    // up: the 1000 STRK that went in, give or take xSTRK's own rounding.
    let basis = vault.basis_of(id, xstrk());
    assert_eq!(basis, (shares * rate0 + ONE - 1) / ONE);
    assert!(basis > 999 * ONE && basis <= 1000 * ONE + 1);

    // No gain yet: a withdrawal now would pay the withdrawal fee only.
    let quote = vault.quote_withdraw(id, xstrk(), shares / 2, zero());
    assert_eq!(quote.fee_yield, 0);

    // xSTRK's rate rises. One million STRK reaches Endur's validator
    // registry, and xSTRK's own `convert_to_assets` reports about 0.7% more.
    give_strk(addr(VALIDATOR_REGISTRY), 1_000_000 * ONE);
    let rate1 = live_rate();
    assert!(rate1 > rate0 + rate0 * 5 / 1000, "the rate did not rise");
    assert!(rate1 < rate0 + rate0 * 10 / 1000);
    // The vault does not follow by itself, and a withdrawal still sees the
    // old stored rate.
    assert_eq!(vault.get_token_info(xstrk()).rate, rate0);
    assert_eq!(vault.quote_withdraw(id, xstrk(), shares / 2, zero()).fee_yield, 0);
    // A poke in the same block changes nothing: no time, no allowance.
    vault.poke_rate(xstrk());
    assert_eq!(vault.get_token_info(xstrk()).rate, rate0);

    // One day later the stored rate may rise by 0.1%, less than the jump.
    start_cheat_block_timestamp_global(start + DAY);
    vault.poke_rate(xstrk());
    assert_eq!(vault.get_token_info(xstrk()).rate, rate0 + rate0 / 1000);
    // Ten days after that it has room to reach the live rate, and stops there.
    start_cheat_block_timestamp_global(start + 11 * DAY);
    assert_eq!(live_rate(), rate1);
    vault.poke_rate(xstrk());
    let info = vault.get_token_info(xstrk());
    assert_eq!((info.rate, info.rate_at), (rate1, start + 11 * DAY));

    // Half the shares leave. The gain on them pays a tenth, in shares.
    let take = shares / 2;
    let expected = expected_split(take, shares, basis, rate1, true, 25, 1000, 0);
    assert!(expected.fee_yield != 0);
    let quote = vault.quote_withdraw(id, xstrk(), take, zero());
    assert_eq!((quote.fee_withdraw, quote.fee_yield), (expected.fee_withdraw, expected.fee_yield));
    // The fee, in STRK at the stored rate, is at most a tenth of the gain.
    let gain = take * rate1 / ONE - expected.basis_out;
    assert!(quote.fee_yield * rate1 / ONE * 10 <= gain);
    assert!(quote.fee_yield * rate1 / ONE * 10 > gain * 99 / 100);
    withdraw(vault, @tree, id, xstrk(), take, quote.received);
    // The real token moved exactly what was booked.
    assert_eq!(erc20(xstrk()).balance_of(BOB()), quote.received);
    assert_eq!(erc20(xstrk()).balance_of(v), shares - quote.received);
    assert_eq!(vault.balance_of(id, xstrk()), shares - take);
    assert_eq!(vault.basis_of(id, xstrk()), basis - expected.basis_out);
    assert_eq!(
        vault.get_token_info(xstrk()).fees_accrued, expected.fee_withdraw + expected.fee_yield,
    );
    assert_ledger(vault, xstrk());
    // What Bob got is worth more STRK than the half that was put in.
    assert!(quote.received * rate1 / ONE > 500 * ONE);

    // The rest leaves while the contract is paused, and the fees are swept.
    start_cheat_caller_address(v, OWNER());
    vault.pause();
    stop_cheat_caller_address(v);
    let rest = shares - take;
    let quote2 = vault.quote_withdraw(id, xstrk(), rest, zero());
    withdraw(vault, @tree, id, xstrk(), rest, quote2.received);
    assert_eq!(erc20(xstrk()).balance_of(BOB()), quote.received + quote2.received);
    assert_eq!(vault.basis_of(id, xstrk()), 0);
    let fees = vault.get_token_info(xstrk()).fees_accrued;
    vault.sweep_fees(xstrk());
    assert_eq!(
        erc20(xstrk()).balance_of(BUYBACK()) + erc20(xstrk()).balance_of(TREASURY()), fees,
    );
    assert_eq!(erc20(xstrk()).balance_of(v), 0);
}
