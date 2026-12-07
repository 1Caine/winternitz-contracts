//! Fork tests against Starknet MAINNET with the real token contracts
//! (hardening list, item 10). The fork is configured in Scarb.toml
//! (`MAINNET`). Everything runs in the local fork: nothing is deployed,
//! declared or sent to the network.
//!
//! Tokens:
//! - STRK and ETH, the two fee tokens.
//! - USDC, native, issued by Circle on Starknet. Symbol "USDC", name "USDC",
//!   6 decimals. This is the one the vault should list.
//! - USDC.e, the older token bridged from Ethereum through StarkGate. On
//!   chain its symbol is the short string 'USDC' and its name 'USD Coin'
//!   (the ".e" is only a label used by wallets and explorers), 6 decimals.
//!
//! Test balances are created with the `set_balance` cheat code, then checked
//! through the token's own `balance_of`, so a wrong storage layout would fail
//! the test instead of passing silently.

use openzeppelin_interfaces::token::erc20::{
    IERC20Dispatcher, IERC20DispatcherTrait, IERC20MetadataDispatcher,
    IERC20MetadataDispatcherTrait,
};
use snforge_std::{
    ContractClassTrait, CustomToken, DeclareResultTrait, Token, declare, set_balance,
    start_cheat_block_timestamp_global, start_cheat_caller_address, stop_cheat_caller_address,
};
use starknet::{ContractAddress, get_block_timestamp, get_tx_info};
use winternitz::interfaces::{
    IQuantumVaultDispatcher, IQuantumVaultDispatcherTrait, IQuantumVaultSafeDispatcher,
    IQuantumVaultSafeDispatcherTrait, TokenConfig,
};
use crate::signer::Tree;
use crate::utils::{
    ALICE, BOB, EXPIRY, OWNER, RELAYER, addr, expect_err, sign_rotate_full, sign_withdraw_full,
    tree_a, tree_b, vault_calldata,
};

pub const MAINNET_CHAIN_ID: felt252 = 'SN_MAIN';
const SEPOLIA_CHAIN_ID: felt252 = 'SN_SEPOLIA';

pub const STRK: felt252 = 0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d;
pub const ETH: felt252 = 0x049d36570d4e46f48e99674bd3fcc84644ddd6b96f7c741b1562b82f9e004dc7;
/// Native USDC, issued by Circle on Starknet.
pub const USDC: felt252 = 0x033068f6539f8e6e6b131e6b2b814e6c34a5224bc66947c47dab9dfee93b35fb;
/// Bridged USDC from Ethereum (StarkGate), shown as USDC.e by wallets.
pub const USDC_E: felt252 = 0x053c91253bc9682c04929ca02ed00b3e423f6710d2ee7e0d5ebb06f3ecf368a8;

/// Metadata of the older tokens, which return short strings and not ByteArrays.
#[starknet::interface]
trait IFeltMetadata<T> {
    fn name(self: @T) -> felt252;
    fn symbol(self: @T) -> felt252;
    fn decimals(self: @T) -> u8;
}

fn strk() -> ContractAddress {
    addr(STRK)
}

fn eth() -> ContractAddress {
    addr(ETH)
}

fn usdc() -> ContractAddress {
    addr(USDC)
}

fn usdc_e() -> ContractAddress {
    addr(USDC_E)
}

fn usdc_cheat() -> Token {
    // Circle's contract keeps balances in a storage map named `balances`.
    Token::Custom(
        CustomToken { contract_address: usdc(), balances_variable_selector: selector!("balances") },
    )
}

fn usdc_e_cheat() -> Token {
    // The StarkGate token keeps balances in `ERC20_balances`.
    Token::Custom(
        CustomToken {
            contract_address: usdc_e(), balances_variable_selector: selector!("ERC20_balances"),
        },
    )
}

fn erc20(token: ContractAddress) -> IERC20Dispatcher {
    IERC20Dispatcher { contract_address: token }
}

const STRK_CAP: u256 = 100_000_000_000_000_000_000_000; // 100,000 STRK
const ETH_CAP: u256 = 50_000_000_000_000_000_000; // 50 ETH
const USDC_CAP: u256 = 100_000_000_000; // 100,000 USDC

/// The vault as it would be deployed on mainnet, with both USDC tokens listed
/// so that each of them is exercised.
fn deploy_vault() -> IQuantumVaultDispatcher {
    let class = declare("QuantumVault").unwrap().contract_class();
    let calldata = vault_calldata(
        OWNER(),
        array![
            TokenConfig { token: strk(), vault_cap: STRK_CAP, global_cap: STRK_CAP * 10 },
            TokenConfig { token: eth(), vault_cap: ETH_CAP, global_cap: ETH_CAP * 10 },
            TokenConfig { token: usdc(), vault_cap: USDC_CAP, global_cap: USDC_CAP * 10 },
            TokenConfig { token: usdc_e(), vault_cap: USDC_CAP, global_cap: USDC_CAP * 10 },
        ],
    );
    let (address, _) = class.deploy(@calldata).unwrap();
    IQuantumVaultDispatcher { contract_address: address }
}

/// Gives `who` exactly `amount` of the token and checks it through the token.
fn fund(who: ContractAddress, token: ContractAddress, cheat: Token, amount: u256) {
    set_balance(who, amount, cheat);
    assert_eq!(erc20(token).balance_of(who), amount);
}

fn deposit(
    vault: IQuantumVaultDispatcher,
    vault_id: felt252,
    from: ContractAddress,
    token: ContractAddress,
    amount: u256,
) {
    start_cheat_caller_address(token, from);
    erc20(token).approve(vault.contract_address, amount);
    stop_cheat_caller_address(token);
    start_cheat_caller_address(vault.contract_address, from);
    vault.deposit(vault_id, token, amount);
    stop_cheat_caller_address(vault.contract_address);
}

fn sign_w(
    tree: @Tree,
    leaf: u32,
    v: ContractAddress,
    vault_id: felt252,
    token: ContractAddress,
    amount: u256,
    nonce: u64,
    expiry: u64,
) -> Array<felt252> {
    sign_withdraw_full(
        tree, leaf, MAINNET_CHAIN_ID, v, vault_id, token, BOB(), amount, nonce, expiry,
    )
}

#[test]
#[fork("MAINNET")]
fn mainnet_fork_chain_and_tokens_are_the_real_ones() {
    assert_eq!(get_tx_info().unbox().chain_id, MAINNET_CHAIN_ID);
    // a recent block: mainnet time, well past 2026-01-01
    assert!(get_block_timestamp() > 1_767_225_600);

    let strk_meta = IERC20MetadataDispatcher { contract_address: strk() };
    assert_eq!(strk_meta.symbol(), "STRK");
    assert_eq!(strk_meta.name(), "Starknet Token");
    assert_eq!(strk_meta.decimals(), 18);
    let eth_meta = IERC20MetadataDispatcher { contract_address: eth() };
    assert_eq!(eth_meta.symbol(), "ETH");
    assert_eq!(eth_meta.name(), "Ether");
    assert_eq!(eth_meta.decimals(), 18);

    // native USDC (Circle)
    let usdc_meta = IERC20MetadataDispatcher { contract_address: usdc() };
    assert_eq!(usdc_meta.symbol(), "USDC");
    assert_eq!(usdc_meta.name(), "USDC");
    assert_eq!(usdc_meta.decimals(), 6);

    // bridged USDC.e (StarkGate): short strings, and no ".e" on chain
    let bridged = IFeltMetadataDispatcher { contract_address: usdc_e() };
    assert_eq!(bridged.symbol(), 'USDC');
    assert_eq!(bridged.name(), 'USD Coin');
    assert_eq!(bridged.decimals(), 6);

    // four different contracts, each with real supply
    assert!(usdc() != usdc_e());
    assert!(erc20(strk()).total_supply() > 0);
    assert!(erc20(eth()).total_supply() > 0);
    assert!(erc20(usdc()).total_supply() > 1_000_000_000_000); // over 1M USDC
    assert!(erc20(usdc_e()).total_supply() > 1_000_000_000_000); // over 1M USDC.e
}

#[test]
#[fork("MAINNET")]
fn mainnet_fork_vault_lists_exactly_the_four_tokens() {
    let vault = deploy_vault();
    assert_eq!(vault.get_tokens(), array![strk(), eth(), usdc(), usdc_e()]);
    assert_eq!(vault.owner(), OWNER());
    assert!(!vault.is_paused());
    let info = vault.get_token_info(usdc());
    assert!(info.allowed);
    assert_eq!(info.vault_cap, USDC_CAP);
    assert_eq!(info.global_cap, USDC_CAP * 10);
    assert_eq!(info.total_deposited, 0);
}

/// Deposit, relayed withdraw, replay, second withdraw and the vault's own
/// token balance, for one real token. The contract's balance checks around
/// `transfer_from` and `transfer` run against the real token code here.
fn vault_round_trip(token: ContractAddress, cheat: Token, amount: u256) {
    let vault = deploy_vault();
    let v = vault.contract_address;
    let tree = tree_a();
    let vault_id = vault.open_vault(tree.pub_seed, tree.root, tree.h);

    fund(ALICE(), token, cheat, amount);
    let vault_before = erc20(token).balance_of(v);
    deposit(vault, vault_id, ALICE(), token, amount);
    assert_eq!(erc20(token).balance_of(ALICE()), 0);
    assert_eq!(erc20(token).balance_of(v), vault_before + amount);
    assert_eq!(vault.balance_of(vault_id, token), amount);
    assert_eq!(vault.get_token_info(token).total_deposited, amount);

    // a relayer submits a withdraw of 40% to Bob, valid for ten more minutes
    let expiry = get_block_timestamp() + 600;
    let part = amount * 2 / 5;
    let bob_before = erc20(token).balance_of(BOB());
    let sig = sign_w(@tree, 0, v, vault_id, token, part, 0, expiry);
    start_cheat_caller_address(v, RELAYER());
    vault.withdraw(vault_id, token, BOB(), part, expiry, sig.span());
    assert_eq!(erc20(token).balance_of(BOB()), bob_before + part);
    assert_eq!(erc20(token).balance_of(RELAYER()), 0);
    assert_eq!(vault.balance_of(vault_id, token), amount - part);

    // the same signature again
    let safe = IQuantumVaultSafeDispatcher { contract_address: v };
    replay_fails(safe, vault_id, token, part, expiry, sig.span());

    // the rest, with the next leaf and nonce
    let rest = amount - part;
    let sig = sign_w(@tree, 1, v, vault_id, token, rest, 1, expiry);
    vault.withdraw(vault_id, token, BOB(), rest, expiry, sig.span());
    assert_eq!(erc20(token).balance_of(BOB()), bob_before + amount);
    assert_eq!(erc20(token).balance_of(v), vault_before);
    assert_eq!(vault.balance_of(vault_id, token), 0);
    assert_eq!(vault.get_token_info(token).total_deposited, 0);
}

#[feature("safe_dispatcher")]
fn replay_fails(
    safe: IQuantumVaultSafeDispatcher,
    vault_id: felt252,
    token: ContractAddress,
    amount: u256,
    expiry: u64,
    sig: Span<felt252>,
) {
    expect_err(safe.withdraw(vault_id, token, BOB(), amount, expiry, sig), 'Vault: leaf already used');
}

#[test]
#[fork("MAINNET")]
fn mainnet_fork_vault_round_trip_strk() {
    vault_round_trip(strk(), Token::STRK, 1_500_000_000_000_000_000_000); // 1,500 STRK
}

#[test]
#[fork("MAINNET")]
fn mainnet_fork_vault_round_trip_eth() {
    vault_round_trip(eth(), Token::ETH, 2_500_000_000_000_000_000); // 2.5 ETH
}

#[test]
#[fork("MAINNET")]
fn mainnet_fork_vault_round_trip_native_usdc() {
    vault_round_trip(usdc(), usdc_cheat(), 12_345_670_000); // 12,345.67 USDC
}

#[test]
#[fork("MAINNET")]
fn mainnet_fork_vault_round_trip_bridged_usdc_e() {
    vault_round_trip(usdc_e(), usdc_e_cheat(), 12_345_670_000); // 12,345.67 USDC.e
}

#[test]
#[fork("MAINNET")]
#[feature("safe_dispatcher")]
fn mainnet_fork_caps_pause_and_rotation_with_real_tokens() {
    let vault = deploy_vault();
    let v = vault.contract_address;
    let safe = IQuantumVaultSafeDispatcher { contract_address: v };
    let tree = tree_a();
    let new_tree = tree_b();
    let vault_id = vault.open_vault(tree.pub_seed, tree.root, tree.h);

    // the per vault cap holds for real USDC
    fund(ALICE(), usdc(), usdc_cheat(), USDC_CAP + 1);
    start_cheat_caller_address(usdc(), ALICE());
    erc20(usdc()).approve(v, USDC_CAP + 1);
    stop_cheat_caller_address(usdc());
    start_cheat_caller_address(v, ALICE());
    expect_err(safe.deposit(vault_id, usdc(), USDC_CAP + 1), 'Vault: vault cap exceeded');
    vault.deposit(vault_id, usdc(), USDC_CAP);
    stop_cheat_caller_address(v);

    // four tokens in one vault. The two USDC tokens are booked separately.
    fund(ALICE(), usdc_e(), usdc_e_cheat(), 7_000_000);
    deposit(vault, vault_id, ALICE(), usdc_e(), 7_000_000);
    fund(ALICE(), strk(), Token::STRK, 1000);
    deposit(vault, vault_id, ALICE(), strk(), 1000);
    fund(ALICE(), eth(), Token::ETH, 2000);
    deposit(vault, vault_id, ALICE(), eth(), 2000);
    assert_eq!(vault.balance_of(vault_id, usdc()), USDC_CAP);
    assert_eq!(vault.balance_of(vault_id, usdc_e()), 7_000_000);

    // the owner pauses and sets every cap to zero: deposits stop,
    // withdrawals and rotation do not
    start_cheat_caller_address(v, OWNER());
    vault.pause();
    vault.set_caps(usdc(), 0, 0);
    vault.set_caps(usdc_e(), 0, 0);
    vault.set_caps(strk(), 0, 0);
    vault.set_caps(eth(), 0, 0);
    stop_cheat_caller_address(v);
    fund(ALICE(), strk(), Token::STRK, 10);
    start_cheat_caller_address(strk(), ALICE());
    erc20(strk()).approve(v, 10);
    stop_cheat_caller_address(strk());
    start_cheat_caller_address(v, ALICE());
    expect_err(safe.deposit(vault_id, strk(), 10), 'Vault: paused');
    stop_cheat_caller_address(v);

    let sig = sign_w(@tree, 0, v, vault_id, usdc(), 5_000_000, 0, EXPIRY);
    let bob_before = erc20(usdc()).balance_of(BOB());
    vault.withdraw(vault_id, usdc(), BOB(), 5_000_000, EXPIRY, sig.span());
    assert_eq!(erc20(usdc()).balance_of(BOB()), bob_before + 5_000_000);

    // A signature for native USDC does not move the bridged token.
    let sig = sign_w(@tree, 1, v, vault_id, usdc(), 7_000_000, 1, EXPIRY);
    expect_err(
        safe.withdraw(vault_id, usdc_e(), BOB(), 7_000_000, EXPIRY, sig.span()),
        'Vault: invalid signature',
    );

    // rotate to a new tree with the last leaf of the old one, still paused
    let sig = sign_rotate_full(@tree, 3, MAINNET_CHAIN_ID, v, vault_id, @new_tree, 1, EXPIRY);
    vault.rotate_root(vault_id, new_tree.pub_seed, new_tree.root, new_tree.h, EXPIRY, sig.span());
    assert_eq!(vault.get_vault(vault_id).root, new_tree.root);

    // the old tree is out, the new tree empties the vault
    let old = sign_w(@tree, 1, v, vault_id, eth(), 2000, 2, EXPIRY);
    expect_err(
        safe.withdraw(vault_id, eth(), BOB(), 2000, EXPIRY, old.span()), 'Vault: invalid signature',
    );
    let bob_eth = erc20(eth()).balance_of(BOB());
    let sig = sign_w(@new_tree, 0, v, vault_id, eth(), 2000, 2, EXPIRY);
    vault.withdraw(vault_id, eth(), BOB(), 2000, EXPIRY, sig.span());
    assert_eq!(erc20(eth()).balance_of(BOB()), bob_eth + 2000);
    let bob_strk = erc20(strk()).balance_of(BOB());
    let sig = sign_w(@new_tree, 1, v, vault_id, strk(), 1000, 3, EXPIRY);
    vault.withdraw(vault_id, strk(), BOB(), 1000, EXPIRY, sig.span());
    assert_eq!(erc20(strk()).balance_of(BOB()), bob_strk + 1000);
    let bob_e = erc20(usdc_e()).balance_of(BOB());
    let sig = sign_w(@new_tree, 2, v, vault_id, usdc_e(), 7_000_000, 4, EXPIRY);
    vault.withdraw(vault_id, usdc_e(), BOB(), 7_000_000, EXPIRY, sig.span());
    assert_eq!(erc20(usdc_e()).balance_of(BOB()), bob_e + 7_000_000);
    assert_eq!(erc20(usdc_e()).balance_of(v), 0);
    assert_eq!(erc20(strk()).balance_of(v), 0);
    assert_eq!(erc20(eth()).balance_of(v), 0);
    assert_eq!(erc20(usdc()).balance_of(v), USDC_CAP - 5_000_000);
}

#[test]
#[fork("MAINNET")]
#[feature("safe_dispatcher")]
fn mainnet_fork_expiry_against_real_block_time() {
    let vault = deploy_vault();
    let v = vault.contract_address;
    let safe = IQuantumVaultSafeDispatcher { contract_address: v };
    let tree = tree_a();
    let new_tree = tree_b();
    let vault_id = vault.open_vault(tree.pub_seed, tree.root, tree.h);
    fund(ALICE(), usdc(), usdc_cheat(), 1_000_000);
    deposit(vault, vault_id, ALICE(), usdc(), 1_000_000);

    let now = get_block_timestamp();
    // signed an hour ago with ten minutes of validity
    let stale = sign_w(@tree, 0, v, vault_id, usdc(), 1_000_000, 0, now - 3000);
    expect_err(
        safe.withdraw(vault_id, usdc(), BOB(), 1_000_000, now - 3000, stale.span()),
        'Vault: signature expired',
    );
    let stale_rot = sign_rotate_full(
        @tree, 0, MAINNET_CHAIN_ID, v, vault_id, @new_tree, 0, now - 1,
    );
    expect_err(
        safe
            .rotate_root(
                vault_id, new_tree.pub_seed, new_tree.root, new_tree.h, now - 1, stale_rot.span(),
            ),
        'Vault: signature expired',
    );
    // valid until this very second
    let bob_before = erc20(usdc()).balance_of(BOB());
    let fresh = sign_w(@tree, 0, v, vault_id, usdc(), 400_000, 0, now);
    vault.withdraw(vault_id, usdc(), BOB(), 400_000, now, fresh.span());
    assert_eq!(erc20(usdc()).balance_of(BOB()), bob_before + 400_000);
    // ten minutes of validity, presented eleven minutes later
    let short = sign_w(@tree, 1, v, vault_id, usdc(), 600_000, 1, now + 600);
    start_cheat_block_timestamp_global(now + 660);
    expect_err(
        safe.withdraw(vault_id, usdc(), BOB(), 600_000, now + 600, short.span()),
        'Vault: signature expired',
    );
    // the funds are not stuck: a new signature with a later expiry pays
    let renewed = sign_w(@tree, 1, v, vault_id, usdc(), 600_000, 1, now + 3600);
    vault.withdraw(vault_id, usdc(), BOB(), 600_000, now + 3600, renewed.span());
    assert_eq!(erc20(usdc()).balance_of(BOB()), bob_before + 1_000_000);
}

#[test]
#[fork("MAINNET")]
#[feature("safe_dispatcher")]
fn mainnet_fork_rejects_signatures_made_for_sepolia() {
    // The same vault address, vault id, token address, amount, nonce and
    // expiry, signed for Sepolia. STRK and ETH have the same address on both
    // networks, so the chain id is the only thing that tells them apart.
    let vault = deploy_vault();
    let v = vault.contract_address;
    let safe = IQuantumVaultSafeDispatcher { contract_address: v };
    let tree = tree_a();
    let new_tree = tree_b();
    let vault_id = vault.open_vault(tree.pub_seed, tree.root, tree.h);
    fund(ALICE(), strk(), Token::STRK, 5000);
    deposit(vault, vault_id, ALICE(), strk(), 5000);

    let sepolia = sign_withdraw_full(
        @tree, 0, SEPOLIA_CHAIN_ID, v, vault_id, strk(), BOB(), 5000, 0, EXPIRY,
    );
    expect_err(
        safe.withdraw(vault_id, strk(), BOB(), 5000, EXPIRY, sepolia.span()),
        'Vault: invalid signature',
    );
    let sepolia_rot = sign_rotate_full(
        @tree, 0, SEPOLIA_CHAIN_ID, v, vault_id, @new_tree, 0, EXPIRY,
    );
    expect_err(
        safe
            .rotate_root(
                vault_id, new_tree.pub_seed, new_tree.root, new_tree.h, EXPIRY, sepolia_rot.span(),
            ),
        'Vault: invalid signature',
    );
    // The view gives the mainnet hash, and a signature over it pays.
    assert_eq!(
        vault.get_withdraw_hash(vault_id, strk(), BOB(), 5000, 0, EXPIRY),
        winternitz::hashes::vault_withdraw_hash(
            MAINNET_CHAIN_ID, v, vault_id, strk(), BOB(), 5000, 0, EXPIRY,
        ),
    );
    let bob_before = erc20(strk()).balance_of(BOB());
    let mainnet = sign_w(@tree, 0, v, vault_id, strk(), 5000, 0, EXPIRY);
    vault.withdraw(vault_id, strk(), BOB(), 5000, EXPIRY, mainnet.span());
    assert_eq!(erc20(strk()).balance_of(BOB()), bob_before + 5000);
}
