//! Fork tests against Starknet Sepolia with the real STRK, ETH and USDC
//! token contracts. The fork is configured in Scarb.toml (`SEPOLIA`).
//!
//! Test balances are created with the `set_balance` cheat code, then checked
//! through the token's own `balance_of`, so a wrong storage layout would fail
//! the test instead of passing silently.

use openzeppelin_interfaces::token::erc20::{
    IERC20Dispatcher, IERC20DispatcherTrait, IERC20MetadataDispatcher,
    IERC20MetadataDispatcherTrait,
};
use snforge_std::signature::stark_curve::{StarkCurveKeyPairImpl, StarkCurveSignerImpl};
use snforge_std::signature::KeyPairTrait;
use snforge_std::{
    CheatSpan, ContractClassTrait, CustomToken, DeclareResultTrait, Token, cheat_caller_address,
    declare, set_balance, start_cheat_caller_address, start_cheat_signature,
    start_cheat_transaction_hash, start_cheat_transaction_version, stop_cheat_caller_address,
};
use starknet::account::Call;
use starknet::{ContractAddress, VALIDATED, get_tx_info};
use winternitz::hashes;
use winternitz::interfaces::{
    IQuantumVaultDispatcher, IQuantumVaultDispatcherTrait, IQuantumVaultSafeDispatcher,
    IQuantumVaultSafeDispatcherTrait, IWinternitzAccountDispatcher,
    IWinternitzAccountDispatcherTrait, Mode, TokenConfig,
};
use crate::signer;
use crate::signer::Tree;
use crate::utils::{
    ALICE, BOB, CHAIN_ID, EXPIRY, OWNER, RELAYER, addr, expect_err, sign_rotate, sign_withdraw,
    tree_a, tree_b, vault_calldata,
};

pub const STRK: felt252 = 0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d;
pub const ETH: felt252 = 0x049d36570d4e46f48e99674bd3fcc84644ddd6b96f7c741b1562b82f9e004dc7;
/// Native USDC on Starknet Sepolia (not the older bridged USDC).
pub const USDC: felt252 = 0x0512feac6339ff7889822cb5aa2a86c848e9d392bb0e3e237c008674feed8343;

fn strk() -> ContractAddress {
    addr(STRK)
}

fn eth() -> ContractAddress {
    addr(ETH)
}

fn usdc() -> ContractAddress {
    addr(USDC)
}

fn usdc_token() -> Token {
    Token::Custom(
        CustomToken {
            // The USDC contract keeps balances in a storage map named `balances`.
            contract_address: usdc(), balances_variable_selector: selector!("balances"),
        },
    )
}

fn erc20(token: ContractAddress) -> IERC20Dispatcher {
    IERC20Dispatcher { contract_address: token }
}

const STRK_CAP: u256 = 100_000_000_000_000_000_000_000; // 100,000 STRK
const ETH_CAP: u256 = 50_000_000_000_000_000_000; // 50 ETH
const USDC_CAP: u256 = 100_000_000_000; // 100,000 USDC

fn deploy_vault() -> IQuantumVaultDispatcher {
    let class = declare("QuantumVault").unwrap().contract_class();
    let calldata = vault_calldata(
        OWNER(),
        array![
            TokenConfig { token: strk(), vault_cap: STRK_CAP, global_cap: STRK_CAP * 10 },
            TokenConfig { token: eth(), vault_cap: ETH_CAP, global_cap: ETH_CAP * 10 },
            TokenConfig { token: usdc(), vault_cap: USDC_CAP, global_cap: USDC_CAP * 10 },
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

#[test]
#[fork("SEPOLIA")]
fn fork_chain_and_tokens_are_the_real_ones() {
    assert_eq!(get_tx_info().unbox().chain_id, CHAIN_ID);
    let strk = IERC20MetadataDispatcher { contract_address: strk() };
    assert_eq!(strk.symbol(), "STRK");
    assert_eq!(strk.decimals(), 18);
    let eth = IERC20MetadataDispatcher { contract_address: eth() };
    assert_eq!(eth.symbol(), "ETH");
    assert_eq!(eth.decimals(), 18);
    let usdc = IERC20MetadataDispatcher { contract_address: usdc() };
    assert_eq!(usdc.symbol(), "USDC");
    assert_eq!(usdc.decimals(), 6);
    // real tokens with real supply
    assert!(erc20(strk.contract_address).total_supply() > 0);
    assert!(erc20(eth.contract_address).total_supply() > 0);
    assert!(erc20(usdc.contract_address).total_supply() > 0);
}

/// Deposit, relayed withdraw, replay, second withdraw and the vault's own
/// token balance, for one real token.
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

    // a relayer submits a withdraw of 40% to Bob
    let part = amount * 2 / 5;
    let bob_before = erc20(token).balance_of(BOB());
    let sig = sign_withdraw(@tree, 0, v, vault_id, token, BOB(), part, 0);
    start_cheat_caller_address(v, RELAYER());
    vault.withdraw(vault_id, token, BOB(), part, EXPIRY, sig.span());
    assert_eq!(erc20(token).balance_of(BOB()), bob_before + part);
    assert_eq!(erc20(token).balance_of(RELAYER()), 0);
    assert_eq!(vault.balance_of(vault_id, token), amount - part);

    // the same signature again
    let safe = IQuantumVaultSafeDispatcher { contract_address: v };
    replay_fails(safe, vault_id, token, part, sig.span());

    // the rest, with the next leaf and nonce
    let rest = amount - part;
    let sig = sign_withdraw(@tree, 1, v, vault_id, token, BOB(), rest, 1);
    vault.withdraw(vault_id, token, BOB(), rest, EXPIRY, sig.span());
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
    sig: Span<felt252>,
) {
    expect_err(safe.withdraw(vault_id, token, BOB(), amount, EXPIRY, sig), 'Vault: leaf already used');
}

#[test]
#[fork("SEPOLIA")]
fn fork_vault_round_trip_strk() {
    vault_round_trip(strk(), Token::STRK, 1_500_000_000_000_000_000_000); // 1,500 STRK
}

#[test]
#[fork("SEPOLIA")]
fn fork_vault_round_trip_eth() {
    vault_round_trip(eth(), Token::ETH, 2_500_000_000_000_000_000); // 2.5 ETH
}

#[test]
#[fork("SEPOLIA")]
fn fork_vault_round_trip_usdc() {
    vault_round_trip(usdc(), usdc_token(), 12_345_670_000); // 12,345.67 USDC
}

#[test]
#[fork("SEPOLIA")]
#[feature("safe_dispatcher")]
fn fork_caps_pause_and_rotation_with_real_tokens() {
    let vault = deploy_vault();
    let v = vault.contract_address;
    let safe = IQuantumVaultSafeDispatcher { contract_address: v };
    let tree = tree_a();
    let new_tree = tree_b();
    let vault_id = vault.open_vault(tree.pub_seed, tree.root, tree.h);

    // the per vault cap holds for real USDC
    fund(ALICE(), usdc(), usdc_token(), USDC_CAP + 1);
    start_cheat_caller_address(usdc(), ALICE());
    erc20(usdc()).approve(v, USDC_CAP + 1);
    stop_cheat_caller_address(usdc());
    start_cheat_caller_address(v, ALICE());
    expect_err(safe.deposit(vault_id, usdc(), USDC_CAP + 1), 'Vault: vault cap exceeded');
    vault.deposit(vault_id, usdc(), USDC_CAP);
    stop_cheat_caller_address(v);

    // three tokens in one vault
    fund(ALICE(), strk(), Token::STRK, 1000);
    deposit(vault, vault_id, ALICE(), strk(), 1000);
    fund(ALICE(), eth(), Token::ETH, 2000);
    deposit(vault, vault_id, ALICE(), eth(), 2000);

    // the owner pauses: deposits stop, withdrawals and rotation do not
    start_cheat_caller_address(v, OWNER());
    vault.pause();
    stop_cheat_caller_address(v);
    fund(ALICE(), strk(), Token::STRK, 10);
    start_cheat_caller_address(strk(), ALICE());
    erc20(strk()).approve(v, 10);
    stop_cheat_caller_address(strk());
    start_cheat_caller_address(v, ALICE());
    expect_err(safe.deposit(vault_id, strk(), 10), 'Vault: paused');
    stop_cheat_caller_address(v);

    let sig = sign_withdraw(@tree, 0, v, vault_id, usdc(), BOB(), 5_000_000, 0);
    let bob_before = erc20(usdc()).balance_of(BOB());
    vault.withdraw(vault_id, usdc(), BOB(), 5_000_000, EXPIRY, sig.span());
    assert_eq!(erc20(usdc()).balance_of(BOB()), bob_before + 5_000_000);

    // rotate to a new tree with the last leaf of the old one, still paused
    let sig = sign_rotate(@tree, 3, v, vault_id, @new_tree, 1);
    vault.rotate_root(vault_id, new_tree.pub_seed, new_tree.root, new_tree.h, EXPIRY, sig.span());
    assert_eq!(vault.get_vault(vault_id).root, new_tree.root);

    // the old tree is out, the new tree moves the ETH and STRK
    let old = sign_withdraw(@tree, 1, v, vault_id, eth(), BOB(), 2000, 2);
    expect_err(safe.withdraw(vault_id, eth(), BOB(), 2000, EXPIRY, old.span()), 'Vault: invalid signature');
    let bob_eth = erc20(eth()).balance_of(BOB());
    let sig = sign_withdraw(@new_tree, 0, v, vault_id, eth(), BOB(), 2000, 2);
    vault.withdraw(vault_id, eth(), BOB(), 2000, EXPIRY, sig.span());
    assert_eq!(erc20(eth()).balance_of(BOB()), bob_eth + 2000);
    let bob_strk = erc20(strk()).balance_of(BOB());
    let sig = sign_withdraw(@new_tree, 1, v, vault_id, strk(), BOB(), 1000, 3);
    vault.withdraw(vault_id, strk(), BOB(), 1000, EXPIRY, sig.span());
    assert_eq!(erc20(strk()).balance_of(BOB()), bob_strk + 1000);
}

fn pq_part(tree: @Tree, leaf: u32, account: ContractAddress, tx_hash: felt252) -> Array<felt252> {
    signer::sign(tree, leaf, hashes::account_tx_hash(CHAIN_ID, account, tx_hash))
}

/// A Dual mode account pays real STRK: validation with both signatures, then
/// execution of a transfer on the real token contract.
#[test]
#[fork("SEPOLIA")]
fn fork_dual_account_moves_real_strk() {
    let key = KeyPairTrait::<felt252, felt252>::from_secret_key('fork test ec secret');
    let tree = tree_a();
    let class = declare("WinternitzAccount").unwrap().contract_class();
    let mut calldata = array![key.public_key, tree.pub_seed, tree.root, tree.h.into()];
    Mode::Dual.serialize(ref calldata);
    let (a, _) = class.deploy(@calldata).unwrap();
    let account = IWinternitzAccountDispatcher { contract_address: a };
    fund(a, strk(), Token::STRK, 5_000_000_000_000_000_000);

    let amount: u256 = 1_250_000_000_000_000_000;
    let mut transfer = array![];
    BOB().serialize(ref transfer);
    amount.serialize(ref transfer);
    let call = Call { to: strk(), selector: selector!("transfer"), calldata: transfer.span() };

    let tx_hash = 'fork tx hash';
    let (r, s) = key.sign(tx_hash).unwrap();
    let mut sig = array![r, s];
    for x in pq_part(@tree, 0, a, tx_hash) {
        sig.append(x);
    }
    start_cheat_transaction_version(a, 3);
    start_cheat_transaction_hash(a, tx_hash);
    start_cheat_signature(a, sig.span());
    cheat_caller_address(a, addr(0), CheatSpan::TargetCalls(1));
    assert_eq!(account.__validate__(array![call]), VALIDATED);
    assert_eq!(account.get_pq_key().next_leaf, 1);

    let bob_before = erc20(strk()).balance_of(BOB());
    cheat_caller_address(a, addr(0), CheatSpan::TargetCalls(1));
    let results = account.__execute__(array![call]);
    assert_eq!(*results.at(0), [1].span());
    assert_eq!(erc20(strk()).balance_of(BOB()), bob_before + amount);
    assert_eq!(erc20(strk()).balance_of(a), 5_000_000_000_000_000_000 - amount);
}
