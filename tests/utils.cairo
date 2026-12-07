//! Shared helpers for the contract tests.

use core::poseidon::poseidon_hash_span;
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_caller_address,
    start_cheat_chain_id_global, stop_cheat_caller_address,
};
use starknet::ContractAddress;
use winternitz::hashes;
use winternitz::interfaces::{
    IQuantumVaultDispatcher, IQuantumVaultDispatcherTrait, IQuantumVaultSafeDispatcher, TokenConfig,
};
use openzeppelin_interfaces::token::erc20::{IERC20Dispatcher, IERC20DispatcherTrait};
use crate::mocks::{IMintableDispatcher, IMintableDispatcherTrait};
use crate::signer;
use crate::signer::Tree;
use crate::vectors::basic;

pub const CHAIN_ID: felt252 = 'SN_SEPOLIA';
pub const OTHER_CHAIN_ID: felt252 = 'SN_MAIN';

pub fn addr(value: felt252) -> ContractAddress {
    value.try_into().unwrap()
}

pub fn OWNER() -> ContractAddress {
    addr('owner')
}

pub fn ALICE() -> ContractAddress {
    addr('alice')
}

pub fn BOB() -> ContractAddress {
    addr('bob')
}

pub fn RELAYER() -> ContractAddress {
    addr('relayer')
}

/// Checks that a call reverted and that `expected` is in the panic data.
pub fn expect_err<T, +Drop<T>>(result: Result<T, Array<felt252>>, expected: felt252) {
    match result {
        Ok(_) => panic!("call did not revert"),
        Err(data) => {
            let mut found = false;
            for item in data.span() {
                if *item == expected {
                    found = true;
                }
            }
            if !found {
                panic!("wrong revert reason: {:?}", data);
            }
        },
    }
}

/// The h = 2 tree of the Rust vectors (account 0, tree 2), without redoing keygen.
pub fn tree_a() -> Tree {
    let t = basic::tree_h2();
    signer::tree_from_nodes(t.sk_seed, t.pub_seed, t.h, basic::tree_h2_nodes())
}

/// A second and third h = 2 tree, generated in Cairo from test seeds.
pub fn tree_b() -> Tree {
    signer::keygen('test sk seed b', poseidon_hash_span(['WOTS_PUB_V1', 'test sk seed b'].span()), 2)
}

pub fn tree_c() -> Tree {
    signer::keygen('test sk seed c', poseidon_hash_span(['WOTS_PUB_V1', 'test sk seed c'].span()), 2)
}

/// An h = 4 tree, for the 90% tests.
pub fn tree_h4() -> Tree {
    signer::keygen('test sk seed d', poseidon_hash_span(['WOTS_PUB_V1', 'test sk seed d'].span()), 4)
}

pub fn deploy_mock_token() -> ContractAddress {
    let class = declare("MockERC20").unwrap().contract_class();
    let (address, _) = class.deploy(@array![]).unwrap();
    address
}

pub fn vault_calldata(owner: ContractAddress, tokens: Array<TokenConfig>) -> Array<felt252> {
    let mut calldata = array![];
    owner.serialize(ref calldata);
    tokens.serialize(ref calldata);
    calldata
}

pub const VAULT_CAP: u256 = 1_000_000;
pub const GLOBAL_CAP: u256 = 3_000_000;

#[derive(Drop, Copy)]
pub struct Setup {
    pub vault: IQuantumVaultDispatcher,
    pub safe: IQuantumVaultSafeDispatcher,
    pub token: ContractAddress,
    pub token2: ContractAddress,
}

/// Sepolia chain id, a vault with two mock tokens, owner `OWNER()`.
pub fn setup() -> Setup {
    start_cheat_chain_id_global(CHAIN_ID);
    let token = deploy_mock_token();
    let token2 = deploy_mock_token();
    let class = declare("QuantumVault").unwrap().contract_class();
    let calldata = vault_calldata(
        OWNER(),
        array![
            TokenConfig { token, vault_cap: VAULT_CAP, global_cap: GLOBAL_CAP },
            TokenConfig { token: token2, vault_cap: VAULT_CAP, global_cap: GLOBAL_CAP },
        ],
    );
    let (address, _) = class.deploy(@calldata).unwrap();
    Setup {
        vault: IQuantumVaultDispatcher { contract_address: address },
        safe: IQuantumVaultSafeDispatcher { contract_address: address },
        token,
        token2,
    }
}

/// Mints `amount` to `from`, approves the vault and deposits into `vault_id`.
pub fn fund_and_deposit(
    vault: IQuantumVaultDispatcher,
    token: ContractAddress,
    vault_id: felt252,
    from: ContractAddress,
    amount: u256,
) {
    IMintableDispatcher { contract_address: token }.mint(from, amount);
    start_cheat_caller_address(token, from);
    IERC20Dispatcher { contract_address: token }.approve(vault.contract_address, amount);
    stop_cheat_caller_address(token);
    start_cheat_caller_address(vault.contract_address, from);
    vault.deposit(vault_id, token, amount);
    stop_cheat_caller_address(vault.contract_address);
}

pub fn balance(token: ContractAddress, account: ContractAddress) -> u256 {
    IERC20Dispatcher { contract_address: token }.balance_of(account)
}

/// Opens a vault for `tree` and returns its id.
pub fn open(vault: IQuantumVaultDispatcher, tree: @Tree) -> felt252 {
    vault.open_vault(*tree.pub_seed, *tree.root, *tree.h)
}

/// Default expiry of the test signatures: 2100-01-01, far above any block
/// time a test or a fork sees.
pub const EXPIRY: u64 = 4_102_444_800;

/// Signs a withdraw with every field of the message chosen by the caller.
pub fn sign_withdraw_full(
    tree: @Tree,
    leaf: u32,
    chain_id: felt252,
    vault: ContractAddress,
    vault_id: felt252,
    token: ContractAddress,
    recipient: ContractAddress,
    amount: u256,
    nonce: u64,
    expiry: u64,
) -> Array<felt252> {
    let msg = hashes::vault_withdraw_hash(
        chain_id, vault, vault_id, token, recipient, amount, nonce, expiry,
    );
    signer::sign(tree, leaf, msg)
}

/// Signs a withdraw for the given chain id, expiry `EXPIRY`.
pub fn sign_withdraw_for(
    tree: @Tree,
    leaf: u32,
    chain_id: felt252,
    vault: ContractAddress,
    vault_id: felt252,
    token: ContractAddress,
    recipient: ContractAddress,
    amount: u256,
    nonce: u64,
) -> Array<felt252> {
    sign_withdraw_full(
        tree, leaf, chain_id, vault, vault_id, token, recipient, amount, nonce, EXPIRY,
    )
}

/// Signs a withdraw for the test chain, expiry `EXPIRY`.
pub fn sign_withdraw(
    tree: @Tree,
    leaf: u32,
    vault: ContractAddress,
    vault_id: felt252,
    token: ContractAddress,
    recipient: ContractAddress,
    amount: u256,
    nonce: u64,
) -> Array<felt252> {
    sign_withdraw_for(tree, leaf, CHAIN_ID, vault, vault_id, token, recipient, amount, nonce)
}

/// Signs a withdraw for the test chain with the given expiry.
pub fn sign_withdraw_until(
    tree: @Tree,
    leaf: u32,
    vault: ContractAddress,
    vault_id: felt252,
    token: ContractAddress,
    recipient: ContractAddress,
    amount: u256,
    nonce: u64,
    expiry: u64,
) -> Array<felt252> {
    sign_withdraw_full(
        tree, leaf, CHAIN_ID, vault, vault_id, token, recipient, amount, nonce, expiry,
    )
}

/// Signs a root rotation with every field of the message chosen by the caller.
pub fn sign_rotate_full(
    tree: @Tree,
    leaf: u32,
    chain_id: felt252,
    vault: ContractAddress,
    vault_id: felt252,
    new_tree: @Tree,
    nonce: u64,
    expiry: u64,
) -> Array<felt252> {
    let msg = hashes::vault_rotate_hash(
        chain_id, vault, vault_id, *new_tree.pub_seed, *new_tree.root, *new_tree.h, nonce, expiry,
    );
    signer::sign(tree, leaf, msg)
}

/// Signs a root rotation for the test chain, expiry `EXPIRY`.
pub fn sign_rotate(
    tree: @Tree, leaf: u32, vault: ContractAddress, vault_id: felt252, new_tree: @Tree, nonce: u64,
) -> Array<felt252> {
    sign_rotate_full(tree, leaf, CHAIN_ID, vault, vault_id, new_tree, nonce, EXPIRY)
}

/// A vault with the given allowlist, owner `OWNER()`, on the test chain.
pub fn deploy_vault_with(tokens: Array<TokenConfig>) -> IQuantumVaultDispatcher {
    start_cheat_chain_id_global(CHAIN_ID);
    let class = declare("QuantumVault").unwrap().contract_class();
    let (address, _) = class.deploy(@vault_calldata(OWNER(), tokens)).unwrap();
    IQuantumVaultDispatcher { contract_address: address }
}

pub fn safe(vault: IQuantumVaultDispatcher) -> IQuantumVaultSafeDispatcher {
    IQuantumVaultSafeDispatcher { contract_address: vault.contract_address }
}

/// True when `target` has an entry point with this selector.
pub fn has_entry_point(target: ContractAddress, selector: felt252) -> bool {
    match starknet::syscalls::call_contract_syscall(target, selector, [].span()) {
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

/// Makes `who` the caller of every following call to the vault.
pub fn as_caller(vault: IQuantumVaultDispatcher, who: ContractAddress) {
    start_cheat_caller_address(vault.contract_address, who);
}
