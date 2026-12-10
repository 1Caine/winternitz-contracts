//! Shared helpers for the v2 contract tests.

use core::poseidon::poseidon_hash_span;
use openzeppelin_interfaces::token::erc20::{IERC20Dispatcher, IERC20DispatcherTrait};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_block_timestamp_global,
    start_cheat_caller_address, start_cheat_chain_id_global, stop_cheat_caller_address,
};
use starknet::ContractAddress;
use winternitz::interfaces::{
    IQuantumVaultDispatcher as IV1Dispatcher, TokenConfig as V1TokenConfig,
};
use winternitz_vault_v2::hashes;
use winternitz_vault_v2::interfaces::{
    IQuantumVaultV2Dispatcher, IQuantumVaultV2DispatcherTrait, IQuantumVaultV2SafeDispatcher,
    TokenConfig, TokenKind,
};
use crate::mocks::{
    IMintableDispatcher, IMintableDispatcherTrait, ITestTokenDispatcher, ITestTokenDispatcherTrait,
};
use crate::signer;
use crate::signer::Tree;

pub const CHAIN_ID: felt252 = 'SN_SEPOLIA';
pub const OTHER_CHAIN_ID: felt252 = 'SN_MAIN';

/// Block time at the start of every test.
pub const T0: u64 = 1_800_000_000;
pub const DAY: u64 = 86_400;
/// Default expiry of the test signatures: 2100-01-01.
pub const EXPIRY: u64 = 4_102_444_800;
/// One whole token with 18 decimals, and the unit of a yield token's rate.
pub const ONE: u256 = 1_000_000_000_000_000_000;

pub const VAULT_CAP: u256 = 1_000_000_000_000_000_000_000_000;
pub const GLOBAL_CAP: u256 = 3_000_000_000_000_000_000_000_000;
/// Supply of the test $WOTS: one billion tokens.
pub const WOTS_SUPPLY: u256 = 1_000_000_000_000_000_000_000_000_000;
/// 0.01% and 0.1% of that supply.
pub const TIER1: u256 = 100_000_000_000_000_000_000_000;
pub const TIER2: u256 = 1_000_000_000_000_000_000_000_000;

pub fn addr(value: felt252) -> ContractAddress {
    value.try_into().unwrap()
}

pub fn zero() -> ContractAddress {
    addr(0)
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

pub fn CAROL() -> ContractAddress {
    addr('carol')
}

pub fn RELAYER() -> ContractAddress {
    addr('relayer')
}

pub fn BUYBACK() -> ContractAddress {
    addr('buyback wallet')
}

pub fn TREASURY() -> ContractAddress {
    addr('treasury wallet')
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

/// Checks that a call reverted, whatever the reason.
pub fn expect_any_err<T, +Drop<T>>(result: Result<T, Array<felt252>>) {
    if result.is_ok() {
        panic!("call did not revert");
    }
}

fn test_tree(tag: felt252, h: u32) -> Tree {
    signer::keygen(tag, poseidon_hash_span(['WOTS_PUB_V1', tag].span()), h)
}

/// Three h = 2 trees: leaves 0, 1, 2 withdraw, leaf 3 only rotates.
pub fn tree_a() -> Tree {
    test_tree('v2 test sk seed a', 2)
}

pub fn tree_b() -> Tree {
    test_tree('v2 test sk seed b', 2)
}

pub fn tree_c() -> Tree {
    test_tree('v2 test sk seed c', 2)
}

/// An h = 4 tree, for longer sequences and the 90% tests.
pub fn tree_h4() -> Tree {
    test_tree('v2 test sk seed d', 4)
}

/// A second h = 4 tree: a stranger's key of the right shape.
pub fn tree_h4_other() -> Tree {
    test_tree('v2 test sk seed e', 4)
}

/// The tree number `index` of a family, h = 2.
pub fn tree_n(index: u32) -> Tree {
    test_tree(poseidon_hash_span(['v2 tree', index.into()].span()), 2)
}

pub fn deploy_mock_token() -> ContractAddress {
    let class = declare("MockERC20").unwrap().contract_class();
    let (address, _) = class.deploy(@array![]).unwrap();
    address
}

pub fn deploy_test_token() -> ContractAddress {
    let class = declare("TestToken").unwrap().contract_class();
    let (address, _) = class.deploy(@array![]).unwrap();
    address
}

pub fn deploy_mock_v1() -> ContractAddress {
    let class = declare("MockV1").unwrap().contract_class();
    let (address, _) = class.deploy(@array![]).unwrap();
    address
}

/// The real v1 vault class, built from the root package's sources.
pub fn deploy_v1(tokens: Array<V1TokenConfig>) -> IV1Dispatcher {
    let class = declare("QuantumVault").unwrap().contract_class();
    let mut calldata = array![];
    OWNER().serialize(ref calldata);
    tokens.serialize(ref calldata);
    let (address, _) = class.deploy(@calldata).unwrap();
    IV1Dispatcher { contract_address: address }
}

pub fn v2_calldata(
    owner: ContractAddress, v1: ContractAddress, tokens: Array<TokenConfig>,
) -> Array<felt252> {
    let mut calldata = array![];
    owner.serialize(ref calldata);
    v1.serialize(ref calldata);
    tokens.serialize(ref calldata);
    calldata
}

pub fn deploy_v2(v1: ContractAddress, tokens: Array<TokenConfig>) -> IQuantumVaultV2Dispatcher {
    let class = declare("QuantumVaultV2").unwrap().contract_class();
    let (address, _) = class.deploy(@v2_calldata(OWNER(), v1, tokens)).unwrap();
    IQuantumVaultV2Dispatcher { contract_address: address }
}

pub fn plain(token: ContractAddress) -> TokenConfig {
    TokenConfig {
        token, kind: TokenKind::Plain, vault_cap: VAULT_CAP, global_cap: GLOBAL_CAP, early_only: false,
    }
}

pub fn yield_token(token: ContractAddress) -> TokenConfig {
    TokenConfig {
        token,
        kind: TokenKind::Yield4626,
        vault_cap: VAULT_CAP,
        global_cap: GLOBAL_CAP,
        early_only: false,
    }
}

#[derive(Drop, Copy)]
pub struct Setup {
    pub vault: IQuantumVaultV2Dispatcher,
    pub safe: IQuantumVaultV2SafeDispatcher,
    /// The real v1 vault that `vault` was given.
    pub v1: IV1Dispatcher,
    /// Two plain tokens with standard allowances.
    pub token: ContractAddress,
    pub token2: ContractAddress,
    /// A yield token (`TestToken`) whose rate the test controls.
    pub xtoken: ContractAddress,
    /// The $WOTS token. Not set on the vault until `with_wots`.
    pub wots: ContractAddress,
}

/// Test chain id, time `T0`, a real v1 vault, and a v2 vault with two plain
/// tokens and one yield token, owner `OWNER()`. No $WOTS token and no fee
/// wallets are set: that is the state right after deployment.
pub fn setup() -> Setup {
    start_cheat_chain_id_global(CHAIN_ID);
    start_cheat_block_timestamp_global(T0);
    let token = deploy_mock_token();
    let token2 = deploy_mock_token();
    let xtoken = deploy_test_token();
    let wots = deploy_mock_token();
    let v1 = deploy_v1(
        array![
            V1TokenConfig { token, vault_cap: VAULT_CAP, global_cap: GLOBAL_CAP },
            V1TokenConfig { token: token2, vault_cap: VAULT_CAP, global_cap: GLOBAL_CAP },
        ],
    );
    let vault = deploy_v2(
        v1.contract_address, array![plain(token), plain(token2), yield_token(xtoken)],
    );
    Setup {
        vault,
        safe: IQuantumVaultV2SafeDispatcher { contract_address: vault.contract_address },
        v1,
        token,
        token2,
        xtoken,
        wots,
    }
}

/// `setup()` plus the $WOTS token (supply `WOTS_SUPPLY`, held by `OWNER()`)
/// and both fee wallets.
pub fn setup_full() -> Setup {
    let s = setup();
    with_wots(s);
    as_caller(s.vault.contract_address, OWNER());
    s.vault.set_fee_wallets(BUYBACK(), TREASURY());
    stop_cheat_caller_address(s.vault.contract_address);
    s
}

pub fn with_wots(s: Setup) {
    IMintableDispatcher { contract_address: s.wots }.mint(OWNER(), WOTS_SUPPLY);
    as_caller(s.vault.contract_address, OWNER());
    s.vault.set_wots_token(s.wots);
    stop_cheat_caller_address(s.vault.contract_address);
}

pub fn safe(vault: IQuantumVaultV2Dispatcher) -> IQuantumVaultV2SafeDispatcher {
    IQuantumVaultV2SafeDispatcher { contract_address: vault.contract_address }
}

/// Makes `who` the caller of every following call to `target`.
pub fn as_caller(target: ContractAddress, who: ContractAddress) {
    start_cheat_caller_address(target, who);
}

pub fn set_time(now: u64) {
    start_cheat_block_timestamp_global(now);
}

pub fn balance(token: ContractAddress, account: ContractAddress) -> u256 {
    IERC20Dispatcher { contract_address: token }.balance_of(account)
}

pub fn xt(token: ContractAddress) -> ITestTokenDispatcher {
    ITestTokenDispatcher { contract_address: token }
}

/// Opens a vault for `tree` and returns its id.
pub fn open(vault: IQuantumVaultV2Dispatcher, tree: @Tree) -> felt252 {
    vault.open_vault(*tree.pub_seed, *tree.root, *tree.h)
}

/// Mints `amount` of a standard token to `from`, approves the vault and deposits.
pub fn fund_and_deposit(
    vault: IQuantumVaultV2Dispatcher,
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

/// The same for a `TestToken`, which has no allowances.
pub fn fund_and_deposit_x(
    vault: IQuantumVaultV2Dispatcher,
    token: ContractAddress,
    vault_id: felt252,
    from: ContractAddress,
    amount: u256,
) {
    xt(token).mint(from, amount);
    start_cheat_caller_address(vault.contract_address, from);
    vault.deposit(vault_id, token, amount);
    stop_cheat_caller_address(vault.contract_address);
}

/// Gives `staker` `amount` $WOTS out of the owner's supply and stakes it on `vault_id`.
pub fn fund_and_stake(s: Setup, vault_id: felt252, staker: ContractAddress, amount: u256) {
    let wots = IERC20Dispatcher { contract_address: s.wots };
    start_cheat_caller_address(s.wots, OWNER());
    wots.transfer(staker, amount);
    stop_cheat_caller_address(s.wots);
    start_cheat_caller_address(s.wots, staker);
    wots.approve(s.vault.contract_address, amount);
    stop_cheat_caller_address(s.wots);
    start_cheat_caller_address(s.vault.contract_address, staker);
    s.vault.stake(vault_id, amount);
    stop_cheat_caller_address(s.vault.contract_address);
}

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
    min_received: u256,
    nonce: u64,
    expiry: u64,
) -> Array<felt252> {
    let msg = hashes::vault_withdraw_hash(
        chain_id, vault, vault_id, token, recipient, amount, min_received, nonce, expiry,
    );
    signer::sign(tree, leaf, msg)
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
    min_received: u256,
    nonce: u64,
) -> Array<felt252> {
    sign_withdraw_full(
        tree, leaf, CHAIN_ID, vault, vault_id, token, recipient, amount, min_received, nonce, EXPIRY,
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

/// Signs and submits a withdrawal as `RELAYER()`: leaf and nonce are read
/// from the vault, expiry is `EXPIRY`.
pub fn withdraw_as_relayer(
    vault: IQuantumVaultV2Dispatcher,
    tree: @Tree,
    vault_id: felt252,
    token: ContractAddress,
    recipient: ContractAddress,
    amount: u256,
    min_received: u256,
    staker: ContractAddress,
) {
    let info = vault.get_vault(vault_id);
    let sig = sign_withdraw(
        tree,
        info.next_leaf,
        vault.contract_address,
        vault_id,
        token,
        recipient,
        amount,
        min_received,
        info.nonce,
    );
    start_cheat_caller_address(vault.contract_address, RELAYER());
    vault.withdraw(vault_id, token, recipient, amount, min_received, EXPIRY, staker, sig.span());
    stop_cheat_caller_address(vault.contract_address);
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

/// The ledger invariant of spec section 5.6 for one vault token, in its
/// strict form: nothing was sent to the contract outside `deposit`, so the
/// contract holds exactly what the vaults and the fee ledger add up to.
pub fn assert_ledger(vault: IQuantumVaultV2Dispatcher, token: ContractAddress) {
    let info = vault.get_token_info(token);
    assert_eq!(
        balance(token, vault.contract_address),
        info.total_deposited + info.fees_accrued,
        "ledger: contract balance != deposits + fees",
    );
}

/// The same for the $WOTS token: the contract holds exactly what is staked.
pub fn assert_stake_ledger(vault: IQuantumVaultV2Dispatcher) {
    let wots = vault.get_wots();
    assert_eq!(
        balance(wots.token, vault.contract_address), wots.total_staked, "ledger: stake mismatch",
    );
}

/// Calls `schedule_fees` as the owner.
pub fn schedule(
    vault: IQuantumVaultV2Dispatcher, w_bps: u16, y_bps: u16, age: u64, tier1: u32, tier2: u32,
) {
    start_cheat_caller_address(vault.contract_address, OWNER());
    vault.schedule_fees(w_bps, y_bps, age, tier1, tier2);
    stop_cheat_caller_address(vault.contract_address);
}

/// What the test expects a withdrawal to split into.
#[derive(Drop, Copy, PartialEq, Debug)]
pub struct Expected {
    pub fee_withdraw: u256,
    pub fee_yield: u256,
    pub received: u256,
    pub basis_out: u256,
}

/// The fee formulas of spec sections 5.1 and 5.2, written out once more in
/// the test, straight from the spec text and in plain u256 arithmetic.
/// `rate == 0` with `basis == 0` describes a plain token.
pub fn expected_split(
    amount: u256,
    balance: u256,
    basis: u256,
    rate: u256,
    is_yield: bool,
    w_fee_bps: u256,
    y_fee_bps: u256,
    discount: u256,
) -> Expected {
    let w_bps = w_fee_bps * (10_000 - discount) / 10_000;
    let fee_withdraw = amount * w_bps / 10_000;
    if !is_yield {
        return Expected { fee_withdraw, fee_yield: 0, received: amount - fee_withdraw, basis_out: 0 };
    }
    let product = basis * amount;
    let mut basis_out = product / balance;
    if basis_out * balance != product {
        basis_out += 1;
    }
    let mut fee_yield = 0;
    if rate != 0 {
        let value_out = amount * rate / ONE;
        if value_out > basis_out {
            let y_bps = y_fee_bps * (10_000 - discount) / 10_000;
            fee_yield = ((value_out - basis_out) * y_bps / 10_000) * ONE / rate;
        }
    }
    Expected { fee_withdraw, fee_yield, received: amount - fee_withdraw - fee_yield, basis_out }
}
