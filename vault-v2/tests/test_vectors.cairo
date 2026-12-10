//! Known answers for the two v2 messages, shared with the signer.
//!
//! The signer's test `v3_message_known_answers` (signer/tests/keypath.rs)
//! hashes the same fields in Rust and compares with the same two values
//! (signer/tests/vectors_v3/withdraw.txt and rotate.txt). If the contract and
//! the signer ever disagree on a tag, a field or the order of the fields, one
//! of the two tests fails.

use snforge_std::{ContractClassTrait, DeclareResultTrait, declare, start_cheat_chain_id_global};
use winternitz_vault_v2::hashes;
use winternitz_vault_v2::interfaces::{IQuantumVaultV2Dispatcher, IQuantumVaultV2DispatcherTrait};
use crate::utils::{OWNER, addr, deploy_mock_token, deploy_mock_v1, plain, v2_calldata};

const WITHDRAW_V3: felt252 = 0x7a9f862187ff8135f8d0f3892fe1fdea16c050412b96ec4f578e3c474ff0b0e;
const ROTATE_V3: felt252 = 0x7bf74fe800e87c752c3ce9b9adbd5b0989e090144b492ba6a5043cbe736db84;

const CHAIN: felt252 = 'SN_MAIN';
const VAULT: felt252 = 0x1111;
const VAULT_ID: felt252 = 0x2222;
const TOKEN: felt252 = 0x3333;
const RECIPIENT: felt252 = 0x4444;
const NEW_PUB_SEED: felt252 = 0x5555;
const NEW_ROOT: felt252 = 0x6666;
const AMOUNT: u256 = 1_000_000_000_000_000_000;
const MIN_RECEIVED: u256 = 997_500_000_000_000_000;
const NONCE: u64 = 7;
const EXPIRY: u64 = 1_800_000_000;

#[test]
fn the_hash_functions_give_the_signers_known_answers() {
    assert_eq!(CHAIN, 0x534e5f4d41494e);
    assert_eq!(
        hashes::vault_withdraw_hash(
            CHAIN,
            addr(VAULT),
            VAULT_ID,
            addr(TOKEN),
            addr(RECIPIENT),
            AMOUNT,
            MIN_RECEIVED,
            NONCE,
            EXPIRY,
        ),
        WITHDRAW_V3,
    );
    assert_eq!(
        hashes::vault_rotate_hash(
            CHAIN, addr(VAULT), VAULT_ID, NEW_PUB_SEED, NEW_ROOT, 6, NONCE, EXPIRY,
        ),
        ROTATE_V3,
    );
}

/// The deployed contract signs over its own address and the chain id of the
/// transaction. Placed at the address of the vector, on the chain of the
/// vector, its views return the same two values.
#[test]
fn the_contract_gives_the_signers_known_answers() {
    start_cheat_chain_id_global(CHAIN);
    let class = declare("QuantumVaultV2").unwrap().contract_class();
    let calldata = v2_calldata(OWNER(), deploy_mock_v1(), array![plain(deploy_mock_token())]);
    let (address, _) = class.deploy_at(@calldata, addr(VAULT)).unwrap();
    assert_eq!(address, addr(VAULT));
    let vault = IQuantumVaultV2Dispatcher { contract_address: address };
    assert_eq!(
        vault
            .get_withdraw_hash(
                VAULT_ID, addr(TOKEN), addr(RECIPIENT), AMOUNT, MIN_RECEIVED, NONCE, EXPIRY,
            ),
        WITHDRAW_V3,
    );
    assert_eq!(
        vault.get_rotate_hash(VAULT_ID, NEW_PUB_SEED, NEW_ROOT, 6, NONCE, EXPIRY), ROTATE_V3,
    );
}
