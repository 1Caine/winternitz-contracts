//! Message hashes, docs/SPEC.md section 9. Every hash is bound to a chain id
//! and to the address of the contract that will verify it.

use core::poseidon::poseidon_hash_span;
use starknet::ContractAddress;

/// `Hn('WOTS_VAULT_WITHDRAW_V2', chain_id, vault_address, vault_id, token,
/// recipient, amount.low, amount.high, nonce, expiry)`.
///
/// `expiry` is a unix time in seconds. The vault rejects the message once the
/// block timestamp is above it. V2 differs from V1 by the tag and by `expiry`
/// as the last element, so a V1 signature can never be read as a V2 one.
pub fn vault_withdraw_hash(
    chain_id: felt252,
    vault_address: ContractAddress,
    vault_id: felt252,
    token: ContractAddress,
    recipient: ContractAddress,
    amount: u256,
    nonce: u64,
    expiry: u64,
) -> felt252 {
    poseidon_hash_span(
        [
            'WOTS_VAULT_WITHDRAW_V2', chain_id, vault_address.into(), vault_id, token.into(),
            recipient.into(), amount.low.into(), amount.high.into(), nonce.into(), expiry.into(),
        ]
            .span(),
    )
}

/// `Hn('WOTS_VAULT_ROTATE_V2', chain_id, vault_address, vault_id, new_pub_seed,
/// new_root, new_h, nonce, expiry)`. `expiry` as in `vault_withdraw_hash`.
pub fn vault_rotate_hash(
    chain_id: felt252,
    vault_address: ContractAddress,
    vault_id: felt252,
    new_pub_seed: felt252,
    new_root: felt252,
    new_h: u32,
    nonce: u64,
    expiry: u64,
) -> felt252 {
    poseidon_hash_span(
        [
            'WOTS_VAULT_ROTATE_V2', chain_id, vault_address.into(), vault_id, new_pub_seed,
            new_root, new_h.into(), nonce.into(), expiry.into(),
        ]
            .span(),
    )
}

/// `Hn('WOTS_ACCOUNT_TX_V1', chain_id, account_address, tx_hash)`.
pub fn account_tx_hash(
    chain_id: felt252, account_address: ContractAddress, tx_hash: felt252,
) -> felt252 {
    poseidon_hash_span(['WOTS_ACCOUNT_TX_V1', chain_id, account_address.into(), tx_hash].span())
}

/// `Hn('WOTS_ACCOUNT_MSG_V1', chain_id, account_address, message_hash)`.
pub fn account_msg_hash(
    chain_id: felt252, account_address: ContractAddress, message_hash: felt252,
) -> felt252 {
    poseidon_hash_span(
        ['WOTS_ACCOUNT_MSG_V1', chain_id, account_address.into(), message_hash].span(),
    )
}
