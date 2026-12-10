//! Message hashes, docs/SPEC-V2.md section 8. Every hash is bound to a chain
//! id and to the address of the contract that will verify it.
//!
//! The tags end in `_V3`. The v1 vault signs under `_V2` tags and without
//! `min_received`, so a message of one contract can never be read as a
//! message of the other, even for the same vault id, token, recipient,
//! amount, nonce and expiry.

use core::poseidon::poseidon_hash_span;
use starknet::ContractAddress;

/// `Hn('WOTS_VAULT_WITHDRAW_V3', chain_id, vault_address, vault_id, token,
/// recipient, amount.low, amount.high, min_received.low, min_received.high,
/// nonce, expiry)`.
///
/// `amount` is the gross amount that leaves the vault balance. `min_received`
/// is the least the recipient must get after fees. `expiry` is a unix time in
/// seconds: the vault rejects the message once the block timestamp is above it.
pub fn vault_withdraw_hash(
    chain_id: felt252,
    vault_address: ContractAddress,
    vault_id: felt252,
    token: ContractAddress,
    recipient: ContractAddress,
    amount: u256,
    min_received: u256,
    nonce: u64,
    expiry: u64,
) -> felt252 {
    poseidon_hash_span(
        [
            'WOTS_VAULT_WITHDRAW_V3', chain_id, vault_address.into(), vault_id, token.into(),
            recipient.into(), amount.low.into(), amount.high.into(), min_received.low.into(),
            min_received.high.into(), nonce.into(), expiry.into(),
        ]
            .span(),
    )
}

/// `Hn('WOTS_VAULT_ROTATE_V3', chain_id, vault_address, vault_id, new_pub_seed,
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
            'WOTS_VAULT_ROTATE_V3', chain_id, vault_address.into(), vault_id, new_pub_seed,
            new_root, new_h.into(), nonce.into(), expiry.into(),
        ]
            .span(),
    )
}
