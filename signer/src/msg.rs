//! Spec section 9: message hashes.

use starknet_crypto::Felt;

use crate::hash::{hn, short_string};

/// A 256 bit amount as Cairo sees it: two 128 bit halves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct U256 {
    pub low: u128,
    pub high: u128,
}

impl From<u128> for U256 {
    fn from(v: u128) -> Self {
        U256 { low: v, high: 0 }
    }
}

/// `Hn('WOTS_VAULT_WITHDRAW_V2', chain_id, vault_address, vault_id, token,
/// recipient, amount.low, amount.high, nonce, expiry)`.
///
/// `expiry` is a unix time in seconds. The vault rejects the message once the
/// block timestamp is above it.
#[allow(clippy::too_many_arguments)]
pub fn vault_withdraw_hash(
    chain_id: &Felt,
    vault_address: &Felt,
    vault_id: &Felt,
    token: &Felt,
    recipient: &Felt,
    amount: U256,
    nonce: u64,
    expiry: u64,
) -> Felt {
    hn(&[
        short_string("WOTS_VAULT_WITHDRAW_V2"),
        *chain_id,
        *vault_address,
        *vault_id,
        *token,
        *recipient,
        Felt::from(amount.low),
        Felt::from(amount.high),
        Felt::from(nonce),
        Felt::from(expiry),
    ])
}

/// `Hn('WOTS_VAULT_ROTATE_V2', chain_id, vault_address, vault_id,
/// new_pub_seed, new_root, new_h, nonce, expiry)`. `expiry` as in
/// [`vault_withdraw_hash`].
#[allow(clippy::too_many_arguments)]
pub fn vault_rotate_hash(
    chain_id: &Felt,
    vault_address: &Felt,
    vault_id: &Felt,
    new_pub_seed: &Felt,
    new_root: &Felt,
    new_h: u32,
    nonce: u64,
    expiry: u64,
) -> Felt {
    hn(&[
        short_string("WOTS_VAULT_ROTATE_V2"),
        *chain_id,
        *vault_address,
        *vault_id,
        *new_pub_seed,
        *new_root,
        Felt::from(new_h),
        Felt::from(nonce),
        Felt::from(expiry),
    ])
}

/// `Hn('WOTS_ACCOUNT_TX_V1', chain_id, account_address, tx_hash)`.
pub fn account_tx_hash(chain_id: &Felt, account_address: &Felt, tx_hash: &Felt) -> Felt {
    hn(&[short_string("WOTS_ACCOUNT_TX_V1"), *chain_id, *account_address, *tx_hash])
}

/// `Hn('WOTS_ACCOUNT_MSG_V1', chain_id, account_address, message_hash)`.
pub fn account_msg_hash(chain_id: &Felt, account_address: &Felt, message_hash: &Felt) -> Felt {
    hn(&[short_string("WOTS_ACCOUNT_MSG_V1"), *chain_id, *account_address, *message_hash])
}
