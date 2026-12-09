//! Winternitz: WOTS+ one-time signatures over the Starknet Poseidon (Hades)
//! permutation, combined into an XMSS-style Merkle tree.
//!
//! This crate follows `../docs/SPEC.md` byte for byte. The Cairo verifier in
//! the repository root (`../src`) checks signatures produced here.
//!
//! Layout:
//! - [`hash`]: the two primitives, `hades` and `Hn`.
//! - [`params`]: constants and the address (tweak) encoding.
//! - [`wots`]: digits, chains, one-time keys, sign and verify.
//! - [`tree`]: key tree generation, node cache, authentication paths.
//! - [`seed`]: BIP39 mnemonic to seeds (spec section 8).
//! - [`msg`]: message hash builders (spec section 9).

pub mod hash;
pub mod msg;
pub mod params;
pub mod seed;
pub mod tree;
pub mod wots;

#[cfg(all(feature = "wasm", target_arch = "wasm32"))]
pub mod wasm;

pub use starknet_crypto::Felt;

pub use params::{adrs, LEN, LEN1, LEN2, MAX_H, MIN_H, W};
pub use tree::Tree;
pub use wots::{compute_root, digits, key_id, message_digest, sign, verify, SIG_HEADER_LEN};

/// Errors returned by this crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Tree height outside `MIN_H..=MAX_H`.
    BadHeight,
    /// Leaf index is not below `2^h`.
    LeafOutOfRange,
    /// A serialized node cache has the wrong length or holds a non canonical felt.
    BadNodeCache,
    /// The node cache does not belong to this `(sk_seed, pub_seed)` pair.
    /// Signing refuses to continue, because a signature made against a wrong
    /// root would still burn the one-time key.
    CacheMismatch,
    /// The mnemonic is not a valid 24 word English BIP39 phrase.
    BadMnemonic,
    /// The system random source failed.
    Random,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = match self {
            Error::BadHeight => "tree height must be between 2 and 20",
            Error::LeafOutOfRange => "leaf index is out of range for this tree",
            Error::BadNodeCache => "node cache is malformed",
            Error::CacheMismatch => "node cache does not match the seeds",
            Error::BadMnemonic => "mnemonic must be a valid 24 word English BIP39 phrase",
            Error::Random => "system random source failed",
        };
        f.write_str(s)
    }
}

impl std::error::Error for Error {}
