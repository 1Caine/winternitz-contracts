//! Winternitz: hash-based post-quantum signatures on Starknet.
//!
//! - `wots`: pure WOTS+ / XMSS-style verification (docs/SPEC.md sections 1 to 6).
//! - `hashes`: the message hashes of spec section 9.
//! - `interfaces`: public interfaces and shared types.
//! - `vault`: `QuantumVault`, token custody behind a hash-based key.
//! - `account`: `WinternitzAccount`, an SRC6 account with EC, dual and PQ modes.

pub mod account;
pub mod hashes;
pub mod interfaces;
pub mod vault;
pub mod wots;
