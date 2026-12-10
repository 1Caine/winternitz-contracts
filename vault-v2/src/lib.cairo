//! Quantum Vault v2 (docs/SPEC-V2.md).
//!
//! - `hashes`: the message hashes of spec section 8.
//! - `interfaces`: the public interface and its types.
//! - `vault`: `QuantumVaultV2`.
//!
//! The signature scheme is `winternitz::wots` of the root package, unchanged.

pub mod hashes;
pub mod interfaces;
pub mod vault;
