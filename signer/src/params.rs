//! Spec sections 2 and 3: parameters and addresses (tweaks).

use starknet_crypto::Felt;

/// Winternitz parameter, 4 bits per digit.
pub const W: u32 = 16;
/// Message digits (248 bits).
pub const LEN1: usize = 62;
/// Checksum digits (max checksum 62 * 15 = 930 < 4096).
pub const LEN2: usize = 3;
/// Chains per one-time key.
pub const LEN: usize = LEN1 + LEN2;
/// Smallest allowed tree height.
pub const MIN_H: u32 = 2;
/// Largest allowed tree height.
pub const MAX_H: u32 = 20;

/// Address type: one chain step.
pub const ADRS_CHAIN: u32 = 1;
/// Address type: leaf compression.
pub const ADRS_LEAF: u32 = 2;
/// Address type: tree node.
pub const ADRS_NODE: u32 = 3;
/// Address type: secret element.
pub const ADRS_SECRET: u32 = 4;
/// Address type: message digest.
pub const ADRS_DIGEST: u32 = 5;

/// `adrs(type, leaf, a, b) = type * 2^96 + leaf * 2^64 + a * 2^32 + b`.
#[inline]
pub fn adrs(ty: u32, leaf: u32, a: u32, b: u32) -> Felt {
    Felt::from(adrs_u128(ty, leaf, a, b))
}

/// The address as a plain integer.
#[inline]
pub fn adrs_u128(ty: u32, leaf: u32, a: u32, b: u32) -> u128 {
    ((ty as u128) << 96) | ((leaf as u128) << 64) | ((a as u128) << 32) | (b as u128)
}

/// True when `h` is an allowed tree height.
#[inline]
pub fn valid_height(h: u32) -> bool {
    (MIN_H..=MAX_H).contains(&h)
}
