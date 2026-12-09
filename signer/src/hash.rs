//! Spec section 1: the two primitives.

use starknet_crypto::{poseidon_hash_many, poseidon_permute_comp, Felt};

/// `hades(a, b, c).0`: output 0 of the Starknet Poseidon permutation.
/// Matches Cairo `core::poseidon::hades_permutation(a, b, c)` output 0.
#[inline]
pub fn hades0(a: Felt, b: Felt, c: Felt) -> Felt {
    let mut state = [a, b, c];
    poseidon_permute_comp(&mut state);
    state[0]
}

/// Full Hades permutation, all three outputs. Used for cross checks.
pub fn hades(a: Felt, b: Felt, c: Felt) -> [Felt; 3] {
    let mut state = [a, b, c];
    poseidon_permute_comp(&mut state);
    state
}

/// `Hn(x_0..x_n)`: Starknet `poseidon_hash_span`.
#[inline]
pub fn hn(values: &[Felt]) -> Felt {
    poseidon_hash_many(values)
}

/// A Cairo short string (ASCII, big endian) as one felt.
pub fn short_string(s: &str) -> Felt {
    assert!(s.len() <= 31 && s.is_ascii(), "short string must be at most 31 ASCII bytes");
    Felt::from_bytes_be_slice(s.as_bytes())
}
