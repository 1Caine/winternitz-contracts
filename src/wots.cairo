//! WOTS+ signature verification over the Starknet Poseidon permutation with an
//! XMSS-style Merkle tree. Implements docs/SPEC.md sections 1 to 6.
//!
//! This module is pure: no storage, no syscalls. Contracts own the one-time
//! rule (spec section 7) and the message hashes (spec section 9).
//!
//! Gas notes. A naive loop pays more for loop bookkeeping than for hashing, so
//! the hot path is unrolled:
//! - `chain` jumps into a straight run of `hades_permutation` calls, one per
//!   remaining step, and hands unused pre-charged gas back with `redeposit_gas`.
//! - The 65 chain tops are absorbed into the leaf compression sponge as they
//!   are produced, two per permutation, which is exactly `poseidon_hash_span`
//!   over `[adrs, pub_seed, top[0..65]]` without building the array.
//! - Digits come from `u128` division by 16 (one range checked divmod each).

use core::poseidon::{hades_permutation, poseidon_hash_span};

/// Winternitz parameter.
pub const W: u32 = 16;
/// Message digits.
pub const LEN1: u32 = 62;
/// Checksum digits.
pub const LEN2: u32 = 3;
/// Chains per one-time key.
pub const LEN: u32 = 65;
/// Felts before the authentication path: leaf index and 65 chain values.
pub const SIG_HEADER_LEN: u32 = 66;
/// Smallest allowed tree height.
pub const MIN_H: u32 = 2;
/// Largest allowed tree height.
pub const MAX_H: u32 = 20;

const TWO_POW_32: felt252 = 0x100000000;
const TWO_POW_64: felt252 = 0x10000000000000000;
/// adrs type 1 (chain step), shifted into place.
const ADRS_CHAIN: felt252 = 0x1000000000000000000000000;
/// adrs type 2 (leaf compression).
const ADRS_LEAF: felt252 = 0x2000000000000000000000000;
/// adrs type 3 (tree node) with level 1 and index 0.
const ADRS_NODE_LEVEL_1: felt252 = 0x3000000000000000100000000;
/// adrs type 5 (message digest).
const ADRS_DIGEST: felt252 = 0x5000000000000000000000000;
/// Sum of the 62 message digits when every digit is 15.
const MAX_DIGIT_SUM: u128 = 930;

/// True when `h` is an allowed tree height.
pub fn valid_height(h: u32) -> bool {
    h >= MIN_H && h <= MAX_H
}

/// Serialized signature length for a tree of height `h`.
pub fn signature_length(h: u32) -> u32 {
    SIG_HEADER_LEN + h
}

/// `key_id = Hn('WOTS_KEY_V1', pub_seed, root, h)`.
pub fn key_id(pub_seed: felt252, root: felt252, h: u32) -> felt252 {
    poseidon_hash_span(['WOTS_KEY_V1', pub_seed, root, h.into()].span())
}

/// `d = Hn(adrs(5, leaf, 0, 0), pub_seed, root, m)`.
pub fn message_digest(pub_seed: felt252, root: felt252, leaf: u32, msg: felt252) -> felt252 {
    poseidon_hash_span([ADRS_DIGEST + leaf.into() * TWO_POW_64, pub_seed, root, msg].span())
}

/// The leaf index carried by a serialized signature, if it is a `u32`.
pub fn signature_leaf(sig: Span<felt252>) -> Option<u32> {
    match sig.get(0) {
        Some(leaf) => (*leaf.unbox()).try_into(),
        None => None,
    }
}

/// One chain step: `hades(x, pub_seed, adrs).0`.
#[inline(always)]
fn step(x: felt252, ps: felt252, a: felt252) -> felt252 {
    let (out, _, _) = hades_permutation(x, ps, a);
    out
}

// `from_k` applies chain steps k, k + 1, ..., 14. `a` is the address of step 0.

#[inline(always)]
fn from_14(x: felt252, ps: felt252, a: felt252) -> felt252 {
    step(x, ps, a + 14)
}

#[inline(always)]
fn from_13(x: felt252, ps: felt252, a: felt252) -> felt252 {
    from_14(step(x, ps, a + 13), ps, a)
}

#[inline(always)]
fn from_12(x: felt252, ps: felt252, a: felt252) -> felt252 {
    from_13(step(x, ps, a + 12), ps, a)
}

#[inline(always)]
fn from_11(x: felt252, ps: felt252, a: felt252) -> felt252 {
    from_12(step(x, ps, a + 11), ps, a)
}

#[inline(always)]
fn from_10(x: felt252, ps: felt252, a: felt252) -> felt252 {
    from_11(step(x, ps, a + 10), ps, a)
}

#[inline(always)]
fn from_9(x: felt252, ps: felt252, a: felt252) -> felt252 {
    from_10(step(x, ps, a + 9), ps, a)
}

#[inline(always)]
fn from_8(x: felt252, ps: felt252, a: felt252) -> felt252 {
    from_9(step(x, ps, a + 8), ps, a)
}

#[inline(always)]
fn from_7(x: felt252, ps: felt252, a: felt252) -> felt252 {
    from_8(step(x, ps, a + 7), ps, a)
}

#[inline(always)]
fn from_6(x: felt252, ps: felt252, a: felt252) -> felt252 {
    from_7(step(x, ps, a + 6), ps, a)
}

#[inline(always)]
fn from_5(x: felt252, ps: felt252, a: felt252) -> felt252 {
    from_6(step(x, ps, a + 5), ps, a)
}

#[inline(always)]
fn from_4(x: felt252, ps: felt252, a: felt252) -> felt252 {
    from_5(step(x, ps, a + 4), ps, a)
}

#[inline(always)]
fn from_3(x: felt252, ps: felt252, a: felt252) -> felt252 {
    from_4(step(x, ps, a + 3), ps, a)
}

#[inline(always)]
fn from_2(x: felt252, ps: felt252, a: felt252) -> felt252 {
    from_3(step(x, ps, a + 2), ps, a)
}

#[inline(always)]
fn from_1(x: felt252, ps: felt252, a: felt252) -> felt252 {
    from_2(step(x, ps, a + 1), ps, a)
}

#[inline(always)]
fn from_0(x: felt252, ps: felt252, a: felt252) -> felt252 {
    from_1(step(x, ps, a), ps, a)
}

/// `chain(x, leaf, i, digit, 15)`: complete a chain from position `digit` to the top.
/// `a` is `adrs(1, leaf, i, 0)`. A digit of 15 is already the top.
fn chain(x: felt252, ps: felt252, a: felt252, digit: felt252) -> felt252 {
    let top = match digit {
        0 => from_0(x, ps, a),
        1 => from_1(x, ps, a),
        2 => from_2(x, ps, a),
        3 => from_3(x, ps, a),
        4 => from_4(x, ps, a),
        5 => from_5(x, ps, a),
        6 => from_6(x, ps, a),
        7 => from_7(x, ps, a),
        8 => from_8(x, ps, a),
        9 => from_9(x, ps, a),
        10 => from_10(x, ps, a),
        11 => from_11(x, ps, a),
        12 => from_12(x, ps, a),
        13 => from_13(x, ps, a),
        14 => from_14(x, ps, a),
        _ => x,
    };
    // Every arm is charged like the longest one. Give the difference back.
    core::gas::redeposit_gas();
    top
}

type Sponge = (felt252, felt252, felt252);

/// Consumes one byte of the digest: two digits, two chains, one sponge block.
/// `a` is the chain address of the first of the two chains.
#[inline(always)]
fn absorb_pair(
    sponge: Sponge, ref sig: Span<felt252>, ps: felt252, a: felt252, rem: u128, sum: felt252,
) -> (Sponge, u128, felt252) {
    let (rem, d0) = DivRem::div_rem(rem, 16);
    let (rem, d1) = DivRem::div_rem(rem, 16);
    let d0: felt252 = d0.into();
    let d1: felt252 = d1.into();
    let [x0, x1] = (*sig.multi_pop_front::<2>().unwrap()).unbox();
    let t0 = chain(x0, ps, a, d0);
    let t1 = chain(x1, ps, a + TWO_POW_32, d1);
    let (s0, s1, s2) = sponge;
    (hades_permutation(s0 + t0, s1 + t1, s2), rem, sum + d0 + d1)
}

/// Recomputes the tree root from a signature (spec section 6), without the
/// final comparison. `root` is an input because the message digest binds it.
///
/// Returns `None` when the signature is malformed: wrong length for `h`, a
/// height outside 2..=20, or a leaf index that is not below `2^h`.
pub fn compute_root(
    pub_seed: felt252, root: felt252, h: u32, msg: felt252, mut sig: Span<felt252>,
) -> Option<felt252> {
    if h < MIN_H || h > MAX_H || sig.len() != SIG_HEADER_LEN + h {
        return None;
    }
    let leaf_felt = *sig.pop_front().unwrap();
    let leaf: u32 = match leaf_felt.try_into() {
        Some(leaf) => leaf,
        None => { return None; },
    };
    let ps = pub_seed;
    let leaf_shifted = leaf_felt * TWO_POW_64;
    let d: u256 = poseidon_hash_span([ADRS_DIGEST + leaf_shifted, ps, root, msg].span()).into();

    // Leaf compression sponge, first block: (adrs(2, leaf, 0, 0), pub_seed).
    let sponge = hades_permutation(ADRS_LEAF + leaf_shifted, ps, 0);
    // a = adrs(1, leaf, 0, 0). Chain i lives at a + i * 2^32.
    let a = ADRS_CHAIN + leaf_shifted;
    let sum: felt252 = 0;

    // Digits 0..31: the 32 nibbles of d.low, little endian.
    let rem = d.low;
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 0 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 2 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 4 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 6 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 8 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 10 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 12 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 14 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 16 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 18 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 20 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 22 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 24 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 26 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 28 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 30 * TWO_POW_32, rem, sum);
    let _ = rem;
    // Digits 32..61: the low 30 nibbles of d.high. The bits above 2^248 are dropped.
    let rem = d.high;
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 32 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 34 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 36 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 38 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 40 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 42 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 44 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 46 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 48 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 50 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 52 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 54 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 56 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 58 * TWO_POW_32, rem, sum);
    let (sponge, rem, sum) = absorb_pair(sponge, ref sig, ps, a + 60 * TWO_POW_32, rem, sum);
    let _ = rem;

    // Checksum: sum over the 62 message digits of (15 - digit), three digits.
    let sum: u128 = sum.try_into().unwrap();
    let csum = MAX_DIGIT_SUM - sum;
    let (csum, c0) = DivRem::div_rem(csum, 16);
    let (c2, c1) = DivRem::div_rem(csum, 16);
    let [x0, x1, x2] = (*sig.multi_pop_front::<3>().unwrap()).unbox();
    let t0 = chain(x0, ps, a + 62 * TWO_POW_32, c0.into());
    let t1 = chain(x1, ps, a + 63 * TWO_POW_32, c1.into());
    let t2 = chain(x2, ps, a + 64 * TWO_POW_32, c2.into());
    let (s0, s1, s2) = sponge;
    let (s0, s1, s2) = hades_permutation(s0 + t0, s1 + t1, s2);
    // Odd element count: the last element goes in with the padding 1.
    let (leaf_pk, _, _) = hades_permutation(s0 + t2, s1 + 1, s2);

    climb(leaf_pk, ps, leaf, sig)
}

/// Walks the authentication path. `path` holds exactly `h` siblings.
/// `node(level, index, left, right) = Hn(adrs(3, 0, level, index), pub_seed, left, right)`.
fn climb(leaf_pk: felt252, ps: felt252, leaf: u32, mut path: Span<felt252>) -> Option<felt252> {
    let mut node = leaf_pk;
    let mut idx = leaf;
    // adrs(3, 0, level, 0) for the level being produced
    let mut adrs = ADRS_NODE_LEVEL_1;
    loop {
        match path.pop_front() {
            Some(sibling) => {
                let (parent, bit) = DivRem::div_rem(idx, 2);
                let (s0, s1, s2) = hades_permutation(adrs + parent.into(), ps, 0);
                let (s0, s1, s2) = if bit == 0 {
                    hades_permutation(s0 + node, s1 + *sibling, s2)
                } else {
                    hades_permutation(s0 + *sibling, s1 + node, s2)
                };
                // Even element count: one more block holding only the padding 1.
                let (parent_node, _, _) = hades_permutation(s0 + 1, s1, s2);
                node = parent_node;
                idx = parent;
                adrs += TWO_POW_32;
            },
            None => { break; },
        }
    }
    // After h halvings the index is 0 exactly when leaf < 2^h.
    if idx != 0 {
        return None;
    }
    Some(node)
}

/// Verifies a serialized signature `[leaf, sig[0..65], path[0..h]]` over message
/// hash `msg` against the commitment `(pub_seed, root, h)`.
pub fn verify(pub_seed: felt252, root: felt252, h: u32, msg: felt252, sig: Span<felt252>) -> bool {
    match compute_root(pub_seed, root, h, msg, sig) {
        Some(node) => node == root,
        None => false,
    }
}
