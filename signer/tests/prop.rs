//! Property tests.

mod common;

use common::shared_h4;
use proptest::prelude::*;
use wots::seed;
use wots::{compute_root, digits, sign, verify, Felt, Tree, LEN, LEN1, SIG_HEADER_LEN};

/// Any field element (32 random bytes reduced mod p).
fn felt() -> impl Strategy<Value = Felt> {
    any::<[u8; 32]>().prop_map(|b| Felt::from_bytes_be(&b))
}

/// A non zero field element.
fn nonzero() -> impl Strategy<Value = Felt> {
    felt().prop_filter("non zero", |f| *f != Felt::ZERO)
}

/// Digits back to the 248 bit value they came from.
fn from_message_digits(d: &[u8]) -> Felt {
    let mut be = [0u8; 32];
    for k in 0..31 {
        be[31 - k] = d[2 * k] | (d[2 * k + 1] << 4);
    }
    Felt::from_bytes_be(&be)
}

fn checksum_value(d: &[u8; LEN]) -> u32 {
    d[LEN1] as u32 + ((d[LEN1 + 1] as u32) << 4) + ((d[LEN1 + 2] as u32) << 8)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Fresh random seeds and a fresh tree every case: sign then verify.
    #[test]
    fn round_trip_with_random_keys(
        sk_seed in felt(),
        h in 2u32..=3,
        leaf_seed in any::<u32>(),
        msg in felt(),
    ) {
        let pub_seed = seed::pub_seed(&sk_seed);
        let tree = Tree::generate(&sk_seed, &pub_seed, h, None).unwrap();
        let leaf = leaf_seed % tree.leaf_count();
        let sig = sign(&sk_seed, &pub_seed, &tree, leaf, &msg).unwrap();
        prop_assert_eq!(sig.len(), SIG_HEADER_LEN + h as usize);
        prop_assert!(verify(&pub_seed, &tree.root(), h, &msg, &sig));
        prop_assert_eq!(compute_root(&pub_seed, &tree.root(), h, &msg, &sig), Some(tree.root()));
        // the cache survives serialization
        let again = Tree::from_bytes(h, &tree.to_bytes()).unwrap();
        prop_assert_eq!(sign(&sk_seed, &pub_seed, &again, leaf, &msg).unwrap(), sig);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Changing any single felt of a signature (leaf index, chain value or
    /// path node) by any non zero amount makes it invalid.
    #[test]
    fn any_single_felt_mutation_fails(
        leaf in 0u32..16,
        msg in felt(),
        index in 0usize..(SIG_HEADER_LEN + 4),
        delta in nonzero(),
    ) {
        let k = shared_h4();
        let root = k.tree.root();
        let mut sig = sign(&k.sk_seed, &k.pub_seed, &k.tree, leaf, &msg).unwrap();
        prop_assert!(verify(&k.pub_seed, &root, 4, &msg, &sig));
        sig[index] += delta;
        prop_assert!(!verify(&k.pub_seed, &root, 4, &msg, &sig));
    }

    /// Small mutations too: the neighbours of each value.
    #[test]
    fn plus_or_minus_one_mutation_fails(
        leaf in 0u32..16,
        msg in felt(),
        index in 0usize..(SIG_HEADER_LEN + 4),
        up in any::<bool>(),
    ) {
        let k = shared_h4();
        let root = k.tree.root();
        let mut sig = sign(&k.sk_seed, &k.pub_seed, &k.tree, leaf, &msg).unwrap();
        if up { sig[index] += Felt::ONE } else { sig[index] -= Felt::ONE }
        prop_assert!(!verify(&k.pub_seed, &root, 4, &msg, &sig));
    }

    /// A signature is valid for its message only.
    #[test]
    fn another_message_fails(leaf in 0u32..16, msg in felt(), other in felt()) {
        prop_assume!(msg != other);
        let k = shared_h4();
        let sig = sign(&k.sk_seed, &k.pub_seed, &k.tree, leaf, &msg).unwrap();
        prop_assert!(!verify(&k.pub_seed, &k.tree.root(), 4, &other, &sig));
    }

    /// A signature is valid for its leaf only, whatever felt replaces the index.
    #[test]
    fn another_leaf_fails(leaf in 0u32..16, other in 0u32..16, msg in felt(), wild in felt()) {
        let k = shared_h4();
        let root = k.tree.root();
        let sig = sign(&k.sk_seed, &k.pub_seed, &k.tree, leaf, &msg).unwrap();
        if other != leaf {
            let mut bad = sig.clone();
            bad[0] = Felt::from(other);
            prop_assert!(!verify(&k.pub_seed, &root, 4, &msg, &bad));
            // the right chain values under the path of the other leaf
            let mut spliced = sig.clone();
            spliced[0] = Felt::from(other);
            spliced[SIG_HEADER_LEN..].copy_from_slice(&k.tree.path(other).unwrap());
            prop_assert!(!verify(&k.pub_seed, &root, 4, &msg, &spliced));
        }
        if wild != Felt::from(leaf) {
            let mut bad = sig;
            bad[0] = wild;
            prop_assert!(!verify(&k.pub_seed, &root, 4, &msg, &bad));
        }
    }

    /// Wrong public parameters fail.
    #[test]
    fn another_commitment_fails(leaf in 0u32..16, msg in felt(), other in felt()) {
        let k = shared_h4();
        let root = k.tree.root();
        let sig = sign(&k.sk_seed, &k.pub_seed, &k.tree, leaf, &msg).unwrap();
        if other != k.pub_seed {
            prop_assert!(!verify(&other, &root, 4, &msg, &sig));
        }
        if other != root {
            prop_assert!(!verify(&k.pub_seed, &other, 4, &msg, &sig));
        }
    }

    /// Two signatures of different leaves cannot be mixed.
    #[test]
    fn chain_values_of_another_leaf_fail(
        a in 0u32..16,
        b in 0u32..16,
        msg in felt(),
        position in 1usize..SIG_HEADER_LEN,
    ) {
        prop_assume!(a != b);
        let k = shared_h4();
        let sig_a = sign(&k.sk_seed, &k.pub_seed, &k.tree, a, &msg).unwrap();
        let sig_b = sign(&k.sk_seed, &k.pub_seed, &k.tree, b, &msg).unwrap();
        let mut mixed = sig_a;
        mixed[position] = sig_b[position];
        prop_assert!(!verify(&k.pub_seed, &k.tree.root(), 4, &msg, &mixed));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    /// Digits are nibbles, the checksum is `sum(15 - d_i)` in three little
    /// endian nibbles, and the message digits encode the low 248 bits.
    #[test]
    fn digits_and_checksum_are_well_formed(d in felt()) {
        let dg = digits(&d);
        prop_assert!(dg.iter().all(|x| *x < 16));
        let sum: u32 = dg[..LEN1].iter().map(|x| 15 - *x as u32).sum();
        prop_assert!(sum <= 930);
        prop_assert_eq!(checksum_value(&dg), sum);
        // the digits depend on the low 248 bits only, and determine them
        let low = from_message_digits(&dg[..LEN1]);
        prop_assert_eq!(digits(&low), dg);
        let be = d.to_bytes_be();
        prop_assert_eq!(&low.to_bytes_be()[1..], &be[1..]);
    }

    /// The checksum property that makes WOTS+ unforgeable: no digit vector
    /// dominates another one. If every digit of `b` were >= the digit of `a`,
    /// a holder of a signature for `a` could advance the chains to `b`.
    #[test]
    fn no_digit_vector_dominates_another(a in felt(), b in felt()) {
        let da = digits(&a);
        let db = digits(&b);
        if da != db {
            prop_assert!(da.iter().zip(db.iter()).any(|(x, y)| x < y));
            prop_assert!(da.iter().zip(db.iter()).any(|(x, y)| x > y));
        }
    }

    /// The same property for the closest possible pair: raise some message
    /// digits and leave the others alone. A checksum digit must go down.
    #[test]
    fn raising_message_digits_lowers_a_checksum_digit(
        d in felt(),
        raises in proptest::collection::vec((0usize..LEN1, 1u8..16), 1..8),
    ) {
        let before = digits(&d);
        let mut msg_digits = before[..LEN1].to_vec();
        let mut changed = false;
        for (i, by) in raises {
            let v = core::cmp::min(15, msg_digits[i] + by);
            changed |= v != msg_digits[i];
            msg_digits[i] = v;
        }
        prop_assume!(changed);
        let after = digits(&from_message_digits(&msg_digits));
        // message digits only went up
        prop_assert!(before[..LEN1].iter().zip(after[..LEN1].iter()).all(|(x, y)| x <= y));
        // so the checksum went down, and with it at least one checksum digit
        prop_assert!(checksum_value(&after) < checksum_value(&before));
        prop_assert!(before[LEN1..].iter().zip(after[LEN1..].iter()).any(|(x, y)| y < x));
    }
}
