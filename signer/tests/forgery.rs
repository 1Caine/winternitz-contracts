//! Chain advancing forgeries.
//!
//! Someone who sees one valid signature can hash any of its 65 chain values
//! forward without knowing the secret key. That yields correct chain values
//! for a digit vector whose digits are all greater or equal. The checksum
//! exists to make such a digit vector impossible: raising a message digit
//! lowers the checksum, so at least one of the three checksum chains would
//! have to move backward. These tests build the forgeries for real and run
//! the verifier on them.

mod common;

use common::shared_h4;
use proptest::prelude::*;
use wots::wots::{chain, compress_leaf, tree_node};
use wots::{digits, message_digest, sign, verify, Felt, LEN, LEN1, SIG_HEADER_LEN};

const H: u32 = 4;

fn felt() -> impl Strategy<Value = Felt> {
    any::<[u8; 32]>().prop_map(|b| Felt::from_bytes_be(&b))
}

/// Chain `i` of `sig`, moved from digit `from` up to digit `to`.
fn advance(sig: &mut [Felt], pub_seed: &Felt, leaf: u32, i: usize, from: u8, to: u8) {
    sig[1 + i] = chain(sig[1 + i], pub_seed, leaf, i as u32, from as u32, to as u32);
}

/// The 65 digits of a 62 digit message part with its correct checksum.
fn with_checksum(message_digits: &[u8]) -> [u8; LEN] {
    let mut out = [0u8; LEN];
    out[..LEN1].copy_from_slice(message_digits);
    let csum: u32 = message_digits.iter().map(|d| 15 - *d as u32).sum();
    out[LEN1] = (csum & 15) as u8;
    out[LEN1 + 1] = ((csum >> 4) & 15) as u8;
    out[LEN1 + 2] = ((csum >> 8) & 15) as u8;
    out
}

/// The verifier of spec section 6 with the digits given from outside instead
/// of derived from a message. It lets a test ask "would this signature be
/// accepted if the message had these digits".
fn root_for_digits(pub_seed: &Felt, leaf: u32, dg: &[u8; LEN], sig: &[Felt]) -> Felt {
    let mut tops = [Felt::ZERO; LEN];
    for i in 0..LEN {
        tops[i] = chain(sig[1 + i], pub_seed, leaf, i as u32, dg[i] as u32, 15);
    }
    let mut node = compress_leaf(pub_seed, leaf, &tops);
    let mut idx = leaf;
    for level in 1..=H {
        let sibling = &sig[SIG_HEADER_LEN + level as usize - 1];
        node = if idx & 1 == 0 {
            tree_node(pub_seed, level, idx >> 1, &node, sibling)
        } else {
            tree_node(pub_seed, level, idx >> 1, sibling, &node)
        };
        idx >>= 1;
    }
    node
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Advancing any set of chains by any number of steps never gives a
    /// signature that verifies for the message that was signed.
    #[test]
    fn advanced_chains_do_not_verify_for_the_signed_message(
        leaf in 0u32..16,
        msg in felt(),
        bumps in proptest::collection::vec((0usize..LEN, 1u8..16), 1..12),
    ) {
        let k = shared_h4();
        let root = k.tree.root();
        let mut sig = sign(&k.sk_seed, &k.pub_seed, &k.tree, leaf, &msg).unwrap();
        let mut at = digits(&message_digest(&k.pub_seed, &root, leaf, &msg));
        let mut moved = false;
        for (i, by) in bumps {
            let to = core::cmp::min(15, at[i] + by);
            if to != at[i] {
                advance(&mut sig, &k.pub_seed, leaf, i, at[i], to);
                at[i] = to;
                moved = true;
            }
        }
        prop_assume!(moved);
        prop_assert!(!verify(&k.pub_seed, &root, H, &msg, &sig));
    }

    /// The strongest forgery for another message: every chain whose digit for
    /// the target is higher is advanced to exactly that digit. At least one
    /// chain is always left that would have to go backward, and the result
    /// never verifies for the target.
    #[test]
    fn best_effort_forgery_for_another_message_fails(
        leaf in 0u32..16,
        msg in felt(),
        target in felt(),
    ) {
        prop_assume!(msg != target);
        let k = shared_h4();
        let root = k.tree.root();
        let mut sig = sign(&k.sk_seed, &k.pub_seed, &k.tree, leaf, &msg).unwrap();
        let have = digits(&message_digest(&k.pub_seed, &root, leaf, &msg));
        let want = digits(&message_digest(&k.pub_seed, &root, leaf, &target));
        prop_assume!(have != want);
        let mut stuck = 0;
        for i in 0..LEN {
            if want[i] >= have[i] {
                advance(&mut sig, &k.pub_seed, leaf, i, have[i], want[i]);
            } else {
                stuck += 1;
            }
        }
        prop_assert!(stuck >= 1, "some chain must be unreachable");
        prop_assert!(!verify(&k.pub_seed, &root, H, &target, &sig));
        // With the secret key the stuck chains can be filled in, and then it
        // verifies: the forgery failed for no other reason than those chains.
        let honest = sign(&k.sk_seed, &k.pub_seed, &k.tree, leaf, &target).unwrap();
        let mut differing = 0;
        for i in 0..LEN {
            if sig[1 + i] != honest[1 + i] {
                differing += 1;
                prop_assert!(want[i] < have[i]);
            }
        }
        prop_assert_eq!(differing, stuck);
        prop_assert!(verify(&k.pub_seed, &root, H, &target, &honest));
    }

    /// The digit level view of a chunk bumping attack. The forger raises some
    /// message digits and advances exactly those chains. For the bumped
    /// message digits with their correct checksum the signature is rejected.
    /// It would be accepted if the checksum chains were not checked (the old
    /// checksum digits kept), so the three checksum chains are what stops it.
    #[test]
    fn bumped_message_digits_are_stopped_by_the_checksum_chains(
        leaf in 0u32..16,
        msg in felt(),
        bumps in proptest::collection::vec((0usize..LEN1, 1u8..16), 1..10),
    ) {
        let k = shared_h4();
        let root = k.tree.root();
        let mut sig = sign(&k.sk_seed, &k.pub_seed, &k.tree, leaf, &msg).unwrap();
        let before = digits(&message_digest(&k.pub_seed, &root, leaf, &msg));
        // sanity: the digit level verifier agrees with the real one
        prop_assert_eq!(root_for_digits(&k.pub_seed, leaf, &before, &sig), root);

        let mut bumped = before;
        for (i, by) in bumps {
            let to = core::cmp::min(15, bumped[i] + by);
            advance(&mut sig, &k.pub_seed, leaf, i, bumped[i], to);
            bumped[i] = to;
        }
        prop_assume!(bumped[..LEN1] != before[..LEN1]);

        // What the verifier derives for a message with the bumped digits.
        let target = with_checksum(&bumped[..LEN1]);
        let csum = |d: &[u8; LEN]| d[LEN1] as u32 + 16 * d[LEN1 + 1] as u32 + 256 * d[LEN1 + 2] as u32;
        prop_assert!(csum(&target) < csum(&before), "raising message digits lowers the checksum");
        prop_assert!((LEN1..LEN).any(|i| target[i] < before[i]), "a checksum digit must go down");
        prop_assert_ne!(root_for_digits(&k.pub_seed, leaf, &target, &sig), root);

        // Without the checksum chains the same signature would pass.
        let mut unchecked = target;
        unchecked[LEN1..].copy_from_slice(&before[LEN1..]);
        prop_assert_eq!(root_for_digits(&k.pub_seed, leaf, &unchecked, &sig), root);
    }
}

/// Exhaustive single chain bumps on one signature: every chain, every number
/// of steps it can still take.
#[test]
fn every_single_chain_bump_is_rejected() {
    let k = shared_h4();
    let root = k.tree.root();
    let leaf = 9;
    let msg = Felt::from(0x77u64);
    let sig = sign(&k.sk_seed, &k.pub_seed, &k.tree, leaf, &msg).unwrap();
    let dg = digits(&message_digest(&k.pub_seed, &root, leaf, &msg));
    let mut tried = 0;
    for i in 0..LEN {
        for to in (dg[i] + 1)..=15 {
            let mut bad = sig.clone();
            advance(&mut bad, &k.pub_seed, leaf, i, dg[i], to);
            assert!(!verify(&k.pub_seed, &root, H, &msg, &bad), "chain {i} to {to}");
            tried += 1;
        }
    }
    let expected: u32 = dg.iter().map(|d| 15 - *d as u32).sum();
    assert_eq!(tried, expected);
}

/// The checksum bounds: all message digits 15 gives checksum 0, all 0 gives
/// 930, which needs three base 16 digits and never more.
#[test]
fn checksum_extremes() {
    let all_15 = with_checksum(&[15u8; LEN1]);
    assert_eq!(&all_15[LEN1..], &[0, 0, 0]);
    let all_0 = with_checksum(&[0u8; LEN1]);
    assert_eq!(&all_0[LEN1..], &[2, 10, 3]); // 930 = 0x3a2
    assert_eq!(2 + 16 * 10 + 256 * 3, 930);
    // `digits` agrees for the digests with exactly those digits
    let top = Felt::from_hex("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff").unwrap();
    assert_eq!(digits(&top), all_15);
    assert_eq!(digits(&Felt::ZERO), all_0);
}
