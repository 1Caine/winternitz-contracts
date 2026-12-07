//! Unit tests of the pure verifier against the Rust vectors, plus the cross
//! check of the Cairo test signer.

use core::poseidon::{hades_permutation, poseidon_hash_span};
use winternitz::{hashes, wots};
use crate::signer;
use crate::vectors::basic;
use crate::vectors::basic::SigVector;

fn addr(value: felt252) -> starknet::ContractAddress {
    value.try_into().unwrap()
}

fn h2_tree() -> signer::Tree {
    let t = basic::tree_h2();
    signer::tree_from_nodes(t.sk_seed, t.pub_seed, t.h, basic::tree_h2_nodes())
}

fn check(v: SigVector, sig: Span<felt252>) -> bool {
    wots::verify(v.pub_seed, v.root, v.h, v.msg, sig)
}

// ---- primitives agree with Rust ----

#[test]
fn hades_matches_rust() {
    let (a, b, c) = hades_permutation(1, 2, 3);
    assert_eq!(a, basic::HADES_1_2_3_OUT0);
    assert_eq!(b, basic::HADES_1_2_3_OUT1);
    assert_eq!(c, basic::HADES_1_2_3_OUT2);
}

#[test]
fn hn_matches_rust() {
    for v in basic::hn_vectors() {
        let (n, expected) = *v;
        let mut input: Array<felt252> = array![];
        for i in 1..n + 1 {
            input.append(i.into());
        }
        assert_eq!(poseidon_hash_span(input.span()), expected);
    }
}

#[test]
fn key_id_matches_rust() {
    for t in array![basic::tree_h2(), basic::tree_h4(), basic::tree_h8()] {
        assert_eq!(wots::key_id(t.pub_seed, t.root, t.h), t.key_id);
    }
}

#[test]
fn message_hashes_match_rust() {
    let amount = u256 {
        low: 0x0123456789abcdef0123456789abcdef, high: 0x0fedcba9876543210fedcba987654321,
    };
    assert_eq!(
        hashes::vault_withdraw_hash(
            basic::CHAIN_ID,
            addr('vault_address'),
            'vault_id',
            addr('token'),
            addr('recipient'),
            amount,
            7,
            basic::MSG_EXPIRY,
        ),
        basic::WITHDRAW_HASH,
    );
    assert_eq!(
        hashes::vault_rotate_hash(
            basic::CHAIN_ID,
            addr('vault_address'),
            'vault_id',
            'new_pub_seed',
            'new_root',
            10,
            7,
            basic::MSG_EXPIRY,
        ),
        basic::ROTATE_HASH,
    );
    assert_eq!(
        hashes::account_tx_hash(basic::CHAIN_ID, addr('account_address'), 'tx_hash'),
        basic::ACCOUNT_TX_HASH,
    );
    assert_eq!(
        hashes::account_msg_hash(basic::CHAIN_ID, addr('account_address'), 'message_hash'),
        basic::ACCOUNT_MSG_HASH,
    );
}

#[test]
fn digest_and_digits_match_rust() {
    let t = basic::tree_h2();
    let d = wots::message_digest(
        t.pub_seed, t.root, basic::INTERMEDIATE_LEAF, basic::INTERMEDIATE_MSG,
    );
    assert_eq!(d, basic::INTERMEDIATE_D);
    let dg = signer::digits(d);
    let expected = basic::intermediate_digits();
    assert_eq!(dg.len(), 65);
    assert_eq!(expected.len(), 65);
    for i in 0..65_u32 {
        let e: u32 = (*expected.at(i)).into();
        assert_eq!(*dg.at(i), e);
    }
}

// ---- valid signatures ----

#[test]
fn all_rust_signatures_verify() {
    let vectors = basic::sig_vectors();
    assert_eq!(vectors.len(), 12);
    for v in vectors {
        assert_eq!(v.sig.len(), wots::signature_length(v.h));
        assert_eq!(wots::signature_leaf(v.sig), Some(v.leaf));
        assert!(check(v, v.sig));
        assert_eq!(wots::compute_root(v.pub_seed, v.root, v.h, v.msg, v.sig), Some(v.root));
    }
}

// ---- tampering ----

#[test]
fn every_single_felt_mutation_fails() {
    // One vector per height. Every position: leaf, 65 chain values, the path.
    let vectors = basic::sig_vectors();
    for k in array![1_u32, 5, 10] {
        let v = *vectors.at(k);
        for index in 0..v.sig.len() {
            assert!(!check(v, signer::tamper(v.sig, index, 1).span()), "accepted a mutated felt");
        }
    }
}

#[test]
fn wrong_message_fails() {
    for v in basic::sig_vectors() {
        assert!(!wots::verify(v.pub_seed, v.root, v.h, v.msg + 1, v.sig));
    }
}

#[test]
fn wrong_pub_seed_or_root_fails() {
    for v in basic::sig_vectors() {
        assert!(!wots::verify(v.pub_seed + 1, v.root, v.h, v.msg, v.sig));
        assert!(!wots::verify(v.pub_seed, v.root + 1, v.h, v.msg, v.sig));
    }
}

#[test]
fn wrong_leaf_index_fails() {
    // Claim every other leaf of the tree with the same chain values and path.
    let v = *basic::sig_vectors().at(1);
    assert_eq!(v.h, 2);
    for other in 0..4_u32 {
        if other != v.leaf {
            let delta: felt252 = other.into() - v.leaf.into();
            assert!(!check(v, signer::tamper(v.sig, 0, delta).span()));
        }
    }
}

#[test]
fn signature_of_another_leaf_fails_for_this_message() {
    // Two signatures of the same tree over different messages do not swap.
    let vectors = basic::sig_vectors();
    let a = *vectors.at(0);
    let b = *vectors.at(1);
    assert_eq!(a.root, b.root);
    assert!(!wots::verify(a.pub_seed, a.root, a.h, a.msg, b.sig));
    assert!(!wots::verify(a.pub_seed, a.root, a.h, b.msg, a.sig));
}

#[test]
fn leaf_out_of_range_fails() {
    let v = *basic::sig_vectors().at(0);
    // leaf = 2^h, still a u32, same length
    assert!(!check(v, signer::tamper(v.sig, 0, 4).span()));
    assert_eq!(
        wots::compute_root(v.pub_seed, v.root, v.h, v.msg, signer::tamper(v.sig, 0, 4).span()),
        None,
    );
    // leaf does not fit a u32
    assert!(!check(v, signer::tamper(v.sig, 0, 0x100000000).span()));
    assert!(!check(v, signer::tamper(v.sig, 0, -1).span()));
}

#[test]
fn wrong_length_fails() {
    let v = *basic::sig_vectors().at(4);
    assert_eq!(v.h, 4);
    // too short: drop the last path element
    assert!(!check(v, v.sig.slice(0, v.sig.len() - 1)));
    // too long: one extra element
    let mut longer: Array<felt252> = array![];
    for x in v.sig {
        longer.append(*x);
    }
    longer.append(0);
    assert!(!check(v, longer.span()));
    // empty
    assert!(!check(v, [].span()));
    assert_eq!(wots::signature_leaf([].span()), None);
}

#[test]
fn wrong_height_fails() {
    let v = *basic::sig_vectors().at(4);
    assert!(!wots::verify(v.pub_seed, v.root, v.h + 1, v.msg, v.sig));
    assert!(!wots::verify(v.pub_seed, v.root, v.h - 1, v.msg, v.sig));
    // heights outside 2..=20 are rejected whatever the signature length says
    assert!(!wots::verify(v.pub_seed, v.root, 0, v.msg, v.sig.slice(0, 66)));
    assert!(!wots::verify(v.pub_seed, v.root, 1, v.msg, v.sig.slice(0, 67)));
    let mut long: Array<felt252> = array![];
    for x in v.sig {
        long.append(*x);
    }
    for _ in 0..17_u32 {
        long.append(0);
    }
    assert_eq!(long.len(), 66 + 21);
    assert!(!wots::verify(v.pub_seed, v.root, 21, v.msg, long.span()));
    assert!(wots::valid_height(2) && wots::valid_height(20));
    assert!(!wots::valid_height(1) && !wots::valid_height(21));
}

// ---- the Cairo test signer agrees with Rust ----

#[test]
fn cairo_keygen_matches_rust() {
    let t = basic::tree_h2();
    let tree = signer::keygen(t.sk_seed, t.pub_seed, t.h);
    assert_eq!(tree.root, t.root);
    let expected = basic::tree_h2_nodes();
    assert_eq!(tree.nodes.len(), expected.len());
    for i in 0..expected.len() {
        assert_eq!(*tree.nodes.at(i), *expected.at(i));
    }
}

#[test]
fn cairo_signer_matches_rust() {
    // Signing is deterministic, so the Cairo signer must reproduce the Rust
    // signatures felt for felt.
    let tree = h2_tree();
    let vectors = basic::sig_vectors();
    for k in 0..4_u32 {
        let v = *vectors.at(k);
        assert_eq!(v.h, 2);
        let sig = signer::sign(@tree, v.leaf, v.msg);
        assert_eq!(sig.len(), v.sig.len());
        for i in 0..sig.len() {
            assert_eq!(*sig.at(i), *v.sig.at(i));
        }
    }
}

// ---- fuzz ----

#[test]
#[fuzzer(runs: 64)]
fn fuzz_sign_verify_round_trip(msg: felt252, leaf_seed: u8) {
    let tree = h2_tree();
    let leaf: u32 = (leaf_seed % 4).into();
    let sig = signer::sign(@tree, leaf, msg);
    assert!(wots::verify(tree.pub_seed, tree.root, tree.h, msg, sig.span()));
}

#[test]
#[fuzzer(runs: 64)]
fn fuzz_tampered_felt_fails(msg: felt252, leaf_seed: u8, index_seed: u16, delta: felt252) {
    let tree = h2_tree();
    let leaf: u32 = (leaf_seed % 4).into();
    let sig = signer::sign(@tree, leaf, msg);
    let index: u32 = (index_seed % 68).into();
    let delta = if delta == 0 {
        1
    } else {
        delta
    };
    let bad = signer::tamper(sig.span(), index, delta);
    assert!(!wots::verify(tree.pub_seed, tree.root, tree.h, msg, bad.span()));
}

#[test]
#[fuzzer(runs: 64)]
fn fuzz_wrong_message_fails(msg: felt252, other: felt252, leaf_seed: u8) {
    let tree = h2_tree();
    let leaf: u32 = (leaf_seed % 4).into();
    let sig = signer::sign(@tree, leaf, msg);
    if other != msg {
        assert!(!wots::verify(tree.pub_seed, tree.root, tree.h, other, sig.span()));
    }
}

#[test]
#[fuzzer(runs: 64)]
fn fuzz_checksum_blocks_domination(a: felt252, b: felt252) {
    // No digit vector dominates another: if every digit of `b` is >= the digit
    // of `a`, the two vectors are equal. This is what stops a forger from
    // advancing chains of a seen signature.
    let da = signer::digits(a);
    let db = signer::digits(b);
    let mut all_ge = true;
    let mut equal = true;
    for i in 0..65_u32 {
        let x = *da.at(i);
        let y = *db.at(i);
        assert!(x < 16 && y < 16);
        if y < x {
            all_ge = false;
        }
        if y != x {
            equal = false;
        }
    }
    assert!(!all_ge || equal);
}
