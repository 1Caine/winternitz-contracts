//! Behaviour of key generation, signing and verifying, case by case.

mod common;

use common::{fe, shared_h2, shared_h4, TEST_MNEMONIC};
use wots::hash::hades0;
use wots::params::{adrs, adrs_u128, valid_height};
use wots::seed::{self, EC_ORDER_HEX};
use wots::tree::generate_leaves;
use wots::wots::{chain, compress_leaf, leaf_public_key, secret_element, signature_leaf, tree_node};
use wots::{compute_root, digits, sign, verify, Error, Felt, Tree, LEN, LEN1, SIG_HEADER_LEN};

fn msg() -> Felt {
    Felt::from(0xabcdefu64)
}

// ---------------------------------------------------------------------------
// parameters and addresses
// ---------------------------------------------------------------------------

#[test]
fn parameters() {
    assert_eq!(wots::W, 16);
    assert_eq!(LEN1, 62);
    assert_eq!(wots::LEN2, 3);
    assert_eq!(LEN, 65);
    assert_eq!(SIG_HEADER_LEN, 66);
    assert!(!valid_height(1));
    assert!(valid_height(2));
    assert!(valid_height(20));
    assert!(!valid_height(21));
}

#[test]
fn address_layout() {
    assert_eq!(adrs_u128(1, 0, 0, 0), 1u128 << 96);
    assert_eq!(adrs_u128(0, 1, 0, 0), 1u128 << 64);
    assert_eq!(adrs_u128(0, 0, 1, 0), 1u128 << 32);
    assert_eq!(adrs_u128(0, 0, 0, 1), 1);
    assert_eq!(
        adrs(5, 0xffff_ffff, 0xffff_ffff, 0xffff_ffff),
        fe("0x5ffffffffffffffffffffffff")
    );
    // No two address types can collide.
    assert_ne!(adrs(1, 2, 3, 4), adrs(2, 2, 3, 4));
}

// ---------------------------------------------------------------------------
// digits and checksum
// ---------------------------------------------------------------------------

#[test]
fn digits_of_zero_and_of_all_ones() {
    // all message digits 0: checksum 62 * 15 = 930 = 0x3a2, little endian nibbles
    let d = digits(&Felt::ZERO);
    assert!(d[..LEN1].iter().all(|x| *x == 0));
    assert_eq!(&d[LEN1..], &[2, 10, 3]);

    // all message digits 15: checksum 0
    let all_ones = fe("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"); // 2^248 - 1
    let d = digits(&all_ones);
    assert!(d[..LEN1].iter().all(|x| *x == 15));
    assert_eq!(&d[LEN1..], &[0, 0, 0]);
}

#[test]
fn digits_are_little_endian_nibbles() {
    let d = digits(&fe("0x21"));
    assert_eq!(d[0], 1);
    assert_eq!(d[1], 2);
    assert!(d[2..LEN1].iter().all(|x| *x == 0));
    // checksum 930 - 3 = 927 = 0x39f
    assert_eq!(&d[LEN1..], &[15, 9, 3]);
}

#[test]
fn digits_ignore_the_bits_above_248() {
    let low = fe("0x123456789abcdef");
    let high = low + fe("0x100000000000000000000000000000000000000000000000000000000000000"); // + 2^248
    let higher = low + fe("0x700000000000000000000000000000000000000000000000000000000000000");
    assert_eq!(digits(&low), digits(&high));
    assert_eq!(digits(&low), digits(&higher));
}

// ---------------------------------------------------------------------------
// chains and one-time keys
// ---------------------------------------------------------------------------

#[test]
fn chain_steps_compose_and_use_the_step_index() {
    let ps = Felt::from(77u8);
    let x = Felt::from(5u8);
    // zero steps is the identity
    assert_eq!(chain(x, &ps, 3, 9, 4, 4), x);
    // one step is one permutation with the address of that step
    assert_eq!(chain(x, &ps, 3, 9, 4, 5), hades0(x, ps, adrs(1, 3, 9, 4)));
    // chain(0..15) = chain(7..15) after chain(0..7)
    let mid = chain(x, &ps, 3, 9, 0, 7);
    assert_eq!(chain(mid, &ps, 3, 9, 7, 15), chain(x, &ps, 3, 9, 0, 15));
    // the same value at another position, leaf or chain gives another result
    assert_ne!(chain(x, &ps, 3, 9, 0, 1), chain(x, &ps, 3, 9, 1, 2));
    assert_ne!(chain(x, &ps, 3, 9, 0, 1), chain(x, &ps, 4, 9, 0, 1));
    assert_ne!(chain(x, &ps, 3, 9, 0, 1), chain(x, &ps, 3, 10, 0, 1));
}

#[test]
fn leaf_public_key_is_built_as_specified() {
    let k = shared_h2();
    let leaf = 3;
    let mut tops = [Felt::ZERO; LEN];
    for (i, top) in tops.iter_mut().enumerate() {
        let sk = secret_element(&k.sk_seed, &k.pub_seed, leaf, i as u32);
        *top = chain(sk, &k.pub_seed, leaf, i as u32, 0, 15);
    }
    let pk = compress_leaf(&k.pub_seed, leaf, &tops);
    assert_eq!(pk, leaf_public_key(&k.sk_seed, &k.pub_seed, leaf));
    assert_eq!(pk, k.tree.node(0, leaf));
}

// ---------------------------------------------------------------------------
// the tree
// ---------------------------------------------------------------------------

#[test]
fn tree_shape_and_nodes() {
    let k = shared_h4();
    let t = &k.tree;
    assert_eq!(t.height(), 4);
    assert_eq!(t.leaf_count(), 16);
    assert_eq!(t.leaves().len(), 16);
    assert_eq!(Tree::node_count(4), 31);
    assert_eq!(Tree::byte_len(4), 31 * 32);
    assert_eq!(t.to_bytes().len(), 31 * 32);
    assert_eq!(t.root(), t.node(4, 0));
    for level in 1..=4u32 {
        for index in 0..(16u32 >> level) {
            let left = t.node(level - 1, 2 * index);
            let right = t.node(level - 1, 2 * index + 1);
            assert_eq!(t.node(level, index), tree_node(&k.pub_seed, level, index, &left, &right));
        }
    }
    assert!(t.is_consistent(&k.pub_seed));
    assert!(!t.is_consistent(&Felt::from(1u8)));
}

#[test]
fn parallel_sequential_and_chunked_keygen_agree() {
    let k = shared_h4();
    let mut calls = Vec::new();
    let mut cb = |done: u32, total: u32| calls.push((done, total));
    let seq = Tree::generate_seq(&k.sk_seed, &k.pub_seed, 4, Some(&mut cb)).unwrap();
    assert_eq!(seq, k.tree);
    assert_eq!(calls.len(), 16);
    assert_eq!(calls[0], (1, 16));
    assert_eq!(calls[15], (16, 16));

    // two workers, joined in leaf order
    let mut leaves = generate_leaves(&k.sk_seed, &k.pub_seed, 0, 10, 16, None);
    leaves.extend(generate_leaves(&k.sk_seed, &k.pub_seed, 10, 6, 16, None));
    assert_eq!(Tree::from_leaves(&k.pub_seed, 4, leaves).unwrap(), k.tree);
}

#[test]
fn progress_callback_of_parallel_keygen_reports_every_leaf() {
    use std::sync::atomic::{AtomicU32, Ordering};
    let k = shared_h4();
    let count = AtomicU32::new(0);
    let max = AtomicU32::new(0);
    let cb = |done: u32, total: u32| {
        assert_eq!(total, 16);
        count.fetch_add(1, Ordering::Relaxed);
        max.fetch_max(done, Ordering::Relaxed);
    };
    let t = Tree::generate(&k.sk_seed, &k.pub_seed, 4, Some(&cb)).unwrap();
    assert_eq!(t, k.tree);
    assert_eq!(count.load(Ordering::Relaxed), 16);
    assert_eq!(max.load(Ordering::Relaxed), 16);
}

#[test]
fn keygen_rejects_bad_heights() {
    let s = Felt::from(1u8);
    assert_eq!(Tree::generate(&s, &s, 1, None).unwrap_err(), Error::BadHeight);
    assert_eq!(Tree::generate(&s, &s, 21, None).unwrap_err(), Error::BadHeight);
    assert_eq!(Tree::generate_seq(&s, &s, 0, None).unwrap_err(), Error::BadHeight);
    assert_eq!(Tree::from_leaves(&s, 2, vec![s; 3]).unwrap_err(), Error::BadNodeCache);
    assert_eq!(Tree::from_leaves(&s, 1, vec![s; 2]).unwrap_err(), Error::BadHeight);
}

#[test]
fn node_cache_round_trip_and_validation() {
    let k = shared_h4();
    let bytes = k.tree.to_bytes();
    assert_eq!(Tree::from_bytes(4, &bytes).unwrap(), k.tree);
    // wrong height for this cache, truncated, padded
    assert_eq!(Tree::from_bytes(3, &bytes).unwrap_err(), Error::BadNodeCache);
    assert_eq!(Tree::from_bytes(4, &bytes[..bytes.len() - 1]).unwrap_err(), Error::BadNodeCache);
    assert_eq!(Tree::from_bytes(21, &bytes).unwrap_err(), Error::BadHeight);
    // a node that is not a canonical felt (>= p)
    let mut bad = bytes.clone();
    bad[..32].copy_from_slice(&[0xff; 32]);
    assert_eq!(Tree::from_bytes(4, &bad).unwrap_err(), Error::BadNodeCache);
}

#[test]
fn paths_lead_to_the_root() {
    let k = shared_h4();
    for leaf in 0..16u32 {
        let path = k.tree.path(leaf).unwrap();
        assert_eq!(path.len(), 4);
        let mut node = k.tree.node(0, leaf);
        let mut idx = leaf;
        for (i, sibling) in path.iter().enumerate() {
            let level = i as u32 + 1;
            node = if idx & 1 == 0 {
                tree_node(&k.pub_seed, level, idx >> 1, &node, sibling)
            } else {
                tree_node(&k.pub_seed, level, idx >> 1, sibling, &node)
            };
            idx >>= 1;
        }
        assert_eq!(node, k.tree.root());
    }
    assert_eq!(k.tree.path(16).unwrap_err(), Error::LeafOutOfRange);
}

// ---------------------------------------------------------------------------
// sign and verify
// ---------------------------------------------------------------------------

#[test]
fn every_leaf_signs_and_verifies() {
    let k = shared_h4();
    let root = k.tree.root();
    for leaf in 0..16u32 {
        let sig = sign(&k.sk_seed, &k.pub_seed, &k.tree, leaf, &msg()).unwrap();
        assert_eq!(sig.len(), SIG_HEADER_LEN + 4);
        assert_eq!(sig[0], Felt::from(leaf));
        assert_eq!(signature_leaf(&sig), Some(leaf));
        assert_eq!(&sig[SIG_HEADER_LEN..], k.tree.path(leaf).unwrap().as_slice());
        assert!(verify(&k.pub_seed, &root, 4, &msg(), &sig));
        assert_eq!(compute_root(&k.pub_seed, &root, 4, &msg(), &sig), Some(root));
    }
}

#[test]
fn signing_is_deterministic() {
    let k = shared_h2();
    let a = sign(&k.sk_seed, &k.pub_seed, &k.tree, 1, &msg()).unwrap();
    let b = sign(&k.sk_seed, &k.pub_seed, &k.tree, 1, &msg()).unwrap();
    assert_eq!(a, b);
}

#[test]
fn signature_values_are_the_chain_at_the_digit() {
    let k = shared_h2();
    let leaf = 2;
    let m = msg();
    let sig = sign(&k.sk_seed, &k.pub_seed, &k.tree, leaf, &m).unwrap();
    let d = digits(&wots::message_digest(&k.pub_seed, &k.tree.root(), leaf, &m));
    for i in 0..LEN {
        let sk = secret_element(&k.sk_seed, &k.pub_seed, leaf, i as u32);
        assert_eq!(sig[1 + i], chain(sk, &k.pub_seed, leaf, i as u32, 0, d[i] as u32));
    }
}

#[test]
fn wrong_inputs_do_not_verify() {
    let k = shared_h4();
    let root = k.tree.root();
    let m = msg();
    let sig = sign(&k.sk_seed, &k.pub_seed, &k.tree, 5, &m).unwrap();
    assert!(verify(&k.pub_seed, &root, 4, &m, &sig));
    let one = Felt::ONE;

    assert!(!verify(&k.pub_seed, &root, 4, &(m + one), &sig), "other message");
    assert!(!verify(&(k.pub_seed + one), &root, 4, &m, &sig), "other pub_seed");
    assert!(!verify(&k.pub_seed, &(root + one), 4, &m, &sig), "other root");
    assert!(!verify(&k.pub_seed, &root, 3, &m, &sig), "lower height");
    assert!(!verify(&k.pub_seed, &root, 5, &m, &sig), "higher height");
    assert!(!verify(&k.pub_seed, &root, 1, &m, &sig), "invalid height");
    assert!(!verify(&k.pub_seed, &root, 21, &m, &sig), "invalid height");

    // lengths
    assert!(!verify(&k.pub_seed, &root, 4, &m, &[]));
    assert!(!verify(&k.pub_seed, &root, 4, &m, &sig[..sig.len() - 1]));
    let mut long = sig.clone();
    long.push(Felt::ZERO);
    assert!(!verify(&k.pub_seed, &root, 4, &m, &long));
    assert_eq!(compute_root(&k.pub_seed, &root, 4, &m, &long), None);
}

#[test]
fn wrong_leaf_index_does_not_verify() {
    let k = shared_h4();
    let root = k.tree.root();
    let m = msg();
    let sig = sign(&k.sk_seed, &k.pub_seed, &k.tree, 5, &m).unwrap();
    for other in 0..16u32 {
        if other == 5 {
            continue;
        }
        let mut bad = sig.clone();
        bad[0] = Felt::from(other);
        assert!(!verify(&k.pub_seed, &root, 4, &m, &bad), "leaf {other}");
    }
    // out of range and non canonical leaf indexes are rejected before any hashing
    for raw in [
        Felt::from(16u32),
        Felt::from(u32::MAX),
        Felt::from(1u64 << 32) + Felt::from(5u8),
        Felt::ZERO - Felt::ONE,
    ] {
        let mut bad = sig.clone();
        bad[0] = raw;
        assert_eq!(compute_root(&k.pub_seed, &root, 4, &m, &bad), None);
        assert!(!verify(&k.pub_seed, &root, 4, &m, &bad));
    }
    assert_eq!(signature_leaf(&[Felt::from(1u64 << 32)]), None);
    assert_eq!(signature_leaf(&[]), None);
}

#[test]
fn a_signature_of_one_leaf_is_not_valid_for_another_tree() {
    let a = shared_h2();
    let b = shared_h4();
    let sig = sign(&a.sk_seed, &a.pub_seed, &a.tree, 0, &msg()).unwrap();
    assert!(!verify(&b.pub_seed, &b.tree.root(), 2, &msg(), &sig));
    assert!(!verify(&a.pub_seed, &b.tree.root(), 2, &msg(), &sig));
}

#[test]
fn sign_rejects_bad_leaf_and_foreign_or_corrupt_cache() {
    let k = shared_h4();
    assert_eq!(
        sign(&k.sk_seed, &k.pub_seed, &k.tree, 16, &msg()).unwrap_err(),
        Error::LeafOutOfRange
    );

    // a cache that belongs to other seeds
    let other = seed::derive_keys(TEST_MNEMONIC, 9, 9).unwrap();
    assert_eq!(
        sign(&other.sk_seed, &other.pub_seed, &k.tree, 0, &msg()).unwrap_err(),
        Error::CacheMismatch
    );
    assert_eq!(
        sign(&other.sk_seed, &k.pub_seed, &k.tree, 0, &msg()).unwrap_err(),
        Error::CacheMismatch
    );

    // one flipped byte anywhere on the way from leaf 6 to the root
    let bytes = k.tree.to_bytes();
    let leaf = 6u32;
    // offsets of: the leaf itself, its sibling, a level 1 sibling, the root
    let level1 = 16;
    let touched = [leaf as usize, (leaf ^ 1) as usize, level1 + ((leaf >> 1) ^ 1) as usize, 30];
    for node in touched {
        let mut bad = bytes.clone();
        bad[node * 32 + 31] ^= 1;
        let tree = Tree::from_bytes(4, &bad).unwrap();
        assert_eq!(
            sign(&k.sk_seed, &k.pub_seed, &tree, leaf, &msg()).unwrap_err(),
            Error::CacheMismatch,
            "node {node}"
        );
    }
    // a flipped node that is not on that path does not matter for this leaf
    let mut elsewhere = bytes.clone();
    elsewhere[12 * 32 + 31] ^= 1;
    let tree = Tree::from_bytes(4, &elsewhere).unwrap();
    let sig = sign(&k.sk_seed, &k.pub_seed, &tree, leaf, &msg()).unwrap();
    assert!(verify(&k.pub_seed, &k.tree.root(), 4, &msg(), &sig));
}

// ---------------------------------------------------------------------------
// seeds
// ---------------------------------------------------------------------------

#[test]
fn generated_mnemonics_are_fresh_valid_and_24_words() {
    let a = seed::generate_mnemonic().unwrap();
    let b = seed::generate_mnemonic().unwrap();
    assert_ne!(a, b);
    for m in [&a, &b] {
        assert_eq!(m.split_whitespace().count(), 24);
        assert!(seed::validate_mnemonic(m));
        seed::derive_keys(m, 0, 0).unwrap();
    }
}

#[test]
fn mnemonic_validation() {
    assert!(seed::validate_mnemonic(TEST_MNEMONIC));
    // surrounding and repeated whitespace is tolerated
    let spaced = format!("  {}\n", TEST_MNEMONIC.replace(' ', "  "));
    assert!(seed::validate_mnemonic(&spaced));
    assert_eq!(
        seed::master_from_mnemonic(&spaced).unwrap(),
        seed::master_from_mnemonic(TEST_MNEMONIC).unwrap()
    );

    // a valid 12 word phrase is not accepted, the spec asks for 24 words
    let twelve = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    assert!(!seed::validate_mnemonic(twelve));
    // wrong checksum word
    let bad_checksum = TEST_MNEMONIC.replace(" art", " abandon");
    assert!(!seed::validate_mnemonic(&bad_checksum));
    // a word that is not in the list, upper case, non ASCII, empty
    assert!(!seed::validate_mnemonic(&TEST_MNEMONIC.replace(" art", " winternitz")));
    assert!(!seed::validate_mnemonic(&TEST_MNEMONIC.to_uppercase()));
    assert!(!seed::validate_mnemonic(&TEST_MNEMONIC.replace(" art", " \u{e4}rt")));
    assert!(!seed::validate_mnemonic(""));
    assert_eq!(seed::derive_keys(twelve, 0, 0).unwrap_err(), Error::BadMnemonic);
}

#[test]
fn master_is_built_from_the_three_seed_chunks() {
    let mut raw = [0u8; 64];
    for (i, b) in raw.iter_mut().enumerate() {
        *b = i as u8 + 1;
    }
    let c0 = Felt::from_bytes_be_slice(&raw[0..31]);
    let c1 = Felt::from_bytes_be_slice(&raw[31..62]);
    let c2 = Felt::from_bytes_be_slice(&raw[62..64]);
    assert_eq!(c2, Felt::from(0x3f40u32));
    let want = wots::hash::hn(&[wots::hash::short_string("WOTS_SEED_V1"), c0, c1, c2]);
    assert_eq!(seed::master_from_seed(&raw), want);
}

#[test]
fn derived_keys_follow_the_spec_formulas() {
    use wots::hash::{hn, short_string};
    let master = Felt::from(424242u32);
    let sk = seed::sk_seed(&master, 3, 7);
    assert_eq!(sk, hn(&[short_string("WOTS_SK_V1"), master, Felt::from(3u8), Felt::from(7u8)]));
    assert_eq!(seed::pub_seed(&sk), hn(&[short_string("WOTS_PUB_V1"), sk]));
    assert_ne!(seed::sk_seed(&master, 3, 7), seed::sk_seed(&master, 7, 3));

    // ec_priv is the hash reduced mod n and never 0
    let n = Felt::from_hex(EC_ORDER_HEX).unwrap();
    for account in 0..50u32 {
        let raw = hn(&[short_string("WOTS_EC_V1"), master, Felt::from(account)]);
        let want = if raw >= n { raw - n } else { raw };
        let got = seed::ec_priv(&master, account);
        assert_eq!(got, want);
        assert!(got != Felt::ZERO && got < n);
    }
    let k = seed::derive_keys_from_master(&master, 3, 7);
    assert_eq!(k.sk_seed, sk);
    assert_eq!(k.pub_seed, seed::pub_seed(&sk));
    assert_eq!(k.ec_priv, seed::ec_priv(&master, 3));
}
