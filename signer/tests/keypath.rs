//! Quantum Vault v1 and v2 never share a one-time key (docs/SPEC-V2.md section 3).
//!
//! A one-time key that signs two different messages is broken. A v1 message is
//! never equal to a v2 message, so the two contracts must never be given the
//! same key tree. These tests pin that down at every level: the seeds, the
//! secret elements, the leaves, the roots, the ids and the messages.

mod common;

use std::collections::HashSet;

use common::{fe, TEST_MNEMONIC};
use proptest::prelude::*;
use wots::msg::{self, U256};
use wots::seed::{self, VAULT_V1_ACCOUNT, VAULT_V2_ACCOUNT};
use wots::wots::secret_element;
use wots::{key_id, sign, verify, Felt, Tree, LEN};

/// As many trees per vault as the site ever scans on restore.
const MAX_TREES: u32 = 24;

fn felt() -> impl Strategy<Value = Felt> {
    any::<[u8; 32]>().prop_map(|b| Felt::from_bytes_be(&b))
}

#[test]
fn the_two_accounts_are_fixed_and_different() {
    assert_eq!(VAULT_V1_ACCOUNT, 0);
    assert_eq!(VAULT_V2_ACCOUNT, 2_147_483_650);
    assert_eq!(VAULT_V2_ACCOUNT, 0x8000_0002);
    assert_ne!(VAULT_V1_ACCOUNT, VAULT_V2_ACCOUNT);
}

/// Every seed of every v1 tree against every seed of every v2 tree, for the
/// same 24 words: nothing is shared.
#[test]
fn no_seed_is_shared_between_the_two_families() {
    let mut v1 = HashSet::new();
    for t in 0..MAX_TREES {
        let k = seed::derive_keys(TEST_MNEMONIC, VAULT_V1_ACCOUNT, t).unwrap();
        assert!(v1.insert(k.sk_seed), "v1 sk_seed repeats");
        assert!(v1.insert(k.pub_seed), "v1 pub_seed repeats");
    }
    for t in 0..MAX_TREES {
        let k = seed::derive_keys(TEST_MNEMONIC, VAULT_V2_ACCOUNT, t).unwrap();
        assert!(!v1.contains(&k.sk_seed), "v2 tree {t} has the sk_seed of a v1 tree");
        assert!(!v1.contains(&k.pub_seed), "v2 tree {t} has the pub_seed of a v1 tree");
    }
}

/// One level down: every secret element, every leaf and the root of every
/// small tree of one family against the other family.
#[test]
fn no_secret_leaf_root_or_id_is_shared() {
    for h in [2u32, 3, 4] {
        let mut secrets = HashSet::new();
        let mut public = HashSet::new();
        for t in 0..6 {
            let k = seed::derive_keys(TEST_MNEMONIC, VAULT_V1_ACCOUNT, t).unwrap();
            for leaf in 0..(1u32 << h) {
                for i in 0..LEN as u32 {
                    secrets.insert(secret_element(&k.sk_seed, &k.pub_seed, leaf, i));
                }
            }
            let tree = Tree::generate(&k.sk_seed, &k.pub_seed, h, None).unwrap();
            for leaf in tree.leaves() {
                public.insert(*leaf);
            }
            public.insert(tree.root());
            public.insert(key_id(&k.pub_seed, &tree.root(), h));
        }
        for t in 0..6 {
            let k = seed::derive_keys(TEST_MNEMONIC, VAULT_V2_ACCOUNT, t).unwrap();
            for leaf in 0..(1u32 << h) {
                for i in 0..LEN as u32 {
                    assert!(
                        !secrets.contains(&secret_element(&k.sk_seed, &k.pub_seed, leaf, i)),
                        "h {h}: v2 tree {t} leaf {leaf} element {i} is a v1 secret"
                    );
                }
            }
            let tree = Tree::generate(&k.sk_seed, &k.pub_seed, h, None).unwrap();
            for leaf in tree.leaves() {
                assert!(!public.contains(leaf), "h {h}: v2 tree {t} shares a leaf with v1");
            }
            assert!(!public.contains(&tree.root()), "h {h}: v2 tree {t} shares a root with v1");
            assert!(
                !public.contains(&key_id(&k.pub_seed, &tree.root(), h)),
                "h {h}: v2 tree {t} has the id of a v1 tree"
            );
        }
    }
}

/// A signature of one family never verifies under a tree of the other, for
/// the same message, leaf and tree number.
#[test]
fn a_signature_of_one_family_does_not_verify_under_the_other() {
    let h = 3;
    let msg = fe("0x1234567890abcdef");
    for t in 0..3 {
        let a = seed::derive_keys(TEST_MNEMONIC, VAULT_V1_ACCOUNT, t).unwrap();
        let b = seed::derive_keys(TEST_MNEMONIC, VAULT_V2_ACCOUNT, t).unwrap();
        let ta = Tree::generate(&a.sk_seed, &a.pub_seed, h, None).unwrap();
        let tb = Tree::generate(&b.sk_seed, &b.pub_seed, h, None).unwrap();
        for leaf in [0u32, 5] {
            let sa = sign(&a.sk_seed, &a.pub_seed, &ta, leaf, &msg).unwrap();
            let sb = sign(&b.sk_seed, &b.pub_seed, &tb, leaf, &msg).unwrap();
            assert!(verify(&a.pub_seed, &ta.root(), h, &msg, &sa));
            assert!(verify(&b.pub_seed, &tb.root(), h, &msg, &sb));
            assert!(!verify(&b.pub_seed, &tb.root(), h, &msg, &sa), "a v1 signature verified in v2");
            assert!(!verify(&a.pub_seed, &ta.root(), h, &msg, &sb), "a v2 signature verified in v1");
            assert!(!verify(&a.pub_seed, &tb.root(), h, &msg, &sa));
            assert!(!verify(&b.pub_seed, &ta.root(), h, &msg, &sb));
        }
    }
}

/// Known answers for the v2 messages. `vault-v2/tests` checks the same values
/// against the contract, so the signer and the contract agree on every field.
#[test]
fn v3_message_known_answers() {
    let w = msg::vault_withdraw_hash_v3(
        &fe("0x534e5f4d41494e"),
        &fe("0x1111"),
        &fe("0x2222"),
        &fe("0x3333"),
        &fe("0x4444"),
        U256 { low: 1_000_000_000_000_000_000, high: 0 },
        U256 { low: 997_500_000_000_000_000, high: 0 },
        7,
        1_800_000_000,
    );
    let r = msg::vault_rotate_hash_v3(
        &fe("0x534e5f4d41494e"),
        &fe("0x1111"),
        &fe("0x2222"),
        &fe("0x5555"),
        &fe("0x6666"),
        6,
        7,
        1_800_000_000,
    );
    assert_eq!(w, fe(include_str!("vectors_v3/withdraw.txt").trim()), "withdraw hash: {w:#x}");
    assert_eq!(r, fe(include_str!("vectors_v3/rotate.txt").trim()), "rotate hash: {r:#x}");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// For any master secret and any two tree numbers, a v1 seed never equals a v2 seed.
    #[test]
    fn seeds_differ_for_any_master(master in felt(), t1 in any::<u32>(), t2 in any::<u32>()) {
        let a = seed::derive_keys_from_master(&master, VAULT_V1_ACCOUNT, t1);
        let b = seed::derive_keys_from_master(&master, VAULT_V2_ACCOUNT, t2);
        prop_assert_ne!(a.sk_seed, b.sk_seed);
        prop_assert_ne!(a.pub_seed, b.pub_seed);
        prop_assert_ne!(a.sk_seed, b.pub_seed);
        prop_assert_ne!(a.pub_seed, b.sk_seed);
    }

    /// A v1 message never equals a v2 message, whatever the fields are, so a
    /// tree used with both contracts would always sign two different messages.
    #[test]
    fn a_v1_message_never_equals_a_v2_message(
        chain in felt(), vault in felt(), id in felt(), token in felt(), to in felt(),
        amount in any::<u128>(), min in any::<u128>(), nonce in any::<u64>(), expiry in any::<u64>(),
        seed2 in felt(), root2 in felt(), h in 2u32..=20,
    ) {
        let v1 = msg::vault_withdraw_hash(&chain, &vault, &id, &token, &to, U256::from(amount), nonce, expiry);
        let v2 = msg::vault_withdraw_hash_v3(&chain, &vault, &id, &token, &to, U256::from(amount), U256::from(min), nonce, expiry);
        prop_assert_ne!(v1, v2);
        let r1 = msg::vault_rotate_hash(&chain, &vault, &id, &seed2, &root2, h, nonce, expiry);
        let r2 = msg::vault_rotate_hash_v3(&chain, &vault, &id, &seed2, &root2, h, nonce, expiry);
        prop_assert_ne!(r1, r2);
        prop_assert_ne!(v1, r2);
        prop_assert_ne!(v2, r1);
    }

    /// `min_received` is part of what is signed: changing it changes the message.
    #[test]
    fn min_received_is_bound(
        chain in felt(), vault in felt(), id in felt(), token in felt(), to in felt(),
        amount in any::<u128>(), min in any::<u128>(), other in any::<u128>(), nonce in any::<u64>(), expiry in any::<u64>(),
    ) {
        prop_assume!(min != other);
        let a = msg::vault_withdraw_hash_v3(&chain, &vault, &id, &token, &to, U256::from(amount), U256::from(min), nonce, expiry);
        let b = msg::vault_withdraw_hash_v3(&chain, &vault, &id, &token, &to, U256::from(amount), U256::from(other), nonce, expiry);
        prop_assert_ne!(a, b);
    }
}
