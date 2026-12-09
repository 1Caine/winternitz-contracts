//! Known answer tests. The constants are the ones the Cairo test suite checks
//! against `poseidon_hash_span` and `hades_permutation`
//! (`../tests/vectors/basic.cairo`), so they pin this crate to Cairo.
//! The last tests read the committed vector file itself.

mod common;

use std::path::PathBuf;

use common::{fe, vector_tree, TEST_MNEMONIC};
use serde_json::Value;
use wots::hash::{hades, hn, short_string};
use wots::msg::{self, U256};
use wots::{digits, key_id, message_digest, seed, sign, verify, Felt, Tree};

#[test]
fn hades_matches_cairo() {
    let out = hades(Felt::from(1u8), Felt::from(2u8), Felt::from(3u8));
    assert_eq!(out[0], fe("0xfa8c9b6742b6176139365833d001e30e932a9bf7456d009b1b174f36d558c5"));
    assert_eq!(out[1], fe("0x4f04deca4cb7f9f2bd16b1d25b817ca2d16fba2151e4252a2e2111cde08bfe6"));
    assert_eq!(out[2], fe("0x58dde0a2a785b395ee2dc7b60b79e9472ab826e9bb5383a8018b59772964892"));
}

#[test]
fn hn_matches_cairo_poseidon_hash_span() {
    // Hn(1, 2, ..., n)
    let expected = [
        "0x2272be0f580fd156823304800919530eaa97430e972d7213ee13f4fbf7a5dbc",
        "0x579e8877c7755365d5ec1ec7d3a94a457eff5d1f40482bbe9729c064cdead2",
        "0x371cb6995ea5e7effcd2e174de264b5b407027a75a231a70c2c8d196107f0e7",
        "0x2f0d8840bcf3bc629598d8a6cc80cb7c0d9e52d93dab244bbf9cd0dca0ad082",
        "0x26e3ad8b876e02bc8a4fc43dad40a8f81a6384083cabffa190bcf40d512ae1d",
        "0x159f4ab3b9bdc95a6a4a9ffb36456ad33290ea1fa809e0445bc449b0ad62da4",
    ];
    for (n, want) in expected.iter().enumerate() {
        let input: Vec<Felt> = (1..=n as u64).map(Felt::from).collect();
        assert_eq!(hn(&input), fe(want), "n = {n}");
    }
}

#[test]
fn short_strings_are_big_endian_ascii() {
    assert_eq!(short_string("SN_SEPOLIA"), fe("0x534e5f5345504f4c4941"));
    assert_eq!(short_string("token"), fe("0x746f6b656e"));
}

#[test]
fn seed_derivation_vectors() {
    let master = seed::master_from_mnemonic(TEST_MNEMONIC).unwrap();
    assert_eq!(master, fe("0x47a4d978152f8cf2c8dd5605f581f3892f4eed748f2a7a2440e8d4cc6f7e2d8"));

    let k = seed::derive_keys(TEST_MNEMONIC, 0, 0).unwrap();
    assert_eq!(k.sk_seed, fe("0x30598768e0e99700c0e1f67dde8f795f03c544b1bdfe6fbd38fb561015568d6"));
    assert_eq!(k.pub_seed, fe("0x689643a83853aa492629a5998cb749e1cda7a5071b79406da9ffe610b62c54b"));
    assert_eq!(k.ec_priv, fe("0xad2cc21f60a9d72047bd3d0e90e9a7e5a86914902444f57b39d5af5a719a70"));

    // another tree of the same account: new seeds, same EC key
    let k1 = seed::derive_keys(TEST_MNEMONIC, 0, 1).unwrap();
    assert_eq!(k1.sk_seed, fe("0x6ed7e7090dbdbf6df468c14006bbad4cca063a2ca65f684712a7cb9981a96d3"));
    assert_eq!(k1.pub_seed, fe("0x1e15ddeac3731ddeb20858d2a03a677f3759597b1204080c6384db172b592f"));
    assert_eq!(k1.ec_priv, k.ec_priv);

    // another account: everything changes
    let k2 = seed::derive_keys(TEST_MNEMONIC, 1, 0).unwrap();
    assert_eq!(k2.sk_seed, fe("0x6315a91ada2d4b532c7816fb67b21e88a97c8633fcdb55a16a98ec300f354d7"));
    assert_eq!(k2.ec_priv, fe("0xfae9c66f553b4c5c6c7c87da652324d21c3c8ef0aa0114f66d3caccd22945"));
    assert_ne!(k2.pub_seed, k.pub_seed);
}

#[test]
fn ec_private_key_matches_its_public_key() {
    let k = seed::derive_keys(TEST_MNEMONIC, 0, 0).unwrap();
    let public = starknet_crypto::get_public_key(&k.ec_priv);
    assert_eq!(public, fe("0x3fc52a2b3b919c1a24f78de16c0c70bed011cd293e0870ff346cad88772bd09"));
}

#[test]
fn tree_h2_vector() {
    let k = vector_tree(2);
    assert_eq!(k.sk_seed, fe("0x7c637532d2fb6da897fe403c80732a6e71758ca345e110d93f3a7f9afe12a6b"));
    assert_eq!(k.pub_seed, fe("0x380fb1c11338bec9c2539eef4e91048734b8ccdb77ed778fbd2d4e00016d99"));
    let nodes = [
        "0x5b4bb7b33547484344ed3137e7b3cc7ad64c06f84f611e303c7e99155a5b0e1",
        "0x7bee83892077fa4794d230c874678fd69afd269293e755ea6d7bb6c8a7c35d8",
        "0x72732be7387a29368afd55d056881d4c801d5a77a4e72b58c6e7afd6f7964f3",
        "0x6f4f3adf4c9cb2cb7b230d7486d9015febdcd852d6afe350aa7a761208e478b",
        "0x3541b9b21ee5b544ffd0e49be00b2a7244bf47aad04d73aacb91b351bb77ed5",
        "0x54bff9b15a21996ea20d694e6bc3f7b29ea6dd8df16af449d032d4f951c8de7",
        "0x635d72227c8329be59ae9ab5b4b5a01f297c2231b17dc643240304669d202e4",
    ];
    let mut bytes = Vec::new();
    for n in nodes {
        bytes.extend_from_slice(&fe(n).to_bytes_be());
    }
    assert_eq!(k.tree.to_bytes(), bytes);
    assert_eq!(k.tree.root(), fe(nodes[6]));
    assert_eq!(
        key_id(&k.pub_seed, &k.tree.root(), 2),
        fe("0x7f58526b250c32beebe613c2e9a01e8a0e592c38ad493e6b037c99b17004311")
    );
}

#[test]
fn digest_and_digits_vector() {
    let k = vector_tree(2);
    let msg = fe("0x800000000000011000000000000000000000000000000000000000000000000"); // p - 1
    let d = message_digest(&k.pub_seed, &k.tree.root(), 2, &msg);
    assert_eq!(d, fe("0x6e2ae3f48acd0a9e6a3c9363da7a6cde14e142f1add5e433c0794e5c4b1437a"));
    let want: [u8; 65] = [
        10, 7, 3, 4, 1, 11, 4, 12, 5, 14, 4, 9, 7, 0, 12, 3, 3, 4, 14, 5, 13, 13, 10, 1, 15, 2, 4, 1,
        14, 4, 1, 14, 13, 12, 6, 10, 7, 10, 13, 3, 6, 3, 9, 12, 3, 10, 6, 14, 9, 10, 0, 13, 12, 10,
        8, 4, 15, 3, 14, 10, 2, 14, 13, 11, 1,
    ];
    assert_eq!(digits(&d), want);
}

#[test]
fn message_hash_vectors() {
    let chain = short_string("SN_SEPOLIA");
    let amount = U256 {
        low: 0x0123456789abcdef0123456789abcdef,
        high: 0x0fedcba9876543210fedcba987654321,
    };
    assert_eq!(
        msg::vault_withdraw_hash(
            &chain,
            &short_string("vault_address"),
            &short_string("vault_id"),
            &short_string("token"),
            &short_string("recipient"),
            amount,
            7,
            1_893_456_000,
        ),
        fe("0x3c6cd045418d7885eeb06c7c51f321da1cc1e4b77c3a01487624c3406884768")
    );
    assert_eq!(
        msg::vault_rotate_hash(
            &chain,
            &short_string("vault_address"),
            &short_string("vault_id"),
            &short_string("new_pub_seed"),
            &short_string("new_root"),
            10,
            7,
            1_893_456_000,
        ),
        fe("0x1afc8af69f5b86594648c4f58260e7de783baf5976781e222ad3b313a3cb83a")
    );
    assert_eq!(
        msg::account_tx_hash(&chain, &short_string("account_address"), &short_string("tx_hash")),
        fe("0x3c4bca6f120e73c985df0d33c3e384e8164255b7a0ccd64e5e2cf98bfe5e2d6")
    );
    assert_eq!(
        msg::account_msg_hash(
            &chain,
            &short_string("account_address"),
            &short_string("message_hash")
        ),
        fe("0x451efa8c96a5825f5ef5ab4267788fdbfc74a449e77c81ee058a2375d9cf649")
    );
}

/// The V2 vault messages, element by element: the `_V2` tag first, `expiry`
/// last. This is the layout `../src/hashes.cairo` hashes.
#[test]
fn vault_hashes_are_the_v2_layout_with_expiry_last() {
    let f = |n: u64| Felt::from(n);
    let amount = U256 { low: 60, high: 70 };
    let withdraw = msg::vault_withdraw_hash(&f(10), &f(20), &f(30), &f(40), &f(50), amount, 80, 90);
    assert_eq!(
        withdraw,
        hn(&[
            short_string("WOTS_VAULT_WITHDRAW_V2"),
            f(10),
            f(20),
            f(30),
            f(40),
            f(50),
            f(60),
            f(70),
            f(80),
            f(90),
        ])
    );
    let rotate = msg::vault_rotate_hash(&f(10), &f(20), &f(30), &f(40), &f(50), 6, 80, 90);
    assert_eq!(
        rotate,
        hn(&[
            short_string("WOTS_VAULT_ROTATE_V2"),
            f(10),
            f(20),
            f(30),
            f(40),
            f(50),
            f(6),
            f(80),
            f(90),
        ])
    );
    // The expiry is part of the message.
    assert_ne!(
        withdraw,
        msg::vault_withdraw_hash(&f(10), &f(20), &f(30), &f(40), &f(50), amount, 80, 91)
    );
    assert_ne!(rotate, msg::vault_rotate_hash(&f(10), &f(20), &f(30), &f(40), &f(50), 6, 80, 91));
    // Nonce and expiry do not commute.
    assert_ne!(
        withdraw,
        msg::vault_withdraw_hash(&f(10), &f(20), &f(30), &f(40), &f(50), amount, 90, 80)
    );
    // A V1 message (old tag, no expiry) is a different hash, whatever the expiry.
    let v1 = hn(&[
        short_string("WOTS_VAULT_WITHDRAW_V1"),
        f(10),
        f(20),
        f(30),
        f(40),
        f(50),
        f(60),
        f(70),
        f(80),
    ]);
    assert_ne!(withdraw, v1);
}

#[test]
fn transaction_and_message_hashes_are_domain_separated() {
    let (a, b, c) = (Felt::from(1u8), Felt::from(2u8), Felt::from(3u8));
    assert_ne!(msg::account_tx_hash(&a, &b, &c), msg::account_msg_hash(&a, &b, &c));
}

// ---------------------------------------------------------------------------
// the committed vector file
// ---------------------------------------------------------------------------

fn committed() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../tests/vectors/vectors.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    serde_json::from_str(&text).expect("vectors.json is valid JSON")
}

fn jf(v: &Value) -> Felt {
    fe(v.as_str().expect("hex string"))
}

fn jsig(v: &Value) -> Vec<Felt> {
    v.as_array().expect("array").iter().map(jf).collect()
}

/// Regenerates the h = 2, 4, 8 trees and all twelve signatures from the test
/// mnemonic and compares them felt for felt with the committed file that the
/// Cairo tests consume.
#[test]
fn committed_vectors_are_reproduced_by_this_code() {
    let v = committed();
    assert_eq!(v["mnemonic"].as_str().unwrap(), TEST_MNEMONIC);

    let mut trees: Vec<(Felt, Felt, Tree)> = Vec::new();
    for t in v["trees"].as_array().unwrap() {
        let account = t["account"].as_u64().unwrap() as u32;
        let index = t["tree"].as_u64().unwrap() as u32;
        let h = t["h"].as_u64().unwrap() as u32;
        let k = seed::derive_keys(TEST_MNEMONIC, account, index).unwrap();
        assert_eq!(k.sk_seed, jf(&t["sk_seed"]));
        assert_eq!(k.pub_seed, jf(&t["pub_seed"]));
        let tree = Tree::generate(&k.sk_seed, &k.pub_seed, h, None).unwrap();
        assert_eq!(tree.root(), jf(&t["root"]), "root of h = {h}");
        assert_eq!(key_id(&k.pub_seed, &tree.root(), h), jf(&t["key_id"]));
        trees.push((k.sk_seed, k.pub_seed, tree));
    }
    assert_eq!(trees.len(), 3);

    let sigs = v["signatures"].as_array().unwrap();
    assert_eq!(sigs.len(), 12);
    for s in sigs {
        let pub_seed = jf(&s["pub_seed"]);
        let root = jf(&s["root"]);
        let h = s["h"].as_u64().unwrap() as u32;
        let leaf = s["leaf"].as_u64().unwrap() as u32;
        let msg = jf(&s["msg"]);
        let want = jsig(&s["sig"]);
        assert!(verify(&pub_seed, &root, h, &msg, &want), "h = {h}, leaf = {leaf}");
        let (sk_seed, _, tree) =
            trees.iter().find(|(_, p, _)| *p == pub_seed).expect("tree of this signature");
        assert_eq!(sign(sk_seed, &pub_seed, tree, leaf, &msg).unwrap(), want);
    }
}

/// The benchmark signatures (h = 4, 8, 12, 16) verify. Their trees are not
/// regenerated here, h = 16 alone takes about a minute.
#[test]
fn committed_benchmark_signatures_verify() {
    let v = committed();
    let chain = jf(&v["chain_id"]);
    let bench = v["bench"].as_array().unwrap();
    assert_eq!(bench.len(), 4);
    for b in bench {
        let h = b["h"].as_u64().unwrap() as u32;
        let pub_seed = jf(&b["pub_seed"]);
        let root = jf(&b["root"]);
        let id = key_id(&pub_seed, &root, h);
        assert_eq!(id, jf(&b["key_id"]));
        assert!(verify(&pub_seed, &root, h, &jf(&b["msg"]), &jsig(&b["sig"])), "h = {h}");

        let withdraw = msg::vault_withdraw_hash(
            &chain,
            &short_string("bench_vault"),
            &id,
            &short_string("bench_token"),
            &short_string("bench_recipient"),
            U256::from(1000u128),
            0,
            v["bench_expiry"].as_u64().unwrap(),
        );
        assert!(verify(&pub_seed, &root, h, &withdraw, &jsig(&b["withdraw_sig"])), "h = {h}");

        let tx = msg::account_tx_hash(
            &chain,
            &short_string("bench_account"),
            &short_string("bench_tx_hash"),
        );
        assert!(verify(&pub_seed, &root, h, &tx, &jsig(&b["account_sig"])), "h = {h}");
    }
}

/// The message hashes in the committed file are the ones this code computes
/// from the inputs stored next to them, expiry included.
#[test]
fn committed_message_hashes_are_reproduced_by_this_code() {
    let v = committed();
    let m = &v["message_hashes"];
    let amount = U256 {
        low: u128::from_str_radix(m["amount_low"].as_str().unwrap().trim_start_matches("0x"), 16)
            .unwrap(),
        high: u128::from_str_radix(m["amount_high"].as_str().unwrap().trim_start_matches("0x"), 16)
            .unwrap(),
    };
    let nonce = m["nonce"].as_u64().unwrap();
    let expiry = m["expiry"].as_u64().unwrap();
    assert_eq!(
        msg::vault_withdraw_hash(
            &jf(&m["chain_id"]),
            &jf(&m["vault_address"]),
            &jf(&m["vault_id"]),
            &jf(&m["token"]),
            &jf(&m["recipient"]),
            amount,
            nonce,
            expiry,
        ),
        jf(&m["withdraw"])
    );
    assert_eq!(
        msg::vault_rotate_hash(
            &jf(&m["chain_id"]),
            &jf(&m["vault_address"]),
            &jf(&m["vault_id"]),
            &jf(&m["new_pub_seed"]),
            &jf(&m["new_root"]),
            m["new_h"].as_u64().unwrap() as u32,
            nonce,
            expiry,
        ),
        jf(&m["rotate"])
    );
}

/// The digit and checksum vectors the Cairo tests check their own digit code
/// against.
#[test]
fn committed_digit_vectors_are_reproduced_by_this_code() {
    let v = committed();
    let vectors = v["digit_vectors"].as_array().unwrap();
    assert!(vectors.len() >= 10);
    for entry in vectors {
        let d = jf(&entry["d"]);
        let want: Vec<u8> =
            entry["digits"].as_array().unwrap().iter().map(|x| x.as_u64().unwrap() as u8).collect();
        assert_eq!(digits(&d).to_vec(), want, "digits of {d:#x}");
        // the last three digits are the checksum of the first 62
        let sum: u32 = want[..62].iter().map(|x| 15 - *x as u32).sum();
        assert_eq!(want[62] as u32 + 16 * want[63] as u32 + 256 * want[64] as u32, sum);
    }
}

/// The chain advancing forgeries in the committed file: the base signature
/// verifies, none of the forgeries does. The Cairo verifier is run on the
/// same vectors (`forgery_vectors_from_rust_are_rejected`).
#[test]
fn committed_forgeries_do_not_verify() {
    let v = committed();
    let base = &v["forgery_base"];
    let pub_seed = jf(&base["pub_seed"]);
    let root = jf(&base["root"]);
    let h = base["h"].as_u64().unwrap() as u32;
    let base_sig = jsig(&base["sig"]);
    assert!(verify(&pub_seed, &root, h, &jf(&base["msg"]), &base_sig));
    let forgeries = v["forgeries"].as_array().unwrap();
    assert!(forgeries.len() >= 9);
    for f in forgeries {
        let name = f["name"].as_str().unwrap();
        let sig = jsig(&f["sig"]);
        assert_eq!(sig.len(), base_sig.len());
        assert_ne!(sig, base_sig, "{name}");
        assert!(!verify(&jf(&f["pub_seed"]), &jf(&f["root"]), h, &jf(&f["msg"]), &sig), "{name}");
    }
}
