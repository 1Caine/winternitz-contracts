//! Signature safety (hardening list, items 4 to 6).
//!
//! - The WOTS+ checksum: chain advancing ("chunk bumping") forgeries, built
//!   for real from valid signatures, against the production verifier and
//!   against the vault.
//! - The signed messages: every field is bound, `expiry` included, and the V2
//!   layout is the one the Rust crate produces.
//! - Leaf index, signature length and rotation authority.

use core::dict::Felt252Dict;
use core::poseidon::poseidon_hash_span;
use snforge_std::{start_cheat_block_timestamp_global, start_cheat_caller_address};
use winternitz::interfaces::{IQuantumVaultDispatcherTrait, IQuantumVaultSafeDispatcherTrait};
use winternitz::{hashes, wots};
use crate::signer;
use crate::signer::Tree;
use crate::utils::{
    ALICE, BOB, CHAIN_ID, EXPIRY, OTHER_CHAIN_ID, RELAYER, Setup, addr, balance, expect_err,
    fund_and_deposit, open, setup, sign_rotate, sign_rotate_full, sign_withdraw,
    sign_withdraw_until, tree_a, tree_b, tree_c, tree_h4,
};
use crate::vectors::basic;

fn h2_tree() -> Tree {
    tree_a()
}

/// A vault for tree A holding 1000 of `token`.
fn funded() -> (Setup, Tree, felt252) {
    let s = setup();
    let tree = tree_a();
    let vault_id = open(s.vault, @tree);
    fund_and_deposit(s.vault, s.token, vault_id, ALICE(), 1000);
    (s, tree, vault_id)
}

fn digest_digits(tree: @Tree, leaf: u32, msg: felt252) -> Array<u32> {
    signer::digits(wots::message_digest(*tree.pub_seed, *tree.root, leaf, msg))
}

fn to_array(span: Span<felt252>) -> Array<felt252> {
    let mut out: Array<felt252> = array![];
    for x in span {
        out.append(*x);
    }
    out
}

// ---------------------------------------------------------------------------
// 4. checksum: digits, checksum digits, both signed
// ---------------------------------------------------------------------------

#[test]
fn digits_and_checksum_match_rust_vectors() {
    // Digests with known digit patterns, produced by the Rust crate. The
    // Cairo digit code must give the same 65 digits, and the last three must
    // be the base 16 digits of sum(15 - digit) over the first 62.
    let vectors = basic::digit_vectors();
    assert!(vectors.len() >= 10);
    for v in vectors {
        let (d, expected) = v;
        let dg = signer::digits(d);
        assert_eq!(dg.len(), 65);
        assert_eq!(expected.len(), 65);
        let mut sum: u32 = 0;
        for i in 0..65_u32 {
            let e: u32 = (*expected.at(i)).into();
            assert_eq!(*dg.at(i), e);
            assert!(e < 16);
            if i < 62 {
                sum += 15 - e;
            }
        }
        assert_eq!(signer::checksum_value(dg.span()), sum);
    }
}

#[test]
fn checksum_extremes() {
    // all message digits 15: checksum 0
    let top: felt252 = 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff;
    let dg = signer::digits(top);
    assert_eq!(signer::checksum_value(dg.span()), 0);
    // all message digits 0: checksum 930 = 0x3a2, digits (2, 10, 3)
    let dg = signer::digits(0);
    assert_eq!(signer::checksum_value(dg.span()), 930);
    assert_eq!(*dg.at(62), 2);
    assert_eq!(*dg.at(63), 10);
    assert_eq!(*dg.at(64), 3);
    // the bits above 2^248 are not part of the digits
    let above: felt252 = 0x100000000000000000000000000000000000000000000000000000000000000;
    assert_eq!(signer::digits(above), signer::digits(0));
}

#[test]
fn production_verifier_uses_the_same_digits_as_the_reference() {
    // The verifier in src/wots.cairo derives the digits inside its unrolled
    // code. Here its result is compared with the plain loop verifier that is
    // handed the digits of the test signer: same root for every vector.
    for v in basic::sig_vectors() {
        let dg = signer::digits(wots::message_digest(v.pub_seed, v.root, v.leaf, v.msg));
        assert_eq!(signer::root_for_digits(v.pub_seed, v.h, dg.span(), v.sig), v.root);
        assert_eq!(wots::compute_root(v.pub_seed, v.root, v.h, v.msg, v.sig), Some(v.root));
    }
}

#[test]
fn forgery_vectors_from_rust_are_rejected() {
    // Chain advancing forgeries built by the Rust crate from one valid
    // signature. The Rust verifier rejects them (tests/kat.rs), the Cairo
    // verifier must too.
    let base = basic::forgery_base();
    assert!(wots::verify(base.pub_seed, base.root, base.h, base.msg, base.sig));
    let forgeries = basic::forgery_vectors();
    assert!(forgeries.len() >= 9);
    for f in forgeries {
        assert_eq!(f.sig.len(), base.sig.len());
        assert!(!wots::verify(f.pub_seed, f.root, f.h, f.msg, f.sig), "a forgery verified");
        assert!(wots::compute_root(f.pub_seed, f.root, f.h, f.msg, f.sig) != Some(f.root));
    }
}

#[test]
fn every_single_chain_bump_is_rejected() {
    // One valid signature. Each of the 65 chains is advanced by one step, and
    // all the way to the top. Neither ever verifies for the signed message.
    let tree = h2_tree();
    let leaf = 2;
    let msg = 'bump every chain';
    let sig = signer::sign(@tree, leaf, msg);
    assert!(wots::verify(tree.pub_seed, tree.root, tree.h, msg, sig.span()));
    let dg = digest_digits(@tree, leaf, msg);
    let mut tried: u32 = 0;
    for i in 0..65_u32 {
        let d = *dg.at(i);
        if d < 15 {
            let one = signer::advance(sig.span(), tree.pub_seed, leaf, i, d, d + 1);
            assert!(!wots::verify(tree.pub_seed, tree.root, tree.h, msg, one.span()));
            let top = signer::advance(sig.span(), tree.pub_seed, leaf, i, d, 15);
            assert!(!wots::verify(tree.pub_seed, tree.root, tree.h, msg, top.span()));
            tried += 1;
        }
    }
    assert!(tried > 40);
}

#[test]
#[fuzzer(runs: 48)]
fn fuzz_advanced_chains_do_not_verify(msg: felt252, leaf_seed: u8, picks: u64, steps: u64) {
    // Up to six chains advanced by random amounts, same message.
    let tree = h2_tree();
    let leaf: u32 = (leaf_seed % 4).into();
    let mut sig = signer::sign(@tree, leaf, msg);
    let dg = digest_digits(@tree, leaf, msg);
    // digits as they stand after each bump
    let mut at: Felt252Dict<u32> = Default::default();
    for i in 0..65_u32 {
        at.insert(i.into(), *dg.at(i));
    }
    let mut picks = picks;
    let mut steps = steps;
    let mut moved = false;
    for _ in 0..6_u32 {
        let i: u32 = (picks % 65).try_into().unwrap();
        picks = picks / 65;
        let by: u32 = (steps % 15).try_into().unwrap() + 1;
        steps = steps / 15;
        let from = at.get(i.into());
        let to = core::cmp::min(15, from + by);
        if to != from {
            sig = signer::advance(sig.span(), tree.pub_seed, leaf, i, from, to);
            at.insert(i.into(), to);
            moved = true;
        }
    }
    if moved {
        assert!(!wots::verify(tree.pub_seed, tree.root, tree.h, msg, sig.span()));
    }
}

#[test]
#[fuzzer(runs: 48)]
fn fuzz_best_effort_forgery_for_another_message_fails(
    msg: felt252, target: felt252, leaf_seed: u8,
) {
    // The strongest thing a forger can do with one signature: for the target
    // message, advance every chain whose digit is higher to exactly that
    // digit. The checksum guarantees that at least one chain would have to go
    // backward, so the result never verifies.
    let tree = h2_tree();
    let leaf: u32 = (leaf_seed % 4).into();
    let mut sig = signer::sign(@tree, leaf, msg);
    let have = digest_digits(@tree, leaf, msg);
    let want = digest_digits(@tree, leaf, target);
    if have != want {
        let mut stuck: u32 = 0;
        for i in 0..65_u32 {
            let (a, b) = (*have.at(i), *want.at(i));
            if b >= a {
                sig = signer::advance(sig.span(), tree.pub_seed, leaf, i, a, b);
            } else {
                stuck += 1;
            }
        }
        assert!(stuck >= 1, "the checksum left no chain out of reach");
        assert!(!wots::verify(tree.pub_seed, tree.root, tree.h, target, sig.span()));
        // Only the stuck chains are wrong: with the secret key they can be
        // filled in, and then the signature verifies.
        let honest = signer::sign(@tree, leaf, target);
        let mut differing: u32 = 0;
        for i in 0..65_u32 {
            if *sig.at(1 + i) != *honest.at(1 + i) {
                differing += 1;
                assert!(*want.at(i) < *have.at(i));
            }
        }
        assert_eq!(differing, stuck);
        assert!(wots::verify(tree.pub_seed, tree.root, tree.h, target, honest.span()));
    }
}

#[test]
#[fuzzer(runs: 48)]
fn fuzz_bumped_digits_are_stopped_by_the_checksum_chains(
    msg: felt252, leaf_seed: u8, picks: u64, steps: u64,
) {
    // The attack at digit level. The forger raises some message digits and
    // advances exactly those chains. A message with those digits has a lower
    // checksum, so the verifier asks for checksum chains further back than
    // the forger has. With the correct checksum digits the root is wrong.
    // With the old checksum digits (checksum chains not checked) the root
    // would be right: the three checksum chains are what stops the forgery.
    let tree = h2_tree();
    let leaf: u32 = (leaf_seed % 4).into();
    let mut sig = signer::sign(@tree, leaf, msg);
    let before = digest_digits(@tree, leaf, msg);
    assert_eq!(signer::root_for_digits(tree.pub_seed, tree.h, before.span(), sig.span()), tree.root);

    let mut at: Felt252Dict<u32> = Default::default();
    for i in 0..62_u32 {
        at.insert(i.into(), *before.at(i));
    }
    let mut picks = picks;
    let mut steps = steps;
    let mut moved = false;
    for _ in 0..5_u32 {
        let i: u32 = (picks % 62).try_into().unwrap();
        picks = picks / 62;
        let by: u32 = (steps % 15).try_into().unwrap() + 1;
        steps = steps / 15;
        let from = at.get(i.into());
        let to = core::cmp::min(15, from + by);
        if to != from {
            sig = signer::advance(sig.span(), tree.pub_seed, leaf, i, from, to);
            at.insert(i.into(), to);
            moved = true;
        }
    }
    if moved {
        let mut bumped: Array<u32> = array![];
        for i in 0..62_u32 {
            bumped.append(at.get(i.into()));
        }
        // What the verifier derives for a message with the bumped digits.
        let target = signer::with_checksum(bumped.span());
        assert!(signer::checksum_value(target.span()) < signer::checksum_value(before.span()));
        let mut a_checksum_digit_went_down = false;
        for i in 62..65_u32 {
            if *target.at(i) < *before.at(i) {
                a_checksum_digit_went_down = true;
            }
        }
        assert!(a_checksum_digit_went_down);
        assert!(
            signer::root_for_digits(tree.pub_seed, tree.h, target.span(), sig.span()) != tree.root,
        );
        // The same signature with the checksum chains left unchecked.
        let mut unchecked: Array<u32> = array![];
        for i in 0..62_u32 {
            unchecked.append(*target.at(i));
        }
        for i in 62..65_u32 {
            unchecked.append(*before.at(i));
        }
        assert_eq!(
            signer::root_for_digits(tree.pub_seed, tree.h, unchecked.span(), sig.span()),
            tree.root,
        );
    }
}

#[test]
#[fuzzer(runs: 256)]
fn fuzz_raising_message_digits_lowers_a_checksum_digit(d: felt252, picks: u64, steps: u64) {
    let before = signer::digits(d);
    let mut at: Felt252Dict<u32> = Default::default();
    for i in 0..62_u32 {
        at.insert(i.into(), *before.at(i));
    }
    let mut picks = picks;
    let mut steps = steps;
    let mut moved = false;
    for _ in 0..8_u32 {
        let i: u32 = (picks % 62).try_into().unwrap();
        picks = picks / 62;
        let by: u32 = (steps % 15).try_into().unwrap() + 1;
        steps = steps / 15;
        let from = at.get(i.into());
        let to = core::cmp::min(15, from + by);
        if to != from {
            at.insert(i.into(), to);
            moved = true;
        }
    }
    if moved {
        let mut bumped: Array<u32> = array![];
        for i in 0..62_u32 {
            bumped.append(at.get(i.into()));
        }
        let after = signer::with_checksum(bumped.span());
        assert!(signer::checksum_value(after.span()) < signer::checksum_value(before.span()));
        let mut down = false;
        for i in 62..65_u32 {
            if *after.at(i) < *before.at(i) {
                down = true;
            }
        }
        assert!(down, "no checksum digit went down");
    }
}

#[test]
#[feature("safe_dispatcher")]
fn withdraw_chunk_bumping_forgery_fails_on_the_vault() {
    // A relayer holds Bob's signed withdrawal of 100. It tries to turn it
    // into a withdrawal of 1000 to itself, or of 101 to Bob, by advancing
    // chains. Every attempt is refused and the original still works.
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let leaf = 0;
    let sig = sign_withdraw(@tree, leaf, v, vault_id, s.token, BOB(), 100, 0);
    let signed = hashes::vault_withdraw_hash(
        CHAIN_ID, v, vault_id, s.token, BOB(), 100, 0, EXPIRY,
    );
    let have = digest_digits(@tree, leaf, signed);

    let targets: Array<(starknet::ContractAddress, u256)> = array![
        (RELAYER(), 1000), (BOB(), 101), (BOB(), 1000), (RELAYER(), 100), (addr('mallory'), 999),
    ];
    for t in targets {
        let (recipient, amount) = t;
        let msg = hashes::vault_withdraw_hash(
            CHAIN_ID, v, vault_id, s.token, recipient, amount, 0, EXPIRY,
        );
        let want = digest_digits(@tree, leaf, msg);
        let mut forged = to_array(sig.span());
        for i in 0..65_u32 {
            let (a, b) = (*have.at(i), *want.at(i));
            if b >= a {
                forged = signer::advance(forged.span(), tree.pub_seed, leaf, i, a, b);
            }
        }
        expect_err(
            s.safe.withdraw(vault_id, s.token, recipient, amount, EXPIRY, forged.span()),
            'Vault: invalid signature',
        );
        // the original message with the advanced chains fails too
        expect_err(
            s.safe.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, forged.span()),
            'Vault: invalid signature',
        );
    }
    assert_eq!(s.vault.get_vault(vault_id).nonce, 0);
    assert_eq!(s.vault.balance_of(vault_id, s.token), 1000);
    s.vault.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, sig.span());
    assert_eq!(balance(s.token, BOB()), 100);
    assert_eq!(balance(s.token, RELAYER()), 0);
}

#[test]
#[feature("safe_dispatcher")]
fn rotate_chunk_bumping_forgery_fails_on_the_vault() {
    // The same attack on a rotation: turn a rotation to tree B into a
    // rotation to the attacker's tree C.
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let b = tree_b();
    let c = tree_c();
    let leaf = 1;
    let sig = sign_rotate(@tree, leaf, v, vault_id, @b, 0);
    let signed = hashes::vault_rotate_hash(
        CHAIN_ID, v, vault_id, b.pub_seed, b.root, b.h, 0, EXPIRY,
    );
    let target = hashes::vault_rotate_hash(
        CHAIN_ID, v, vault_id, c.pub_seed, c.root, c.h, 0, EXPIRY,
    );
    let have = digest_digits(@tree, leaf, signed);
    let want = digest_digits(@tree, leaf, target);
    let mut forged = to_array(sig.span());
    for i in 0..65_u32 {
        let (x, y) = (*have.at(i), *want.at(i));
        if y >= x {
            forged = signer::advance(forged.span(), tree.pub_seed, leaf, i, x, y);
        }
    }
    expect_err(
        s.safe.rotate_root(vault_id, c.pub_seed, c.root, c.h, EXPIRY, forged.span()),
        'Vault: invalid signature',
    );
    assert_eq!(s.vault.get_vault(vault_id).root, tree.root);
    s.vault.rotate_root(vault_id, b.pub_seed, b.root, b.h, EXPIRY, sig.span());
    assert_eq!(s.vault.get_vault(vault_id).root, b.root);
}

// ---------------------------------------------------------------------------
// 5. what the signed messages bind
// ---------------------------------------------------------------------------

#[test]
fn withdraw_hash_is_the_v2_layout_with_expiry_last() {
    let amount = u256 { low: 60, high: 70 };
    let h = hashes::vault_withdraw_hash(10, addr(20), 30, addr(40), addr(50), amount, 80, 90);
    assert_eq!(
        h, poseidon_hash_span(['WOTS_VAULT_WITHDRAW_V2', 10, 20, 30, 40, 50, 60, 70, 80, 90].span()),
    );
    // Each of the nine inputs changes the hash.
    assert!(h != hashes::vault_withdraw_hash(11, addr(20), 30, addr(40), addr(50), amount, 80, 90), "chain id");
    assert!(h != hashes::vault_withdraw_hash(10, addr(21), 30, addr(40), addr(50), amount, 80, 90), "vault address");
    assert!(h != hashes::vault_withdraw_hash(10, addr(20), 31, addr(40), addr(50), amount, 80, 90), "vault id");
    assert!(h != hashes::vault_withdraw_hash(10, addr(20), 30, addr(41), addr(50), amount, 80, 90), "token");
    assert!(h != hashes::vault_withdraw_hash(10, addr(20), 30, addr(40), addr(51), amount, 80, 90), "recipient");
    assert!(
        h != hashes::vault_withdraw_hash(10, addr(20), 30, addr(40), addr(50), u256 { low: 61, high: 70 }, 80, 90),
        "amount low",
    );
    assert!(
        h != hashes::vault_withdraw_hash(10, addr(20), 30, addr(40), addr(50), u256 { low: 60, high: 71 }, 80, 90),
        "amount high",
    );
    assert!(h != hashes::vault_withdraw_hash(10, addr(20), 30, addr(40), addr(50), amount, 81, 90), "nonce");
    assert!(h != hashes::vault_withdraw_hash(10, addr(20), 30, addr(40), addr(50), amount, 80, 91), "expiry");
    // nonce and expiry are not interchangeable, nor are the amount halves
    assert!(h != hashes::vault_withdraw_hash(10, addr(20), 30, addr(40), addr(50), amount, 90, 80));
    assert!(h != hashes::vault_withdraw_hash(10, addr(20), 30, addr(40), addr(50), u256 { low: 70, high: 60 }, 80, 90));
    // the V1 message is a different hash
    assert!(
        h != poseidon_hash_span(['WOTS_VAULT_WITHDRAW_V1', 10, 20, 30, 40, 50, 60, 70, 80].span()),
    );
}

#[test]
fn rotate_hash_is_the_v2_layout_with_expiry_last() {
    let h = hashes::vault_rotate_hash(10, addr(20), 30, 40, 50, 6, 80, 90);
    assert_eq!(h, poseidon_hash_span(['WOTS_VAULT_ROTATE_V2', 10, 20, 30, 40, 50, 6, 80, 90].span()));
    assert!(h != hashes::vault_rotate_hash(11, addr(20), 30, 40, 50, 6, 80, 90), "chain id");
    assert!(h != hashes::vault_rotate_hash(10, addr(21), 30, 40, 50, 6, 80, 90), "vault address");
    assert!(h != hashes::vault_rotate_hash(10, addr(20), 31, 40, 50, 6, 80, 90), "vault id");
    assert!(h != hashes::vault_rotate_hash(10, addr(20), 30, 41, 50, 6, 80, 90), "new pub seed");
    assert!(h != hashes::vault_rotate_hash(10, addr(20), 30, 40, 51, 6, 80, 90), "new root");
    assert!(h != hashes::vault_rotate_hash(10, addr(20), 30, 40, 50, 7, 80, 90), "new h");
    assert!(h != hashes::vault_rotate_hash(10, addr(20), 30, 40, 50, 6, 81, 90), "nonce");
    assert!(h != hashes::vault_rotate_hash(10, addr(20), 30, 40, 50, 6, 80, 91), "expiry");
    assert!(h != hashes::vault_rotate_hash(10, addr(20), 30, 40, 50, 6, 90, 80));
    // a rotation message can never be read as a withdrawal message
    assert!(
        h != poseidon_hash_span(['WOTS_VAULT_WITHDRAW_V2', 10, 20, 30, 40, 50, 6, 80, 90].span()),
    );
}

#[test]
fn hash_views_bind_this_chain_and_this_contract() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    assert_eq!(
        s.vault.get_withdraw_hash(vault_id, s.token, BOB(), 5, 3, 777),
        hashes::vault_withdraw_hash(CHAIN_ID, v, vault_id, s.token, BOB(), 5, 3, 777),
    );
    assert_eq!(
        s.vault.get_rotate_hash(vault_id, tree.pub_seed, tree.root, tree.h, 3, 777),
        hashes::vault_rotate_hash(CHAIN_ID, v, vault_id, tree.pub_seed, tree.root, tree.h, 3, 777),
    );
    assert!(
        s.vault.get_withdraw_hash(vault_id, s.token, BOB(), 5, 3, 777) != s
            .vault
            .get_withdraw_hash(vault_id, s.token, BOB(), 5, 3, 778),
    );
}

#[test]
#[feature("safe_dispatcher")]
fn withdraw_rejects_after_expiry() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let expiry: u64 = 1_800_000_000;
    let sig = sign_withdraw_until(@tree, 0, v, vault_id, s.token, BOB(), 100, 0, expiry);

    // one second too late
    start_cheat_block_timestamp_global(expiry + 1);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 100, expiry, sig.span()),
        'Vault: signature expired',
    );
    // much too late
    start_cheat_block_timestamp_global(expiry + 86_400 * 365);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 100, expiry, sig.span()),
        'Vault: signature expired',
    );
    // An expired attempt consumes nothing.
    let info = s.vault.get_vault(vault_id);
    assert_eq!(info.next_leaf, 0);
    assert_eq!(info.nonce, 0);
    assert_eq!(s.vault.balance_of(vault_id, s.token), 1000);

    // exactly at the expiry it is still valid: the rule is `timestamp > expiry`
    start_cheat_block_timestamp_global(expiry);
    s.vault.withdraw(vault_id, s.token, BOB(), 100, expiry, sig.span());
    assert_eq!(balance(s.token, BOB()), 100);
}

#[test]
#[feature("safe_dispatcher")]
fn withdraw_expiry_cannot_be_changed_by_the_relayer() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let expiry: u64 = 1_800_000_000;
    let sig = sign_withdraw_until(@tree, 0, v, vault_id, s.token, BOB(), 100, 0, expiry);
    start_cheat_block_timestamp_global(expiry + 10);
    start_cheat_caller_address(v, RELAYER());
    // Claiming a later expiry gets past the time check and fails the signature.
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 100, expiry + 100, sig.span()),
        'Vault: invalid signature',
    );
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, sig.span()),
        'Vault: invalid signature',
    );
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 100, 0xffffffffffffffff, sig.span()),
        'Vault: invalid signature',
    );
    // Before the expiry, a different expiry than the signed one fails as well.
    start_cheat_block_timestamp_global(expiry - 10);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 100, expiry - 1, sig.span()),
        'Vault: invalid signature',
    );
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 100, expiry + 1, sig.span()),
        'Vault: invalid signature',
    );
    assert_eq!(s.vault.get_vault(vault_id).nonce, 0);
    s.vault.withdraw(vault_id, s.token, BOB(), 100, expiry, sig.span());
    assert_eq!(balance(s.token, BOB()), 100);
}

#[test]
#[feature("safe_dispatcher")]
fn rotate_root_rejects_after_expiry_and_binds_it() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let b = tree_b();
    let expiry: u64 = 1_800_000_000;
    let sig = sign_rotate_full(@tree, 0, CHAIN_ID, v, vault_id, @b, 0, expiry);

    start_cheat_block_timestamp_global(expiry + 1);
    expect_err(
        s.safe.rotate_root(vault_id, b.pub_seed, b.root, b.h, expiry, sig.span()),
        'Vault: signature expired',
    );
    // a later expiry than the signed one
    expect_err(
        s.safe.rotate_root(vault_id, b.pub_seed, b.root, b.h, expiry + 1, sig.span()),
        'Vault: invalid signature',
    );
    expect_err(
        s.safe.rotate_root(vault_id, b.pub_seed, b.root, b.h, EXPIRY, sig.span()),
        'Vault: invalid signature',
    );
    assert_eq!(s.vault.get_vault(vault_id).root, tree.root);
    assert_eq!(s.vault.get_vault(vault_id).nonce, 0);

    start_cheat_block_timestamp_global(expiry);
    s.vault.rotate_root(vault_id, b.pub_seed, b.root, b.h, expiry, sig.span());
    assert_eq!(s.vault.get_vault(vault_id).root, b.root);
}

#[test]
#[feature("safe_dispatcher")]
fn expiry_bounds() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    // expiry 0 at timestamp 0 is valid, at timestamp 1 it is not
    start_cheat_block_timestamp_global(1);
    let zero = sign_withdraw_until(@tree, 0, v, vault_id, s.token, BOB(), 1, 0, 0);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 1, 0, zero.span()), 'Vault: signature expired',
    );
    start_cheat_block_timestamp_global(0);
    s.vault.withdraw(vault_id, s.token, BOB(), 1, 0, zero.span());
    // the largest expiry at the largest timestamp
    let max: u64 = 0xffffffffffffffff;
    start_cheat_block_timestamp_global(max);
    let late = sign_withdraw_until(@tree, 1, v, vault_id, s.token, BOB(), 1, 1, max - 1);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 1, max - 1, late.span()),
        'Vault: signature expired',
    );
    let last = sign_withdraw_until(@tree, 1, v, vault_id, s.token, BOB(), 1, 1, max);
    s.vault.withdraw(vault_id, s.token, BOB(), 1, max, last.span());
    assert_eq!(balance(s.token, BOB()), 2);
}

#[test]
#[feature("safe_dispatcher")]
fn v1_signatures_are_rejected() {
    // A signature over the old V1 message (no expiry, V1 tag) is worthless on
    // the hardened vault, whatever expiry the caller passes.
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let v1_withdraw = poseidon_hash_span(
        [
            'WOTS_VAULT_WITHDRAW_V1', CHAIN_ID, v.into(), vault_id, s.token.into(), BOB().into(),
            100, 0, 0,
        ]
            .span(),
    );
    let sig = signer::sign(@tree, 0, v1_withdraw);
    for expiry in array![0_u64, 1, EXPIRY, 0xffffffffffffffff] {
        expect_err(
            s.safe.withdraw(vault_id, s.token, BOB(), 100, expiry, sig.span()),
            'Vault: invalid signature',
        );
    }
    let b = tree_b();
    let v1_rotate = poseidon_hash_span(
        [
            'WOTS_VAULT_ROTATE_V1', CHAIN_ID, v.into(), vault_id, b.pub_seed, b.root, b.h.into(), 0,
        ]
            .span(),
    );
    let sig = signer::sign(@tree, 0, v1_rotate);
    expect_err(
        s.safe.rotate_root(vault_id, b.pub_seed, b.root, b.h, EXPIRY, sig.span()),
        'Vault: invalid signature',
    );
    // The V2 message under the V1 tag is rejected too: the tag is part of it.
    let wrong_tag = poseidon_hash_span(
        [
            'WOTS_VAULT_WITHDRAW_V1', CHAIN_ID, v.into(), vault_id, s.token.into(), BOB().into(),
            100, 0, 0, EXPIRY.into(),
        ]
            .span(),
    );
    let sig = signer::sign(@tree, 0, wrong_tag);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, sig.span()),
        'Vault: invalid signature',
    );
    assert_eq!(s.vault.get_vault(vault_id).nonce, 0);
}

#[test]
#[feature("safe_dispatcher")]
fn rotate_binds_chain_id_and_contract_address() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let b = tree_b();
    let (ps, root, h) = (b.pub_seed, b.root, b.h);
    // signed for another chain
    let foreign = sign_rotate_full(@tree, 0, OTHER_CHAIN_ID, v, vault_id, @b, 0, EXPIRY);
    expect_err(
        s.safe.rotate_root(vault_id, ps, root, h, EXPIRY, foreign.span()),
        'Vault: invalid signature',
    );
    // signed for another vault contract
    let elsewhere = sign_rotate_full(@tree, 0, CHAIN_ID, addr('other vault'), vault_id, @b, 0, EXPIRY);
    expect_err(
        s.safe.rotate_root(vault_id, ps, root, h, EXPIRY, elsewhere.span()),
        'Vault: invalid signature',
    );
    // signed for another vault id
    let other_id = sign_rotate_full(@tree, 0, CHAIN_ID, v, vault_id + 1, @b, 0, EXPIRY);
    expect_err(
        s.safe.rotate_root(vault_id, ps, root, h, EXPIRY, other_id.span()),
        'Vault: invalid signature',
    );
    assert_eq!(s.vault.get_vault(vault_id).root, tree.root);
    // The chain id is read at call time: the foreign one works where it belongs.
    snforge_std::start_cheat_chain_id(v, OTHER_CHAIN_ID);
    s.vault.rotate_root(vault_id, ps, root, h, EXPIRY, foreign.span());
    assert_eq!(s.vault.get_vault(vault_id).root, b.root);
}

// ---------------------------------------------------------------------------
// 6. leaf index, signature length, rotation authority
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn a_spent_leaf_is_refused_for_every_later_message() {
    // h = 4. Use leaf 5, then try every leaf from 0 to 5 again with a fresh,
    // correctly signed message, as a withdrawal and as a rotation.
    let s = setup();
    let tree = tree_h4();
    let vault_id = open(s.vault, @tree);
    let v = s.vault.contract_address;
    fund_and_deposit(s.vault, s.token, vault_id, ALICE(), 1000);
    let b = tree_b();

    let sig = sign_withdraw(@tree, 5, v, vault_id, s.token, BOB(), 10, 0);
    s.vault.withdraw(vault_id, s.token, BOB(), 10, EXPIRY, sig.span());
    assert_eq!(s.vault.get_vault(vault_id).next_leaf, 6);
    for leaf in 0..6_u32 {
        let again = sign_withdraw(@tree, leaf, v, vault_id, s.token, BOB(), 10, 1);
        expect_err(
            s.safe.withdraw(vault_id, s.token, BOB(), 10, EXPIRY, again.span()),
            'Vault: leaf already used',
        );
        let rot = sign_rotate(@tree, leaf, v, vault_id, @b, 1);
        expect_err(
            s.safe.rotate_root(vault_id, b.pub_seed, b.root, b.h, EXPIRY, rot.span()),
            'Vault: leaf already used',
        );
    }
    // Nothing moved, and the next unused leaf works.
    assert_eq!(s.vault.get_vault(vault_id).nonce, 1);
    assert_eq!(balance(s.token, BOB()), 10);
    let next = sign_withdraw(@tree, 6, v, vault_id, s.token, BOB(), 10, 1);
    s.vault.withdraw(vault_id, s.token, BOB(), 10, EXPIRY, next.span());
    assert_eq!(s.vault.get_vault(vault_id).next_leaf, 7);
}

#[test]
#[feature("safe_dispatcher")]
fn the_leaf_counter_only_moves_forward_and_stops_below_the_tree_size() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let mut seen: u32 = 0;
    // h = 2: leaves 0, 1, 2 withdraw. The counter ends at 3 = 2^h - 1.
    for leaf in 0..3_u32 {
        let sig = sign_withdraw(@tree, leaf, v, vault_id, s.token, BOB(), 1, leaf.into());
        s.vault.withdraw(vault_id, s.token, BOB(), 1, EXPIRY, sig.span());
        let next = s.vault.get_vault(vault_id).next_leaf;
        assert!(next > seen);
        seen = next;
    }
    assert_eq!(seen, 3);
    // No withdrawal can push it to 4.
    let last = sign_withdraw(@tree, 3, v, vault_id, s.token, BOB(), 1, 3);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 1, EXPIRY, last.span()),
        'Vault: last leaf rotates only',
    );
    assert_eq!(s.vault.get_vault(vault_id).next_leaf, 3);
    assert_eq!(s.vault.get_vault(vault_id).leaves_left, 1);
    assert_eq!(s.vault.get_vault(vault_id).withdrawals_left, 0);
}

#[test]
#[feature("safe_dispatcher")]
fn leaf_index_out_of_bounds_is_rejected() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let b = tree_b();
    let w = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 100, 0);
    let r = sign_rotate(@tree, 0, v, vault_id, @b, 0);
    // 2^h, 2^h + 1, the largest u32: in the u32 range, outside the tree
    for leaf in array![4_felt252, 5, 1000, 0xffffffff] {
        expect_err(
            s
                .safe
                .withdraw(
                    vault_id, s.token, BOB(), 100, EXPIRY, signer::replace(w.span(), 0, leaf).span(),
                ),
            'Vault: leaf out of range',
        );
        expect_err(
            s
                .safe
                .rotate_root(
                    vault_id,
                    b.pub_seed,
                    b.root,
                    b.h,
                    EXPIRY,
                    signer::replace(r.span(), 0, leaf).span(),
                ),
            'Vault: leaf out of range',
        );
    }
    // not a u32 at all: 2^32, 2^64, 2^128, and p - 1
    for leaf in array![
        0x100000000_felt252, 0x100000003, 0x10000000000000000,
        0x100000000000000000000000000000000, -1,
    ] {
        expect_err(
            s
                .safe
                .withdraw(
                    vault_id, s.token, BOB(), 100, EXPIRY, signer::replace(w.span(), 0, leaf).span(),
                ),
            'Vault: malformed signature',
        );
        expect_err(
            s
                .safe
                .rotate_root(
                    vault_id,
                    b.pub_seed,
                    b.root,
                    b.h,
                    EXPIRY,
                    signer::replace(r.span(), 0, leaf).span(),
                ),
            'Vault: malformed signature',
        );
    }
    // A leaf index that wraps to a valid one modulo 2^32 or 2^h is not accepted.
    assert_eq!(s.vault.get_vault(vault_id).nonce, 0);
    s.vault.withdraw(vault_id, s.token, BOB(), 100, EXPIRY, w.span());
}

fn resized(sig: Span<felt252>, len: u32) -> Array<felt252> {
    let mut out: Array<felt252> = array![];
    for i in 0..len {
        if i < sig.len() {
            out.append(*sig.at(i));
        } else {
            out.append(0);
        }
    }
    out
}

#[test]
#[feature("safe_dispatcher")]
fn signature_length_is_exactly_66_plus_h() {
    // h = 2 needs 68 felts and h = 4 needs 70. Every other length is refused
    // before any hashing, for withdraw and for rotate.
    let s = setup();
    let v = s.vault.contract_address;
    let b = tree_b();
    let trees: Array<Tree> = array![tree_a(), tree_h4()];
    for tree in trees {
        let vault_id = open(s.vault, @tree);
        fund_and_deposit(s.vault, s.token, vault_id, ALICE(), 100);
        let good = 66 + tree.h;
        let w = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 10, 0);
        let r = sign_rotate(@tree, 1, v, vault_id, @b, 1);
        assert_eq!(w.len(), good);
        assert_eq!(r.len(), good);
        assert_eq!(wots::signature_length(tree.h), good);
        for len in array![0_u32, 1, 65, 66, good - 1, good + 1, good + 2, 66 + 20, 66 + 21, 200] {
            if len != good {
                expect_err(
                    s
                        .safe
                        .withdraw(
                            vault_id, s.token, BOB(), 10, EXPIRY, resized(w.span(), len).span(),
                        ),
                    'Vault: malformed signature',
                );
                expect_err(
                    s
                        .safe
                        .rotate_root(
                            vault_id,
                            b.pub_seed,
                            b.root,
                            b.h,
                            EXPIRY,
                            resized(r.span(), len).span(),
                        ),
                    'Vault: malformed signature',
                );
            }
        }
        assert_eq!(s.vault.get_vault(vault_id).nonce, 0);
        // the exact length passes
        s.vault.withdraw(vault_id, s.token, BOB(), 10, EXPIRY, w.span());
        s.vault.rotate_root(vault_id, b.pub_seed, b.root, b.h, EXPIRY, r.span());
    }
}

#[test]
fn the_pure_verifier_also_refuses_every_other_length() {
    // `wots::verify` does not rely on its caller for the length check.
    let v = *basic::sig_vectors().at(4);
    assert_eq!(v.h, 4);
    for len in array![0_u32, 1, 66, 69, 71, 86] {
        assert!(!wots::verify(v.pub_seed, v.root, v.h, v.msg, resized(v.sig, len).span()));
        assert_eq!(
            wots::compute_root(v.pub_seed, v.root, v.h, v.msg, resized(v.sig, len).span()), None,
        );
    }
    assert!(wots::verify(v.pub_seed, v.root, v.h, v.msg, resized(v.sig, 70).span()));
}

#[test]
#[feature("safe_dispatcher")]
fn rotation_needs_a_signature_of_the_current_tree() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let b = tree_b();
    let c = tree_c();

    // The new tree cannot install itself.
    let by_new = sign_rotate(@b, 0, v, vault_id, @b, 0);
    expect_err(
        s.safe.rotate_root(vault_id, b.pub_seed, b.root, b.h, EXPIRY, by_new.span()),
        'Vault: invalid signature',
    );
    // An unrelated tree cannot either.
    let by_other = sign_rotate(@c, 0, v, vault_id, @b, 0);
    expect_err(
        s.safe.rotate_root(vault_id, b.pub_seed, b.root, b.h, EXPIRY, by_other.span()),
        'Vault: invalid signature',
    );
    // The current tree can, with any unused leaf. Here: leaf 2.
    let by_current = sign_rotate(@tree, 2, v, vault_id, @b, 0);
    s.vault.rotate_root(vault_id, b.pub_seed, b.root, b.h, EXPIRY, by_current.span());
    assert_eq!(s.vault.get_vault(vault_id).root, b.root);

    // From here the old tree has no authority, not even with its last leaf.
    let by_old = sign_rotate(@tree, 3, v, vault_id, @c, 1);
    expect_err(
        s.safe.rotate_root(vault_id, c.pub_seed, c.root, c.h, EXPIRY, by_old.span()),
        'Vault: invalid signature',
    );
    let old_withdraw = sign_withdraw(@tree, 0, v, vault_id, s.token, BOB(), 1, 1);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 1, EXPIRY, old_withdraw.span()),
        'Vault: invalid signature',
    );
    // The current tree (B) rotates on, with its last leaf.
    let by_b = sign_rotate(@b, 3, v, vault_id, @c, 1);
    s.vault.rotate_root(vault_id, c.pub_seed, c.root, c.h, EXPIRY, by_b.span());
    assert_eq!(s.vault.get_vault(vault_id).root, c.root);
    assert_eq!(s.vault.get_vault(vault_id).next_leaf, 0);
    assert_eq!(s.vault.get_vault(vault_id).nonce, 2);
    assert_eq!(s.vault.balance_of(vault_id, s.token), 1000);
}

#[test]
#[feature("safe_dispatcher")]
fn the_last_leaf_rotates_and_nothing_else() {
    let (s, tree, vault_id) = funded();
    let v = s.vault.contract_address;
    let b = tree_b();
    // last leaf, valid withdrawal signature: refused
    let w = sign_withdraw(@tree, 3, v, vault_id, s.token, BOB(), 1, 0);
    expect_err(
        s.safe.withdraw(vault_id, s.token, BOB(), 1, EXPIRY, w.span()),
        'Vault: last leaf rotates only',
    );
    // last leaf, rotation: accepted, straight from a fresh vault
    let r = sign_rotate(@tree, 3, v, vault_id, @b, 0);
    s.vault.rotate_root(vault_id, b.pub_seed, b.root, b.h, EXPIRY, r.span());
    assert_eq!(s.vault.get_vault(vault_id).root, b.root);
    // and its signature cannot be used a second time
    expect_err(
        s.safe.rotate_root(vault_id, b.pub_seed, b.root, b.h, EXPIRY, r.span()),
        'Vault: tree already used',
    );
}
