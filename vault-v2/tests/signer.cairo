//! Test-only WOTS+ key generation and signing in Cairo (docs/SPEC.md sections
//! 4 and 5). Lives under `tests/`, so it is never part of a deployed class.
//!
//! It is written the plain way, with `poseidon_hash_span` and simple loops,
//! and shares no code with the unrolled verifier in `src/wots.cairo`. That
//! makes it an independent check of the verifier. It is itself checked
//! against the Rust vectors in `test_wots.cairo`.

use core::poseidon::{hades_permutation, poseidon_hash_span};

const TWO_POW_32: felt252 = 0x100000000;
const TWO_POW_64: felt252 = 0x10000000000000000;
const TWO_POW_96: felt252 = 0x1000000000000000000000000;

/// `adrs(type, leaf, a, b)`.
pub fn adrs(ty: u32, leaf: u32, a: u32, b: u32) -> felt252 {
    ty.into() * TWO_POW_96 + leaf.into() * TWO_POW_64 + a.into() * TWO_POW_32 + b.into()
}

pub fn pow2(h: u32) -> u32 {
    let mut out: u32 = 1;
    for _ in 0..h {
        out *= 2;
    }
    out
}

/// `sk[leaf][i]`.
pub fn secret_element(sk_seed: felt252, pub_seed: felt252, leaf: u32, i: u32) -> felt252 {
    poseidon_hash_span([adrs(4, leaf, i, 0), sk_seed, pub_seed].span())
}

/// `chain(x, leaf, i, from, to)`.
pub fn chain(mut x: felt252, pub_seed: felt252, leaf: u32, i: u32, from: u32, to: u32) -> felt252 {
    let mut s = from;
    while s != to {
        let (out, _, _) = hades_permutation(x, pub_seed, adrs(1, leaf, i, s));
        x = out;
        s += 1;
    }
    x
}

/// `leafpk[leaf]`.
pub fn leaf_public_key(sk_seed: felt252, pub_seed: felt252, leaf: u32) -> felt252 {
    let mut input: Array<felt252> = array![adrs(2, leaf, 0, 0), pub_seed];
    for i in 0..65_u32 {
        input.append(chain(secret_element(sk_seed, pub_seed, leaf, i), pub_seed, leaf, i, 0, 15));
    }
    poseidon_hash_span(input.span())
}

/// The 65 digits of a digest: 62 little endian nibbles of `d mod 2^248`, then
/// the 3 little endian nibbles of the checksum.
pub fn digits(d: felt252) -> Array<u32> {
    let d: u256 = d.into();
    let mut out: Array<u32> = array![];
    let mut csum: u32 = 0;
    let mut rem: u256 = d;
    for _ in 0..62_u32 {
        let digit: u32 = (rem % 16).try_into().unwrap();
        rem = rem / 16;
        csum += 15 - digit;
        out.append(digit);
    }
    for _ in 0..3_u32 {
        out.append(csum % 16);
        csum = csum / 16;
    }
    out
}

/// A key tree with every node: level 0 (leaves) first, the root last.
#[derive(Drop, Clone)]
pub struct Tree {
    pub sk_seed: felt252,
    pub pub_seed: felt252,
    pub h: u32,
    pub nodes: Array<felt252>,
    pub root: felt252,
}

/// Builds the inner nodes on top of `2^h` leaf public keys.
pub fn tree_from_leaves(
    sk_seed: felt252, pub_seed: felt252, h: u32, leaves: Span<felt252>,
) -> Tree {
    assert(leaves.len() == pow2(h), 'signer: wrong leaf count');
    let mut nodes: Array<felt252> = array![];
    for leaf in leaves {
        nodes.append(*leaf);
    }
    let mut start: u32 = 0;
    for level in 1..h + 1 {
        let width = pow2(h - level);
        for index in 0..width {
            let left = *nodes.at(start + 2 * index);
            let right = *nodes.at(start + 2 * index + 1);
            nodes.append(poseidon_hash_span([adrs(3, 0, level, index), pub_seed, left, right].span()));
        }
        start += width * 2;
    }
    let root = *nodes.at(nodes.len() - 1);
    Tree { sk_seed, pub_seed, h, nodes, root }
}

/// Full key generation. Slow for anything above h = 4.
pub fn keygen(sk_seed: felt252, pub_seed: felt252, h: u32) -> Tree {
    let mut leaves: Array<felt252> = array![];
    for leaf in 0..pow2(h) {
        leaves.append(leaf_public_key(sk_seed, pub_seed, leaf));
    }
    tree_from_leaves(sk_seed, pub_seed, h, leaves.span())
}

/// Loads a tree whose nodes were computed elsewhere (leaves first, root last).
pub fn tree_from_nodes(sk_seed: felt252, pub_seed: felt252, h: u32, nodes: Span<felt252>) -> Tree {
    assert(nodes.len() == 2 * pow2(h) - 1, 'signer: wrong node count');
    let mut copy: Array<felt252> = array![];
    for n in nodes {
        copy.append(*n);
    }
    let root = *nodes.at(nodes.len() - 1);
    Tree { sk_seed, pub_seed, h, nodes: copy, root }
}

/// The `h` sibling nodes of `leaf`, from level 0 up.
pub fn path(tree: @Tree, leaf: u32) -> Array<felt252> {
    let h = *tree.h;
    let mut out: Array<felt252> = array![];
    let mut idx = leaf;
    let mut start: u32 = 0;
    for level in 0..h {
        let sibling = if idx % 2 == 0 {
            idx + 1
        } else {
            idx - 1
        };
        out.append(*tree.nodes.at(start + sibling));
        start += pow2(h - level);
        idx = idx / 2;
    }
    out
}

/// Serialized signature `[leaf, sig[0..65], path[0..h]]` of `msg` under `leaf`.
pub fn sign(tree: @Tree, leaf: u32, msg: felt252) -> Array<felt252> {
    let pub_seed = *tree.pub_seed;
    let d = poseidon_hash_span([adrs(5, leaf, 0, 0), pub_seed, *tree.root, msg].span());
    let dg = digits(d);
    let mut out: Array<felt252> = array![leaf.into()];
    for i in 0..65_u32 {
        let sk = secret_element(*tree.sk_seed, pub_seed, leaf, i);
        out.append(chain(sk, pub_seed, leaf, i, 0, *dg.at(i)));
    }
    for p in path(tree, leaf) {
        out.append(p);
    }
    out
}

/// Copy of `sig` with `delta` added to the felt at `index`.
pub fn tamper(sig: Span<felt252>, index: u32, delta: felt252) -> Array<felt252> {
    let mut out: Array<felt252> = array![];
    let mut i: u32 = 0;
    for x in sig {
        if i == index {
            out.append(*x + delta);
        } else {
            out.append(*x);
        }
        i += 1;
    }
    out
}

// ---------------------------------------------------------------------------
// Forger's tools and a digit level verifier, for the adversarial tests
// ---------------------------------------------------------------------------

/// Copy of `sig` with chain `i` hashed forward from digit `from` to digit
/// `to`. This needs no secret: it is what anyone holding a signature can do.
pub fn advance(
    sig: Span<felt252>, pub_seed: felt252, leaf: u32, i: u32, from: u32, to: u32,
) -> Array<felt252> {
    assert(from <= to && to <= 15, 'signer: bad advance');
    let mut out: Array<felt252> = array![];
    let mut k: u32 = 0;
    for x in sig {
        if k == i + 1 {
            out.append(chain(*x, pub_seed, leaf, i, from, to));
        } else {
            out.append(*x);
        }
        k += 1;
    }
    out
}

/// The 62 message digits in `message_digits` followed by their correct
/// checksum digits.
pub fn with_checksum(message_digits: Span<u32>) -> Array<u32> {
    assert(message_digits.len() == 62, 'signer: need 62 digits');
    let mut out: Array<u32> = array![];
    let mut csum: u32 = 0;
    for d in message_digits {
        assert(*d < 16, 'signer: digit above 15');
        csum += 15 - *d;
        out.append(*d);
    }
    for _ in 0..3_u32 {
        out.append(csum % 16);
        csum = csum / 16;
    }
    out
}

/// The checksum value encoded by digits 62, 63 and 64.
pub fn checksum_value(dg: Span<u32>) -> u32 {
    *dg.at(62) + 16 * *dg.at(63) + 256 * *dg.at(64)
}

/// Spec section 6 with the 65 digits given from outside instead of derived
/// from a message: "would this signature be accepted if the message had these
/// digits". Written with plain loops, independent of `src/wots.cairo`.
pub fn root_for_digits(pub_seed: felt252, h: u32, dg: Span<u32>, sig: Span<felt252>) -> felt252 {
    assert(dg.len() == 65 && sig.len() == 66 + h, 'signer: bad lengths');
    let leaf: u32 = (*sig.at(0)).try_into().unwrap();
    let mut input: Array<felt252> = array![adrs(2, leaf, 0, 0), pub_seed];
    for i in 0..65_u32 {
        input.append(chain(*sig.at(1 + i), pub_seed, leaf, i, *dg.at(i), 15));
    }
    let mut node = poseidon_hash_span(input.span());
    let mut idx = leaf;
    for level in 1..h + 1 {
        let sibling = *sig.at(65 + level);
        node =
            if idx % 2 == 0 {
                poseidon_hash_span([adrs(3, 0, level, idx / 2), pub_seed, node, sibling].span())
            } else {
                poseidon_hash_span([adrs(3, 0, level, idx / 2), pub_seed, sibling, node].span())
            };
        idx = idx / 2;
    }
    node
}

/// A key tree of any height of which only one leaf is known: the leaf public
/// key of `leaf` is real, every sibling on its path is an arbitrary value.
/// The root commits to that leaf exactly like a full tree would, so `leaf`
/// can sign and nothing else can. This makes h = 20 testable without
/// computing a million leaves.
#[derive(Drop, Clone)]
pub struct SparseTree {
    pub sk_seed: felt252,
    pub pub_seed: felt252,
    pub h: u32,
    pub leaf: u32,
    pub path: Array<felt252>,
    pub root: felt252,
}

pub fn sparse_tree(sk_seed: felt252, pub_seed: felt252, h: u32, leaf: u32) -> SparseTree {
    assert(leaf < pow2(h), 'signer: leaf out of range');
    let mut path: Array<felt252> = array![];
    let mut node = leaf_public_key(sk_seed, pub_seed, leaf);
    let mut idx = leaf;
    for level in 1..h + 1 {
        let sibling = poseidon_hash_span(['sparse sibling', sk_seed, level.into()].span());
        path.append(sibling);
        node =
            if idx % 2 == 0 {
                poseidon_hash_span([adrs(3, 0, level, idx / 2), pub_seed, node, sibling].span())
            } else {
                poseidon_hash_span([adrs(3, 0, level, idx / 2), pub_seed, sibling, node].span())
            };
        idx = idx / 2;
    }
    SparseTree { sk_seed, pub_seed, h, leaf, path, root: node }
}

/// Signature of `msg` under the one known leaf of a sparse tree.
pub fn sign_sparse(tree: @SparseTree, msg: felt252) -> Array<felt252> {
    let pub_seed = *tree.pub_seed;
    let leaf = *tree.leaf;
    let d = poseidon_hash_span([adrs(5, leaf, 0, 0), pub_seed, *tree.root, msg].span());
    let dg = digits(d);
    let mut out: Array<felt252> = array![leaf.into()];
    for i in 0..65_u32 {
        let sk = secret_element(*tree.sk_seed, pub_seed, leaf, i);
        out.append(chain(sk, pub_seed, leaf, i, 0, *dg.at(i)));
    }
    for p in tree.path.span() {
        out.append(*p);
    }
    out
}

/// Copy of `sig` with the felt at `index` replaced by `value`.
pub fn replace(sig: Span<felt252>, index: u32, value: felt252) -> Array<felt252> {
    let mut out: Array<felt252> = array![];
    let mut i: u32 = 0;
    for x in sig {
        if i == index {
            out.append(value);
        } else {
            out.append(*x);
        }
        i += 1;
    }
    out
}
