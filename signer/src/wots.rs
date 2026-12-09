//! Spec sections 4 to 6: one-time keys, signing and verifying.

use starknet_crypto::Felt;

use crate::hash::{hades0, hn, short_string};
use crate::params::*;
use crate::tree::Tree;
use crate::Error;

/// Felts in a serialized signature before the authentication path:
/// the leaf index and the 65 chain values.
pub const SIG_HEADER_LEN: usize = 1 + LEN;

/// `sk[leaf][i] = Hn(adrs(4, leaf, i, 0), sk_seed, pub_seed)`.
pub fn secret_element(sk_seed: &Felt, pub_seed: &Felt, leaf: u32, i: u32) -> Felt {
    hn(&[adrs(ADRS_SECRET, leaf, i, 0), *sk_seed, *pub_seed])
}

/// `chain(x, leaf, i, from, to)`: apply the chain step for `s = from .. to - 1`.
pub fn chain(mut x: Felt, pub_seed: &Felt, leaf: u32, i: u32, from: u32, to: u32) -> Felt {
    debug_assert!(from <= to && to <= W - 1);
    let mut a = adrs(ADRS_CHAIN, leaf, i, from);
    for _ in from..to {
        x = hades0(x, *pub_seed, a);
        a += Felt::ONE;
    }
    x
}

/// `leafpk = Hn(adrs(2, leaf, 0, 0), pub_seed, top[0], ..., top[64])`.
pub fn compress_leaf(pub_seed: &Felt, leaf: u32, tops: &[Felt; LEN]) -> Felt {
    let mut buf = [Felt::ZERO; LEN + 2];
    buf[0] = adrs(ADRS_LEAF, leaf, 0, 0);
    buf[1] = *pub_seed;
    buf[2..].copy_from_slice(tops);
    hn(&buf)
}

/// The compressed public key of one leaf, computed from the seeds.
/// This is the unit of work of key generation: 65 secrets, 975 chain steps
/// and one compression.
pub fn leaf_public_key(sk_seed: &Felt, pub_seed: &Felt, leaf: u32) -> Felt {
    let mut tops = [Felt::ZERO; LEN];
    for (i, top) in tops.iter_mut().enumerate() {
        let sk = secret_element(sk_seed, pub_seed, leaf, i as u32);
        *top = chain(sk, pub_seed, leaf, i as u32, 0, W - 1);
    }
    compress_leaf(pub_seed, leaf, &tops)
}

/// `node(level, index, left, right) = Hn(adrs(3, 0, level, index), pub_seed, left, right)`.
pub fn tree_node(pub_seed: &Felt, level: u32, index: u32, left: &Felt, right: &Felt) -> Felt {
    hn(&[adrs(ADRS_NODE, 0, level, index), *pub_seed, *left, *right])
}

/// `key_id = Hn('WOTS_KEY_V1', pub_seed, root, h)`.
pub fn key_id(pub_seed: &Felt, root: &Felt, h: u32) -> Felt {
    hn(&[short_string("WOTS_KEY_V1"), *pub_seed, *root, Felt::from(h)])
}

/// `d = Hn(adrs(5, leaf, 0, 0), pub_seed, root, m)`.
pub fn message_digest(pub_seed: &Felt, root: &Felt, leaf: u32, msg: &Felt) -> Felt {
    hn(&[adrs(ADRS_DIGEST, leaf, 0, 0), *pub_seed, *root, *msg])
}

/// The 65 base 16 digits of a digest: 62 little endian nibbles of
/// `d mod 2^248`, then the 3 little endian nibbles of the checksum.
pub fn digits(d: &Felt) -> [u8; LEN] {
    let be = d.to_bytes_be();
    let mut out = [0u8; LEN];
    let mut csum: u32 = 0;
    // be[31] is the least significant byte. Bytes 1..=31 hold the low 248 bits.
    for k in 0..31 {
        let byte = be[31 - k];
        let lo = byte & 15;
        let hi = byte >> 4;
        out[2 * k] = lo;
        out[2 * k + 1] = hi;
        csum += (15 - lo as u32) + (15 - hi as u32);
    }
    out[LEN1] = (csum & 15) as u8;
    out[LEN1 + 1] = ((csum >> 4) & 15) as u8;
    out[LEN1 + 2] = ((csum >> 8) & 15) as u8;
    out
}

/// Sign message hash `msg` with one-time key `leaf` of `tree`.
///
/// Returns the serialized signature `[leaf, sig[0..65], path[0..h]]`.
///
/// Before anything leaves this function the leaf public key is recomputed
/// from the seeds and checked against the cached tree, all the way up to the
/// cached root. A stale or corrupted cache is rejected with
/// [`Error::CacheMismatch`] instead of producing a signature for a wrong root.
///
/// The caller owns the one-time rule: never sign two different messages with
/// the same leaf.
///
/// Secret chain values are plain field elements on the stack and are not
/// wiped after use (the field type offers no way to do that reliably). Treat
/// the memory of a signing process as sensitive.
pub fn sign(
    sk_seed: &Felt,
    pub_seed: &Felt,
    tree: &Tree,
    leaf: u32,
    msg: &Felt,
) -> Result<Vec<Felt>, Error> {
    let h = tree.height();
    if leaf >= tree.leaf_count() {
        return Err(Error::LeafOutOfRange);
    }
    let root = tree.root();
    let dg = digits(&message_digest(pub_seed, &root, leaf, msg));

    let mut out = Vec::with_capacity(SIG_HEADER_LEN + h as usize);
    out.push(Felt::from(leaf));
    let mut tops = [Felt::ZERO; LEN];
    for i in 0..LEN {
        let sk = secret_element(sk_seed, pub_seed, leaf, i as u32);
        let s = chain(sk, pub_seed, leaf, i as u32, 0, dg[i] as u32);
        tops[i] = chain(s, pub_seed, leaf, i as u32, dg[i] as u32, W - 1);
        out.push(s);
    }

    // Consistency check of the cache against the seeds.
    let mut node = compress_leaf(pub_seed, leaf, &tops);
    if node != tree.node(0, leaf) {
        return Err(Error::CacheMismatch);
    }
    let path = tree.path(leaf)?;
    let mut idx = leaf;
    for (k, sibling) in path.iter().enumerate() {
        let level = k as u32 + 1;
        node = if idx & 1 == 0 {
            tree_node(pub_seed, level, idx >> 1, &node, sibling)
        } else {
            tree_node(pub_seed, level, idx >> 1, sibling, &node)
        };
        idx >>= 1;
    }
    if node != root {
        return Err(Error::CacheMismatch);
    }
    out.extend_from_slice(&path);
    Ok(out)
}

/// Recompute the tree root from a signature (spec section 6) without the
/// final comparison. `root` is needed because the message digest binds it.
///
/// Returns `None` when the signature is structurally invalid: too short, a
/// path that is not `h` long, or a leaf index that is not below `2^h`.
pub fn compute_root(
    pub_seed: &Felt,
    root: &Felt,
    h: u32,
    msg: &Felt,
    sig: &[Felt],
) -> Option<Felt> {
    if !valid_height(h) || sig.len() != SIG_HEADER_LEN + h as usize {
        return None;
    }
    let leaf = felt_to_u32(&sig[0])?;
    if leaf >= (1u32 << h) {
        return None;
    }
    let dg = digits(&message_digest(pub_seed, root, leaf, msg));
    let mut tops = [Felt::ZERO; LEN];
    for i in 0..LEN {
        tops[i] = chain(sig[1 + i], pub_seed, leaf, i as u32, dg[i] as u32, W - 1);
    }
    let mut node = compress_leaf(pub_seed, leaf, &tops);
    let mut idx = leaf;
    for level in 1..=h {
        let sibling = &sig[SIG_HEADER_LEN + level as usize - 1];
        node = if idx & 1 == 0 {
            tree_node(pub_seed, level, idx >> 1, &node, sibling)
        } else {
            tree_node(pub_seed, level, idx >> 1, sibling, &node)
        };
        idx >>= 1;
    }
    Some(node)
}

/// Verify a serialized signature against the commitment `(pub_seed, root, h)`.
pub fn verify(pub_seed: &Felt, root: &Felt, h: u32, msg: &Felt, sig: &[Felt]) -> bool {
    match compute_root(pub_seed, root, h, msg, sig) {
        Some(node) => node == *root,
        None => false,
    }
}

/// The leaf index carried in a serialized signature, if well formed.
pub fn signature_leaf(sig: &[Felt]) -> Option<u32> {
    sig.first().and_then(felt_to_u32)
}

fn felt_to_u32(f: &Felt) -> Option<u32> {
    let be = f.to_bytes_be();
    if be[..28].iter().any(|b| *b != 0) {
        return None;
    }
    Some(u32::from_be_bytes([be[28], be[29], be[30], be[31]]))
}
