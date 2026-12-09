//! Spec section 4: the key tree, with a node cache so that signing does not
//! repeat key generation.

use starknet_crypto::Felt;

use crate::params::valid_height;
use crate::wots::{leaf_public_key, tree_node};
use crate::Error;

/// A full key tree: every node from the leaves (level 0) to the root (level h).
///
/// The cache holds public values only. It can be stored anywhere; secrecy is
/// not required, integrity is checked again at signing time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tree {
    h: u32,
    /// Level 0 first (`2^h` nodes), then level 1, and so on. The root is last.
    nodes: Vec<Felt>,
}

impl Tree {
    /// Number of nodes of a tree of height `h`: `2^(h+1) - 1`.
    pub fn node_count(h: u32) -> usize {
        (1usize << (h + 1)) - 1
    }

    /// Byte length of the serialized cache: 32 bytes per node.
    pub fn byte_len(h: u32) -> usize {
        Self::node_count(h) * 32
    }

    /// Generate the tree for `(sk_seed, pub_seed, h)`.
    ///
    /// With the `parallel` feature all cores are used (native targets only).
    /// `progress`, when given,
    /// is called with `(leaves_done, leaves_total)`. Calls can arrive from
    /// several threads and slightly out of order.
    pub fn generate(
        sk_seed: &Felt,
        pub_seed: &Felt,
        h: u32,
        progress: Option<&(dyn Fn(u32, u32) + Sync)>,
    ) -> Result<Tree, Error> {
        if !valid_height(h) {
            return Err(Error::BadHeight);
        }
        let n = 1u32 << h;
        let leaves = generate_leaves(sk_seed, pub_seed, 0, n, n, progress);
        Tree::from_leaves(pub_seed, h, leaves)
    }

    /// Single threaded generation with a mutable progress callback.
    pub fn generate_seq(
        sk_seed: &Felt,
        pub_seed: &Felt,
        h: u32,
        mut progress: Option<&mut dyn FnMut(u32, u32)>,
    ) -> Result<Tree, Error> {
        if !valid_height(h) {
            return Err(Error::BadHeight);
        }
        let n = 1u32 << h;
        let mut leaves = Vec::with_capacity(n as usize);
        for leaf in 0..n {
            leaves.push(leaf_public_key(sk_seed, pub_seed, leaf));
            if let Some(cb) = progress.as_mut() {
                cb(leaf + 1, n);
            }
        }
        Tree::from_leaves(pub_seed, h, leaves)
    }

    /// Build the inner nodes on top of the `2^h` leaf public keys.
    pub fn from_leaves(pub_seed: &Felt, h: u32, leaves: Vec<Felt>) -> Result<Tree, Error> {
        if !valid_height(h) {
            return Err(Error::BadHeight);
        }
        if leaves.len() != 1usize << h {
            return Err(Error::BadNodeCache);
        }
        let mut nodes = leaves;
        nodes.reserve(Self::node_count(h) - nodes.len());
        let mut start = 0usize;
        for level in 1..=h {
            let width = 1usize << (h - level);
            for index in 0..width {
                let left = nodes[start + 2 * index];
                let right = nodes[start + 2 * index + 1];
                nodes.push(tree_node(pub_seed, level, index as u32, &left, &right));
            }
            start += width * 2;
        }
        Ok(Tree { h, nodes })
    }

    /// Tree height.
    pub fn height(&self) -> u32 {
        self.h
    }

    /// Number of one-time keys, `2^h`.
    pub fn leaf_count(&self) -> u32 {
        1u32 << self.h
    }

    /// The root, node `(h, 0)`.
    pub fn root(&self) -> Felt {
        *self.nodes.last().expect("tree is never empty")
    }

    /// The leaf public keys, level 0.
    pub fn leaves(&self) -> &[Felt] {
        &self.nodes[..1usize << self.h]
    }

    /// Node at `(level, index)`. Panics when out of range.
    pub fn node(&self, level: u32, index: u32) -> Felt {
        assert!(level <= self.h && index < (1u32 << (self.h - level)));
        self.nodes[self.level_offset(level) + index as usize]
    }

    fn level_offset(&self, level: u32) -> usize {
        // sum of 2^(h-k) for k in 0..level
        (1usize << (self.h + 1)) - (1usize << (self.h + 1 - level))
    }

    /// The `h` sibling nodes of `leaf`, from level 0 up to level `h - 1`.
    pub fn path(&self, leaf: u32) -> Result<Vec<Felt>, Error> {
        if leaf >= self.leaf_count() {
            return Err(Error::LeafOutOfRange);
        }
        let mut out = Vec::with_capacity(self.h as usize);
        let mut idx = leaf;
        for level in 0..self.h {
            out.push(self.node(level, idx ^ 1));
            idx >>= 1;
        }
        Ok(out)
    }

    /// Serialize every node as 32 big endian bytes, level 0 first.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.nodes.len() * 32);
        for n in &self.nodes {
            out.extend_from_slice(&n.to_bytes_be());
        }
        out
    }

    /// Load a cache written by [`Tree::to_bytes`]. Only the shape and the
    /// canonical encoding of each felt are checked here. [`crate::sign`]
    /// checks the content against the seeds.
    pub fn from_bytes(h: u32, bytes: &[u8]) -> Result<Tree, Error> {
        if !valid_height(h) {
            return Err(Error::BadHeight);
        }
        if bytes.len() != Self::byte_len(h) {
            return Err(Error::BadNodeCache);
        }
        let mut nodes = Vec::with_capacity(Self::node_count(h));
        for chunk in bytes.chunks_exact(32) {
            let mut raw = [0u8; 32];
            raw.copy_from_slice(chunk);
            let f = Felt::from_bytes_be(&raw);
            if f.to_bytes_be() != raw {
                return Err(Error::BadNodeCache);
            }
            nodes.push(f);
        }
        Ok(Tree { h, nodes })
    }

    /// Recompute every inner node from the cached leaves and compare.
    pub fn is_consistent(&self, pub_seed: &Felt) -> bool {
        match Tree::from_leaves(pub_seed, self.h, self.leaves().to_vec()) {
            Ok(t) => t.nodes == self.nodes,
            Err(_) => false,
        }
    }
}

/// Compute the leaf public keys `start .. start + count`.
///
/// This is the expensive part of key generation and is independent per leaf,
/// so callers can split the range over workers and join the results with
/// [`Tree::from_leaves`]. `total` is only passed through to `progress`.
pub fn generate_leaves(
    sk_seed: &Felt,
    pub_seed: &Felt,
    start: u32,
    count: u32,
    total: u32,
    progress: Option<&(dyn Fn(u32, u32) + Sync)>,
) -> Vec<Felt> {
    #[cfg(all(feature = "parallel", not(target_arch = "wasm32")))]
    {
        use rayon::prelude::*;
        use std::sync::atomic::{AtomicU32, Ordering};
        let done = AtomicU32::new(0);
        (start..start + count)
            .into_par_iter()
            .map(|leaf| {
                let pk = leaf_public_key(sk_seed, pub_seed, leaf);
                if let Some(cb) = progress {
                    let d = done.fetch_add(1, Ordering::Relaxed) + 1;
                    cb(d, total);
                }
                pk
            })
            .collect()
    }
    #[cfg(not(all(feature = "parallel", not(target_arch = "wasm32"))))]
    {
        let mut out = Vec::with_capacity(count as usize);
        for (k, leaf) in (start..start + count).enumerate() {
            out.push(leaf_public_key(sk_seed, pub_seed, leaf));
            if let Some(cb) = progress {
                cb(k as u32 + 1, total);
            }
        }
        out
    }
}
