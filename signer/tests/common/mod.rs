//! Helpers shared by the integration tests.
#![allow(dead_code)]

use std::sync::OnceLock;

use wots::{seed, Felt, Tree};

/// The public test mnemonic. Never use it for anything real.
pub const TEST_MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

pub fn fe(hex: &str) -> Felt {
    Felt::from_hex(hex).expect("hex felt")
}

pub struct Keys {
    pub sk_seed: Felt,
    pub pub_seed: Felt,
    pub tree: Tree,
}

/// The tree of `(account 0, tree index h)` of the test mnemonic, as used by
/// the committed vectors.
pub fn vector_tree(h: u32) -> Keys {
    let k = seed::derive_keys(TEST_MNEMONIC, 0, h).expect("mnemonic");
    let tree = Tree::generate(&k.sk_seed, &k.pub_seed, h, None).expect("height");
    Keys { sk_seed: k.sk_seed, pub_seed: k.pub_seed, tree }
}

/// A cached h = 4 tree for tests that only need some valid tree.
pub fn shared_h4() -> &'static Keys {
    static CELL: OnceLock<Keys> = OnceLock::new();
    CELL.get_or_init(|| vector_tree(4))
}

/// A cached h = 2 tree.
pub fn shared_h2() -> &'static Keys {
    static CELL: OnceLock<Keys> = OnceLock::new();
    CELL.get_or_init(|| vector_tree(2))
}
