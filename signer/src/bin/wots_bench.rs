//! Native timing of key generation, signing and verifying.
//!
//!   cargo run --release --bin wots_bench -- 6 8 10

use std::time::Instant;

use wots::{seed, sign, verify, Felt, Tree};

const TEST_MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

fn main() {
    let heights: Vec<u32> = std::env::args().skip(1).filter_map(|a| a.parse().ok()).collect();
    let heights = if heights.is_empty() { vec![6, 8, 10] } else { heights };
    let keys = seed::derive_keys(TEST_MNEMONIC, 0, 0).unwrap();
    let msg = Felt::from(0x1234_5678u64);
    println!("threads available: {}", std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1));
    println!("h, keygen_parallel_ms, keygen_single_ms, sign_ms, verify_ms");
    for h in heights {
        let t = Instant::now();
        let tree = Tree::generate(&keys.sk_seed, &keys.pub_seed, h, None).unwrap();
        let par = t.elapsed();
        let single = if h <= 12 {
            let t = Instant::now();
            let t2 = Tree::generate_seq(&keys.sk_seed, &keys.pub_seed, h, None).unwrap();
            assert_eq!(t2, tree);
            Some(t.elapsed())
        } else {
            None
        };
        let reps = 20u32;
        let t = Instant::now();
        let mut sig = Vec::new();
        for _ in 0..reps {
            sig = sign(&keys.sk_seed, &keys.pub_seed, &tree, 1, &msg).unwrap();
        }
        let s = t.elapsed() / reps;
        let t = Instant::now();
        for _ in 0..reps {
            assert!(verify(&keys.pub_seed, &tree.root(), h, &msg, &sig));
        }
        let v = t.elapsed() / reps;
        println!(
            "{}, {:.1}, {}, {:.3}, {:.3}",
            h,
            par.as_secs_f64() * 1e3,
            single.map(|d| format!("{:.1}", d.as_secs_f64() * 1e3)).unwrap_or_else(|| "skipped".into()),
            s.as_secs_f64() * 1e3,
            v.as_secs_f64() * 1e3
        );
    }
}
