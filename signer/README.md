# Winternitz signer

The code that makes keys and signatures in the browser: WOTS+ one-time signatures over the Starknet
Poseidon permutation, joined into an XMSS-style Merkle tree, written in Rust and compiled to
WebAssembly. The Winternitz site, the self-hosted app in `../app` and the emergency exit file in
`../emergency-exit` all load the same compiled module. The scheme is specified in `../docs/SPEC.md`,
and the Cairo contracts in `../src` verify what this crate signs.

## What is in the module

| function | what it does |
|---|---|
| `generate_mnemonic`, `validate_mnemonic` | a new 24 word recovery phrase from the system's randomness, and a check of one |
| `derive_keys` | the seeds of one key tree of a phrase (spec section 8) |
| `keygen`, `keygen_leaves`, `tree_from_leaves` | the key tree: its root, its id and the node cache |
| `sign`, `verify` | a one-time signature with one leaf of the tree, and its check |
| `vault_withdraw_hash`, `vault_rotate_hash` | the two messages a vault accepts (spec section 9) |
| `account_tx_hash`, `account_msg_hash` | the two messages an account accepts |
| `key_id`, `root_from_nodes`, `signature_length` | small helpers |

Nothing in it talks to a network. The only import it takes from the browser is randomness, for
`generate_mnemonic`.

## Reproduce the published build

    git clone https://github.com/1Caine/winternitz-contracts
    cd winternitz-contracts/signer
    ./build.sh --check

`build.sh` needs `rustup`, `curl` and a shell. It prints the SHA-256 of every output file, and with
`--check` it compares them with `pkg/SHA256SUMS`, the hashes of the committed build:

    b68d419a9c66bd15973d48834d9e023470502a1546c1c415c99f3372d82eaa67  wots_bg.wasm
    29c28a4c05be1615762c87a989ec223656027f6e064faf655c26751aab30b7c8  wots.js
    2b06d4d54af4e50b250cf8c5477ba9f307eb07ffdf765d6a88d0ef1fa30cd4b1  wots.nomodules.js

The first line is the module itself. The other two are the JavaScript bindings that wasm-bindgen
writes for it, once as an ES module and once as a plain script.

The result does not depend on the machine, the user name or the folder, because everything that
could change it is fixed:

- the compiler, Rust 1.100.1, in `rust-toolchain.toml` (rustup installs it on the first call),
- every dependency, with checksums, in `Cargo.lock` (the build runs with `--locked`),
- wasm-bindgen 0.2.130 and Binaryen `wasm-opt` version 130, downloaded from their release pages and
  checked against the SHA-256 values written in `build.sh`,
- local paths, which the build maps to the fixed names `/cargo` and `/signer` before they can end up
  in the binary.

The tool downloads are for Linux on x86-64. On another system, put `wasm-bindgen` 0.2.130 and
`wasm-opt` version 130 on your `PATH` and run the same script. The repository's CI runs
`./build.sh --check` on a clean machine on every change.

## Check what the site serves

The site serves the module as a plain file, so its hash can be compared without building anything:

    curl -s https://winternitz.network/wots/wots_bg.wasm | sha256sum

The value must be the first line of `pkg/SHA256SUMS`. The CI of this repository makes the same
comparison once a day. The security page of the site shows the hash of the file it serves.

The site bundles the JavaScript bindings together with its own code, so they do not appear there as
a separate file. They only pass values in and out of the module. To run the vault flows with
bindings and page code you can read in full, use the self-hosted app in `../app`.

## Tests

    cargo test --release          # unit, property, known answer and forgery tests
    node js/smoke.mjs pkg         # the built module under Node, against the vectors the Cairo tests use

`cargo run --release --bin gen_vectors` writes the test vectors in `../tests/vectors`, which the
Cairo tests read. The signer and the verifier are therefore checked against the same data.

## License

MIT, see `../LICENSE`.
