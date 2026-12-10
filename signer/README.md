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
| `vault_v2_account` | the key path of Vault v2 trees, `0x80000002`. Trees of the first vault use account `0`, so the two contracts never share a one-time key |
| `keygen`, `keygen_leaves`, `tree_from_leaves` | the key tree: its root, its id and the node cache |
| `sign`, `verify` | a one-time signature with one leaf of the tree, and its check |
| `vault_withdraw_hash`, `vault_rotate_hash` | the two messages the first vault accepts (spec section 9) |
| `vault_withdraw_hash_v3`, `vault_rotate_hash_v3` | the two messages Vault v2 accepts (`../docs/SPEC-V2.md` section 8). The withdrawal also signs the least amount it must pay out |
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

    ce7054024ad18f34c49c2252837b923ee6d768570a6ef140dde46c4fc1ecd214  wots_bg.wasm
    8e49f060b1832919e29a2770ea7d7c1ed0c0296501725a4750df4e12c45f28c4  wots.js
    b1f87470c363e11d11b42d37165b5df33fdf248e3b706a9dbe2ea8861a1e0ffb  wots.nomodules.js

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

`tests/keypath.rs` holds the tests of the two key paths: the same phrase gives different trees for
the first vault and for Vault v2, no tree of one path appears in the other, and a signature over a
message of one contract never verifies as a message of the other. `tests/vectors_v3` holds known
answers for the two Vault v2 messages, which `../vault-v2/tests/test_vectors.cairo` reads too.

## License

MIT, see `../LICENSE`.
