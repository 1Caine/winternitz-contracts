# Winternitz signature scheme (WOTS+ over Poseidon, XMSS-style tree)

This file is the single source of truth for the Rust/WASM library (`crates/wots`),
the Cairo contracts (`contracts/`) and the TypeScript signer. All three must agree
byte for byte. Any change here needs new test vectors.

## 1. Primitives

- Field: the Stark field, `p = 2^251 + 17 * 2^192 + 1`. Every value is a `felt252`.
- `hades(a, b, c)`: the Starknet Poseidon permutation (Hades) on a 3 element state.
  In Cairo: `core::poseidon::hades_permutation(a, b, c)`. We always take output 0.
- `Hn(x_0..x_n)`: Starknet `poseidon_hash_span` (Cairo `core::poseidon::poseidon_hash_span`,
  Rust `starknet_crypto::poseidon_hash_many`).
- Short strings are Cairo short strings (ASCII bytes, big endian, as one felt).

## 2. Parameters

| name   | value | meaning |
|--------|-------|---------|
| `W`    | 16    | Winternitz parameter, 4 bits per digit |
| `LEN1` | 62    | message digits (248 bits) |
| `LEN2` | 3     | checksum digits (max checksum 62 * 15 = 930 < 4096) |
| `LEN`  | 65    | chains per one-time key |
| `h`    | 2..=20 | Merkle tree height, `2^h` one-time keys per tree |

## 3. Addresses (tweaks)

Every hash call is bound to its position so no two calls in any tree share a function:

```
adrs(type, leaf, a, b) = type * 2^96 + leaf * 2^64 + a * 2^32 + b      (all four are u32)
```

| type | use | leaf | a | b |
|------|-----|------|---|---|
| 1 | chain step      | leaf index | chain index (0..64) | step index (0..14) |
| 2 | leaf compression| leaf index | 0 | 0 |
| 3 | tree node       | 0 | level of the node being produced (1..h) | node index at that level |
| 4 | secret element  | leaf index | chain index | 0 |
| 5 | message digest  | leaf index | 0 | 0 |

## 4. Key material

A key tree is defined by `(sk_seed, pub_seed, h)`. `sk_seed` is secret, `pub_seed` is public.

```
sk[leaf][i]   = Hn(adrs(4, leaf, i, 0), sk_seed, pub_seed)                    // off chain only
step(x, leaf, i, s) = hades(x, pub_seed, adrs(1, leaf, i, s)).0              // one chain step
chain(x, leaf, i, from, to): apply step for s = from .. to-1
top[leaf][i]  = chain(sk[leaf][i], leaf, i, 0, 15)
leafpk[leaf]  = Hn(adrs(2, leaf, 0, 0), pub_seed, top[leaf][0], ..., top[leaf][64])
node(level, index, left, right) = Hn(adrs(3, 0, level, index), pub_seed, left, right)
```

Level 0 nodes are `leafpk[0 .. 2^h - 1]`. The node at `(level, index)` has children
`(level - 1, 2 * index)` (left) and `(level - 1, 2 * index + 1)` (right). `root` is the node
at `(h, 0)`.

The on-chain commitment of a tree is the triple `(pub_seed, root, h)`.

```
key_id = Hn('WOTS_KEY_V1', pub_seed, root, h)
```

## 5. Signing a message hash `m` with leaf `leaf`

```
d      = Hn(adrs(5, leaf, 0, 0), pub_seed, root, m)
d248   = d mod 2^248                               // drop the top bits
digit[i] = (d248 >> (4 * i)) & 15      for i in 0..61   (little endian nibbles)
csum   = sum over i of (15 - digit[i])             // 0..930
digit[62 + j] = (csum >> (4 * j)) & 15 for j in 0..2
sig[i] = chain(sk[leaf][i], leaf, i, 0, digit[i])  for i in 0..64
path   = the h sibling nodes from level 0 up to level h - 1
```

Serialized signature, as felts: `[leaf, sig[0], ..., sig[64], path[0], ..., path[h-1]]`
(length `66 + h`).

## 6. Verifying

```
recompute d, digits as above
top[i] = chain(sig[i], leaf, i, digit[i], 15)
node   = Hn(adrs(2, leaf, 0, 0), pub_seed, top[0..64])
idx    = leaf
for level in 1..=h:
    sibling = path[level - 1]
    node = (idx is even) ? node(level, idx / 2, node, sibling) : node(level, idx / 2, sibling, node)
    idx = idx / 2
accept iff node == root and leaf < 2^h and len(path) == h
```

## 7. One-time rule

A leaf may sign exactly one message. Contracts keep `next_leaf` per key. A signature is
accepted only if `leaf >= next_leaf`, and then `next_leaf = leaf + 1`. Skipping forward is
allowed (it lets a client burn a leaf whose signature left the device but never landed).
Clients also keep a local high-water mark and sign with `max(local, on_chain)`.

When `next_leaf * 10 >= 9 * 2^h` contracts emit a `KeyTreeLow` event. When `next_leaf == 2^h`
the tree is exhausted and only a root rotation that was signed earlier can replace it, so
clients must rotate before the last leaf: the last leaf is reserved for rotation.

## 8. Seed derivation

```
entropy   = BIP39 mnemonic (24 words) -> 64 byte seed (PBKDF2, empty passphrase)
c0, c1, c2 = seed[0..31], seed[31..62], seed[62..64] as big endian felts
master    = Hn('WOTS_SEED_V1', c0, c1, c2)
sk_seed(account, tree)  = Hn('WOTS_SK_V1',  master, account, tree)
pub_seed(account, tree) = Hn('WOTS_PUB_V1', sk_seed(account, tree))
ec_priv(account)        = Hn('WOTS_EC_V1',  master, account) mod n, retried with a counter if 0
```

`tree` starts at 0 and goes up by one on every root rotation, so one phrase restores every tree.

## 9. Message hashes

```
vault withdraw: Hn('WOTS_VAULT_WITHDRAW_V2', chain_id, vault_address, vault_id, token,
                   recipient, amount.low, amount.high, nonce, expiry)
vault rotate:   Hn('WOTS_VAULT_ROTATE_V2', chain_id, vault_address, vault_id,
                   new_pub_seed, new_root, new_h, nonce, expiry)
account tx:     Hn('WOTS_ACCOUNT_TX_V1', chain_id, account_address, tx_hash)
account offchain message: Hn('WOTS_ACCOUNT_MSG_V1', chain_id, account_address, message_hash)
```

`vault_id` is the `key_id` of the first tree of a vault and never changes. `nonce` is the
vault's own counter, starting at 0, bumped on every withdraw and rotate. `expiry` is a unix
time in seconds: the vault rejects the message once the block timestamp is above it. V1 of the
two vault messages had no `expiry`; the tag changed with the layout, so a V1 signature can
never be read as a V2 one.
