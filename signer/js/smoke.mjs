// End to end check of the wasm package under node, against the committed
// vectors that the Cairo tests use.
//   node js/smoke.mjs              checks ../pkg
//   node js/smoke.mjs <pkg dir>    checks another wasm-pack output folder
import { readFileSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import { dirname, join, resolve } from "node:path";
import assert from "node:assert/strict";

const here = dirname(fileURLToPath(import.meta.url));
const pkg = process.argv[2] ? resolve(process.argv[2]) : join(here, "../pkg");
const wots = await import(pathToFileURL(join(pkg, "wots.js")).href);
const init = wots.default;
await init({ module_or_path: readFileSync(join(pkg, "wots_bg.wasm")) });
const v = JSON.parse(
  readFileSync(join(here, "../../tests/vectors/vectors.json"), "utf8"),
);

let checks = 0;
const eq = (a, b, what) => {
  assert.equal(BigInt(a), BigInt(b), what);
  checks++;
};
const ok = (cond, what) => {
  assert.ok(cond, what);
  checks++;
};
const throws = (fn, what) => {
  assert.throws(fn, undefined, what);
  checks++;
};

// mnemonic
const fresh = wots.generate_mnemonic();
ok(fresh.split(" ").length === 24, "24 words");
ok(wots.validate_mnemonic(fresh), "fresh mnemonic is valid");
ok(fresh !== wots.generate_mnemonic(), "mnemonics differ");
ok(!wots.validate_mnemonic("abandon abandon"), "short phrase is invalid");
throws(() => wots.derive_keys("not a mnemonic", 0, 0), "bad mnemonic throws");

// seed derivation
const s00 = wots.derive_keys(v.mnemonic, 0, 0);
eq(s00.sk_seed, v.seed.account0_tree0.sk_seed, "sk_seed");
eq(s00.pub_seed, v.seed.account0_tree0.pub_seed, "pub_seed");
eq(s00.ec_priv, v.seed.account0_tree0.ec_priv, "ec_priv");

// keygen, sign, verify for the h = 2 and h = 4 trees
for (const t of v.trees.filter((t) => t.h <= 4)) {
  const keys = wots.derive_keys(v.mnemonic, t.account, t.tree);
  eq(keys.sk_seed, t.sk_seed, "tree sk_seed");
  eq(keys.pub_seed, t.pub_seed, "tree pub_seed");
  const calls = [];
  const tree = wots.keygen(keys.sk_seed, keys.pub_seed, t.h, (done, total) => calls.push([done, total]));
  eq(tree.root, t.root, "root");
  eq(tree.key_id, t.key_id, "key_id");
  eq(wots.key_id(keys.pub_seed, tree.root, t.h), t.key_id, "key_id()");
  ok(tree.nodes instanceof Uint8Array, "nodes is a Uint8Array");
  ok(tree.nodes.length === (2 ** (t.h + 1) - 1) * 32, "node cache length");
  ok(calls.length === 2 ** t.h && calls.at(-1)[0] === 2 ** t.h, "progress callback");
  eq(wots.root_from_nodes(t.h, tree.nodes), t.root, "root_from_nodes");

  // the same tree from two chunks of leaves, as two workers would make it
  const half = 2 ** t.h / 2;
  const a = wots.keygen_leaves(keys.sk_seed, keys.pub_seed, 0, half);
  const b = wots.keygen_leaves(keys.sk_seed, keys.pub_seed, half, half);
  const leaves = new Uint8Array(a.length + b.length);
  leaves.set(a, 0);
  leaves.set(b, a.length);
  const joined = wots.tree_from_leaves(keys.pub_seed, t.h, leaves);
  eq(joined.root, t.root, "tree_from_leaves root");
  ok(Buffer.from(joined.nodes).equals(Buffer.from(tree.nodes)), "tree_from_leaves nodes");

  for (const s of v.signatures.filter((s) => s.h === t.h)) {
    const sig = wots.sign(keys.sk_seed, keys.pub_seed, t.h, tree.nodes, s.leaf, s.msg);
    ok(sig.length === wots.signature_length(t.h), "signature length");
    sig.forEach((x, i) => eq(x, s.sig[i], `sig[${i}]`));
    ok(wots.verify(keys.pub_seed, tree.root, t.h, s.msg, sig), "verify");
    ok(wots.verify(BigInt(keys.pub_seed), tree.root, t.h, BigInt(s.msg), sig.map(BigInt)), "bigint inputs");
    const bad = sig.slice();
    bad[5] = "0x1";
    ok(!wots.verify(keys.pub_seed, tree.root, t.h, s.msg, bad), "tampered signature");
    ok(!wots.verify(keys.pub_seed, tree.root, t.h, "0x999", sig), "other message");
  }

  // a cache that does not belong to the seeds is refused
  throws(() => wots.sign(s00.sk_seed, s00.pub_seed, t.h, tree.nodes, 0, "0x1"), "foreign cache");
  throws(() => wots.sign(keys.sk_seed, keys.pub_seed, t.h, tree.nodes, 2 ** t.h, "0x1"), "leaf out of range");
  throws(() => wots.sign(keys.sk_seed, keys.pub_seed, t.h, tree.nodes.slice(1), 0, "0x1"), "short cache");
}

// every committed signature verifies, including h = 8 and the benchmark ones
for (const s of v.signatures) ok(wots.verify(s.pub_seed, s.root, s.h, s.msg, s.sig), "vector verifies");
for (const b of v.bench) ok(wots.verify(b.pub_seed, b.root, b.h, b.msg, b.sig), "bench vector verifies");

// message hashes
const m = v.message_hashes;
const amount = (BigInt(m.amount_high) << 128n) + BigInt(m.amount_low);
eq(
  wots.vault_withdraw_hash(m.chain_id, m.vault_address, m.vault_id, m.token, m.recipient, amount, m.nonce, m.expiry),
  m.withdraw,
  "withdraw hash",
);
eq(
  wots.vault_withdraw_hash(m.chain_id, m.vault_address, m.vault_id, m.token, m.recipient, amount.toString(), String(m.nonce), String(m.expiry)),
  m.withdraw,
  "withdraw hash from decimal strings",
);
ok(
  BigInt(wots.vault_withdraw_hash(m.chain_id, m.vault_address, m.vault_id, m.token, m.recipient, amount, m.nonce, m.expiry + 1)) !== BigInt(m.withdraw),
  "withdraw hash depends on the expiry",
);
eq(
  wots.vault_rotate_hash(m.chain_id, m.vault_address, m.vault_id, m.new_pub_seed, m.new_root, m.new_h, m.nonce, m.expiry),
  m.rotate,
  "rotate hash",
);
ok(
  BigInt(wots.vault_rotate_hash(m.chain_id, m.vault_address, m.vault_id, m.new_pub_seed, m.new_root, m.new_h, m.nonce, m.expiry + 1)) !== BigInt(m.rotate),
  "rotate hash depends on the expiry",
);
// the expiry is required: a call in the old seven argument shape throws
throws(
  () => wots.vault_withdraw_hash(m.chain_id, m.vault_address, m.vault_id, m.token, m.recipient, amount, m.nonce),
  "withdraw hash without expiry",
);
throws(
  () => wots.vault_rotate_hash(m.chain_id, m.vault_address, m.vault_id, m.new_pub_seed, m.new_root, m.new_h, m.nonce),
  "rotate hash without expiry",
);

// chain advancing forgeries are rejected, the signature they start from is not
ok(wots.verify(v.forgery_base.pub_seed, v.forgery_base.root, v.forgery_base.h, v.forgery_base.msg, v.forgery_base.sig), "forgery base verifies");
for (const f of v.forgeries) ok(!wots.verify(f.pub_seed, f.root, f.h, f.msg, f.sig), `forgery rejected: ${f.name}`);
eq(wots.account_tx_hash(m.chain_id, m.account_address, m.tx_hash), m.account_tx, "account tx hash");
eq(wots.account_msg_hash(m.chain_id, m.account_address, m.message_hash), m.account_msg, "account msg hash");

// input validation
throws(() => wots.key_id("0xzz", "0x1", 2), "bad hex");
throws(() => wots.key_id("-1", "0x1", 2), "negative");
throws(() => wots.key_id(1.5, "0x1", 2), "fraction");
throws(() => wots.key_id("0x" + "f".repeat(64), "0x1", 2), "not below the prime");
throws(() => wots.keygen("0x1", "0x2", 1), "height too small");
throws(() => wots.keygen("0x1", "0x2", 21), "height too large");
throws(() => wots.vault_withdraw_hash("0x1", "0x1", "0x1", "0x1", "0x1", 1n, 2n ** 64n, 1n), "nonce above u64");
throws(() => wots.vault_withdraw_hash("0x1", "0x1", "0x1", "0x1", "0x1", 1n, 1n, 2n ** 64n), "expiry above u64");

// ---- Quantum Vault v2: its own key path and its own messages (docs/SPEC-V2.md) ----
ok(wots.vault_v2_account() === 0x80000002, "the v2 vault key path is account 0x80000002");
{
  const phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
  const seen = new Set();
  for (let t = 0; t < 24; t++) { const k = wots.derive_keys(phrase, 0, t); seen.add(k.sk_seed); seen.add(k.pub_seed); }
  let shared = 0;
  for (let t = 0; t < 24; t++) { const k = wots.derive_keys(phrase, wots.vault_v2_account(), t); if (seen.has(k.sk_seed) || seen.has(k.pub_seed)) shared++; }
  ok(shared === 0, "no seed of 24 v2 trees equals a seed of 24 v1 trees for the same words");
}
ok(
  BigInt(wots.vault_withdraw_hash_v3("0x534e5f4d41494e", "0x1111", "0x2222", "0x3333", "0x4444", 1000000000000000000n, 997500000000000000n, 7n, 1800000000n)) === 0x7a9f862187ff8135f8d0f3892fe1fdea16c050412b96ec4f578e3c474ff0b0en,
  "v2 withdraw hash known answer",
);
ok(
  BigInt(wots.vault_rotate_hash_v3("0x534e5f4d41494e", "0x1111", "0x2222", "0x5555", "0x6666", 6, 7n, 1800000000n)) === 0x7bf74fe800e87c752c3ce9b9adbd5b0989e090144b492ba6a5043cbe736db84n,
  "v2 rotate hash known answer",
);
ok(
  BigInt(wots.vault_withdraw_hash_v3("0x1", "0x1", "0x1", "0x1", "0x1", 5n, 4n, 1n, 1n)) !== BigInt(wots.vault_withdraw_hash("0x1", "0x1", "0x1", "0x1", "0x1", 5n, 1n, 1n)),
  "a v2 withdraw message differs from the v1 message with the same fields",
);
ok(
  BigInt(wots.vault_withdraw_hash_v3("0x1", "0x1", "0x1", "0x1", "0x1", 5n, 4n, 1n, 1n)) !== BigInt(wots.vault_withdraw_hash_v3("0x1", "0x1", "0x1", "0x1", "0x1", 5n, 3n, 1n, 1n)),
  "min_received is part of the signed message",
);
throws(() => wots.vault_withdraw_hash_v3("0x1", "0x1", "0x1", "0x1", "0x1", 1n, 2n ** 256n, 1n, 1n), "min_received above u256");

console.log(`wasm smoke test passed, ${checks} checks`);
