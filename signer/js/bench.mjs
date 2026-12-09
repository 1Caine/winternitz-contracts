// Times the wasm build under node.
//   node js/bench.mjs 6 8 10
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import init, * as wots from "../pkg/wots.js";

const here = dirname(fileURLToPath(import.meta.url));
await init({ module_or_path: readFileSync(join(here, "../pkg/wots_bg.wasm")) });

const MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
const heights = process.argv.slice(2).map(Number).filter((n) => n > 0);
const keys = wots.derive_keys(MNEMONIC, 0, 0);
const msg = "0x12345678";

console.log("h, keygen_ms, sign_ms, verify_ms");
for (const h of heights.length ? heights : [6, 8, 10]) {
  let t = performance.now();
  const tree = wots.keygen(keys.sk_seed, keys.pub_seed, h);
  const keygenMs = performance.now() - t;

  const reps = 10;
  let sig;
  t = performance.now();
  for (let i = 0; i < reps; i++) sig = wots.sign(keys.sk_seed, keys.pub_seed, h, tree.nodes, 1, msg);
  const signMs = (performance.now() - t) / reps;

  t = performance.now();
  for (let i = 0; i < reps; i++) {
    if (!wots.verify(keys.pub_seed, tree.root, h, msg, sig)) throw new Error("verify failed");
  }
  const verifyMs = (performance.now() - t) / reps;
  console.log(`${h}, ${keygenMs.toFixed(0)}, ${signMs.toFixed(2)}, ${verifyMs.toFixed(2)}`);
}
