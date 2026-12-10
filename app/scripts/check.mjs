// Checks that the WebAssembly signer this app serves is the published one: the copy in
// public/signer, and the copy in dist/signer when a build exists, against ../signer/pkg/SHA256SUMS.
// It also fails if a build contains a second WebAssembly file or a link to an outside host, and it
// checks the rule that keeps the two vault generations apart (src/lib/vault/gen.ts) against the signer.
//   node scripts/check.mjs
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const app = join(dirname(fileURLToPath(import.meta.url)), "..");
const sha = (file) => createHash("sha256").update(readFileSync(file)).digest("hex");
const want = readFileSync(join(app, "..", "signer", "pkg", "SHA256SUMS"), "utf8")
  .split("\n")
  .find((l) => l.trim().endsWith("wots_bg.wasm"))
  ?.trim()
  .split(/\s+/)[0];
if (!want) throw new Error("No wots_bg.wasm line in ../signer/pkg/SHA256SUMS.");

let bad = 0;
const check = (ok, what) => {
  console.log(`${ok ? "ok  " : "FAIL"} ${what}`);
  if (!ok) bad++;
};
const walk = (dir) => readdirSync(dir).flatMap((n) => (statSync(join(dir, n)).isDirectory() ? walk(join(dir, n)) : [join(dir, n)]));

check(sha(join(app, "public", "signer", "wots_bg.wasm")) === want, `public/signer/wots_bg.wasm is ${want}`);
const dist = join(app, "dist");
if (existsSync(dist)) {
  const files = walk(dist);
  const wasm = files.filter((f) => f.endsWith(".wasm"));
  check(wasm.length === 1 && wasm[0] === join(dist, "signer", "wots_bg.wasm"), "the build holds exactly one WebAssembly file, dist/signer/wots_bg.wasm");
  check(existsSync(join(dist, "signer", "wots_bg.wasm")) && sha(join(dist, "signer", "wots_bg.wasm")) === want, `dist/signer/wots_bg.wasm is ${want}`);
  // Links a person may click (the explorer, wallet download pages, the node list) are data. What must
  // not exist is a script, style, font or image loaded from another host.
  const html = readFileSync(join(dist, "index.html"), "utf8");
  check(!/(src|href)="https?:/.test(html), "index.html loads nothing from another host");
  const css = files.filter((f) => f.endsWith(".css")).map((f) => readFileSync(f, "utf8")).join("\n");
  check(!/url\(\s*["']?https?:/.test(css) && !/@import\s+["']?https?:/.test(css), "the stylesheet loads nothing from another host");
} else {
  console.log("note no dist folder yet, run `npm run build` to check the build too");
}
// The key path rule. gen.ts has no imports, so it is turned into plain JavaScript here and run alone.
// The numbers in it must be the signer's own, and a tree of one generation must be refused for the other.
const genPath = join(app, "src", "lib", "vault", "gen.ts");
const genJs = (await (await import("vite")).transformWithOxc(readFileSync(genPath, "utf8"), genPath, { lang: "ts" })).code;
const gen = await import(`data:text/javascript;base64,${Buffer.from(genJs).toString("base64")}`);
const pkg = join(app, "..", "signer", "pkg");
const wots = await import(pathToFileURL(join(pkg, "wots.js")).href);
await wots.default({ module_or_path: readFileSync(join(pkg, "wots_bg.wasm")) });
const refuses = (fn) => {
  try {
    fn();
    return false;
  } catch (e) {
    return e instanceof gen.WrongKeyPath;
  }
};
check(gen.V1_ACCOUNT === 0 && gen.V2_ACCOUNT === wots.vault_v2_account() && gen.V2_ACCOUNT === 0x80000002, "the v2 key path in gen.ts is the signer's vault_v2_account(), 0x80000002, and v1 is account 0");
check(gen.accountOf(1) === 0 && gen.accountOf(2) === gen.V2_ACCOUNT && gen.genOfAccount(1) === null, "each generation maps to its own account, and any other account maps to none");
const WORDS = wots.generate_mnemonic();
const seeds = new Set();
for (const g of [1, 2]) for (let i = 0; i < 4; i++) seeds.add(BigInt(wots.derive_keys(WORDS, gen.accountOf(g), i).pub_seed));
check(seeds.size === 8, "one phrase gives eight different public seeds for the first four trees of the two key paths");
check(refuses(() => gen.assertTreeFor(2, { account: gen.V1_ACCOUNT })) && refuses(() => gen.assertTreeFor(1, { account: gen.V2_ACCOUNT })), "a tree of one generation is refused for the other");
check(refuses(() => gen.assertTreeFor(1, {})) && refuses(() => gen.assertTreeFor(2, { account: 7 })), "a tree without a known key path is refused for both");
gen.assertTreeFor(1, { account: 0 });
gen.assertTreeFor(2, { account: gen.V2_ACCOUNT });
const call = { contractAddress: "0x1", entrypoint: "withdraw", calldata: [] };
const t1 = { account: gen.V1_ACCOUNT }, t2 = { account: gen.V2_ACCOUNT, pubSeed: "0x2", root: "0x3", h: 6 };
const move = { v1Withdraw: call, v2Vault: "0x9", v2VaultId: "0x4", open: true, token: "0x5", amount: 1n };
check(refuses(() => gen.migrateCalls({ ...move, v1Tree: t2, v2Tree: t2 })) && refuses(() => gen.migrateCalls({ ...move, v1Tree: t1, v2Tree: { ...t2, account: 0 } })), "a move refuses a v2 tree on the v1 side and a v1 tree on the v2 side");
check(gen.migrateCalls({ ...move, v1Tree: t1, v2Tree: t2 }).map((c) => c.entrypoint).join(",") === "withdraw,approve,open_vault,deposit", "a move is withdraw, approve, open_vault, deposit in one list");
// The worker and the chain layer must call the rule: a signature without the check would be a hole.
const src = (f) => readFileSync(join(app, "src", f), "utf8");
check(/case "sign":[\s\S]*?assertTreeFor\(a\.gen as Gen/.test(src("lib/wots/worker.ts")), "the signing worker checks the tree's key path before every signature");
check(/export async function signOnce\([^)]*gen: Gen\)[^{]*\{\s*assertTreeFor\(gen, tree\)/.test(src("lib/wots/client.ts")), "signOnce takes the generation and checks the tree before the key is marked as used");
process.exit(bad ? 1 : 0);
