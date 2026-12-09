// Checks that the WebAssembly signer this app serves is the published one: the copy in
// public/signer, and the copy in dist/signer when a build exists, against ../signer/pkg/SHA256SUMS.
// It also fails if a build contains a second WebAssembly file or a link to an outside host.
//   node scripts/check.mjs
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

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
process.exit(bad ? 1 : 0);
