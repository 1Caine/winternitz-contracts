// Copies the signer build from ../signer/pkg into this app, after checking every file against
// ../signer/pkg/SHA256SUMS. The WebAssembly file is copied byte for byte into public/signer, so the
// file a browser loads has the published hash. The JavaScript bindings go to src/signer.
//   node scripts/sync-signer.mjs
import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const app = join(dirname(fileURLToPath(import.meta.url)), "..");
const pkg = join(app, "..", "signer", "pkg");
const sha = (file) => createHash("sha256").update(readFileSync(file)).digest("hex");

const sums = new Map(
  readFileSync(join(pkg, "SHA256SUMS"), "utf8")
    .split("\n")
    .filter(Boolean)
    .map((line) => line.trim().split(/\s+/).reverse()),
);
for (const name of ["wots_bg.wasm", "wots.js", "wots.d.ts"]) {
  const want = sums.get(name);
  const got = sha(join(pkg, name));
  if (!want || want !== got) throw new Error(`signer/pkg/${name} does not match SHA256SUMS (${got}). Rebuild the signer or restore the file.`);
}

mkdirSync(join(app, "public", "signer"), { recursive: true });
mkdirSync(join(app, "src", "signer"), { recursive: true });
copyFileSync(join(pkg, "wots_bg.wasm"), join(app, "public", "signer", "wots_bg.wasm"));
copyFileSync(join(pkg, "wots.d.ts"), join(app, "src", "signer", "wots.d.ts"));

// One line of the bindings is changed. The generated file falls back to a WebAssembly file next to
// itself, which would make the bundler ship a second, renamed copy. This app always passes the path
// of public/signer/wots_bg.wasm instead, so the fallback is replaced by that same relative path.
const before = "new URL('wots_bg.wasm', import.meta.url)";
const js = readFileSync(join(pkg, "wots.js"), "utf8");
if (!js.includes(before)) throw new Error("wots.js no longer contains the default wasm path. Check the wasm-bindgen output.");
writeFileSync(join(app, "src", "signer", "wots.js"), js.replace(before, '"signer/wots_bg.wasm"'));
writeFileSync(join(app, "src", "signer", "hash.ts"), `// Written by scripts/sync-signer.mjs from ../signer/pkg/SHA256SUMS.\nexport const SIGNER_WASM_SHA256 = "${sums.get("wots_bg.wasm")}";\n`);
console.log(`signer synced, wots_bg.wasm sha256 ${sums.get("wots_bg.wasm")}`);
