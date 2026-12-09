// Packs the emergency exit tool into one self-contained HTML file.
//   node build.mjs            writes emergency-exit.html and SHA256SUMS
//   node build.mjs --check    builds in memory and compares with the committed file
// Inputs: src/ (page, style, logic), assets/ (typeface, symbol) and ../signer/pkg (the signer build).
// The output has no timestamps, so the same inputs always give the same file.
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const here = new URL(".", import.meta.url);
const text = (p) => readFileSync(new URL(p, here), "utf8");
const bytes = (p) => readFileSync(new URL(p, here));
const sha256 = (b, enc = "hex") => createHash("sha256").update(b).digest(enc);

const wasm = bytes("../signer/pkg/wots_bg.wasm");
const sums = text("../signer/pkg/SHA256SUMS");
const wasmHash = sha256(wasm);
if (!sums.includes(`${wasmHash}  wots_bg.wasm`)) throw new Error("signer/pkg/wots_bg.wasm does not match signer/pkg/SHA256SUMS. Run signer/build.sh first.");

const glue = text("../signer/pkg/wots.nomodules.js");
const script = `${glue}\nconst EMBEDDED_WASM_SHA256 = "${wasmHash}";\n${text("src/app.js")}`;
const style = text("src/style.css")
  .replace("__FONT__", bytes("assets/Lexend-Regular.ttf").toString("base64"))
  .replaceAll("__SYMBOL__", bytes("assets/symbol.svg").toString("base64"));
for (const [name, body] of [["script", script], ["style", style]]) if (body.includes("</" + name)) throw new Error(`the ${name} would end early`);

// The page may run exactly this script and this style, load nothing from anywhere, and talk only to
// the Starknet node address typed into it.
const csp = [
  "default-src 'none'",
  `script-src 'sha256-${sha256(script, "base64")}' 'wasm-unsafe-eval'`,
  `style-src 'sha256-${sha256(style, "base64")}'`,
  "font-src data:",
  "img-src data:",
  "connect-src https: http://localhost:* http://127.0.0.1:*",
  "base-uri 'none'",
  "form-action 'none'",
].join("; ");

// Function replacements, so a "$" inside the inserted text is never read as a pattern.
const html = text("src/index.html")
  .replace("__CSP__", () => csp)
  .replace("__WASM_SHA256__", () => wasmHash)
  .replace("__STYLE__", () => style)
  .replace("__WASM_BASE64__", () => wasm.toString("base64"))
  .replace("__SCRIPT__", () => script);

const out = Buffer.from(html, "utf8");
const line = `${sha256(out)}  emergency-exit.html\n`;
if (process.argv.includes("--check")) {
  const same = Buffer.compare(out, bytes("emergency-exit.html")) === 0 && text("SHA256SUMS") === line;
  console.log(same ? `ok, emergency-exit.html is what the source builds\n${line.trim()}` : "MISMATCH: the committed emergency-exit.html is not what the source builds");
  process.exit(same ? 0 : 1);
}
writeFileSync(new URL("emergency-exit.html", here), out);
writeFileSync(new URL("SHA256SUMS", here), line);
console.log(`${line.trim()}\n${out.length} bytes, signer ${wasmHash}`);
