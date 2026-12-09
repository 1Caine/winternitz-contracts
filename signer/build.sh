#!/usr/bin/env bash
# Builds the browser signer and prints the SHA-256 of every output file.
#
#   ./build.sh            build into pkg/ and print the hashes
#   ./build.sh --check    build, then compare with the committed pkg/SHA256SUMS
#
# The output does not depend on the machine, the user name or the folder: the compiler, the
# dependency versions (Cargo.lock) and both wasm tools are pinned, and local paths are mapped to
# fixed names before they can reach the binary.
set -euo pipefail
cd "$(dirname "$0")"

WASM_BINDGEN_VERSION=0.2.130
WASM_BINDGEN_SHA256=9687f3bb551b9f66f37ed32a40d7913a00f7962db653054e56857bc306c3227f
BINARYEN_VERSION=130
BINARYEN_SHA256=0a18362361ad05465118cd8eeb72edaeec89de6894bc283576ef4e07aa3babcc

HERE="$PWD"
TOOLS="${WOTS_TOOLS_DIR:-$HERE/.tools}"
CARGO_DIR="${CARGO_HOME:-$HOME/.cargo}"

sha() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
fetch() { # url, expected sha256, target file
  [ -f "$3" ] || curl -fsSL --retry 3 -o "$3" "$1"
  echo "$2  $3" | sha -c - >/dev/null || { echo "checksum mismatch for $3" >&2; exit 1; }
}

# The two wasm tools. On Linux x86-64 the pinned release files are downloaded and checked. On any
# other system put wasm-bindgen $WASM_BINDGEN_VERSION and wasm-opt version_$BINARYEN_VERSION on PATH.
if [ "$(uname -s)-$(uname -m)" = "Linux-x86_64" ]; then
  mkdir -p "$TOOLS"
  fetch "https://github.com/wasm-bindgen/wasm-bindgen/releases/download/$WASM_BINDGEN_VERSION/wasm-bindgen-$WASM_BINDGEN_VERSION-x86_64-unknown-linux-musl.tar.gz" "$WASM_BINDGEN_SHA256" "$TOOLS/wasm-bindgen.tar.gz"
  fetch "https://github.com/WebAssembly/binaryen/releases/download/version_$BINARYEN_VERSION/binaryen-version_$BINARYEN_VERSION-x86_64-linux.tar.gz" "$BINARYEN_SHA256" "$TOOLS/binaryen.tar.gz"
  [ -x "$TOOLS/wasm-bindgen" ] || tar -xzf "$TOOLS/wasm-bindgen.tar.gz" -C "$TOOLS" --strip-components=1 "wasm-bindgen-$WASM_BINDGEN_VERSION-x86_64-unknown-linux-musl/wasm-bindgen"
  [ -x "$TOOLS/wasm-opt" ] || tar -xzf "$TOOLS/binaryen.tar.gz" -C "$TOOLS" --strip-components=2 "binaryen-version_$BINARYEN_VERSION/bin/wasm-opt"
  BINDGEN="$TOOLS/wasm-bindgen"
  WASM_OPT="$TOOLS/wasm-opt"
else
  BINDGEN="$(command -v wasm-bindgen)"
  WASM_OPT="$(command -v wasm-opt)"
fi
[ "$("$BINDGEN" --version)" = "wasm-bindgen $WASM_BINDGEN_VERSION" ] || { echo "need wasm-bindgen $WASM_BINDGEN_VERSION" >&2; exit 1; }
"$WASM_OPT" --version | grep -q "version $BINARYEN_VERSION " || { echo "need wasm-opt version_$BINARYEN_VERSION" >&2; exit 1; }

# 1. Rust to WebAssembly. --locked keeps every dependency at the version in Cargo.lock, and the two
#    path mappings replace the local cargo folder and this folder with fixed names.
export RUSTFLAGS="--remap-path-prefix=$CARGO_DIR=/cargo --remap-path-prefix=$HERE=/signer"
cargo build --lib --release --locked --target wasm32-unknown-unknown

# 2. The JavaScript bindings and the final module.
OUT="$HERE/pkg"
mkdir -p "$OUT"
"$BINDGEN" target/wasm32-unknown-unknown/release/wots.wasm --out-dir "$OUT" --out-name wots --target web --typescript

# 3. Size and speed pass.
"$WASM_OPT" "$OUT/wots_bg.wasm" -O3 -o "$OUT/wots_bg.wasm"

# 4. The same bindings as one plain script (no import statement), for the single-file emergency exit
#    tool. It loads the very same wots_bg.wasm, so only the script is kept from this pass.
NOMOD="$HERE/target/no-modules"
rm -rf "$NOMOD"
"$BINDGEN" target/wasm32-unknown-unknown/release/wots.wasm --out-dir "$NOMOD" --out-name wots --target no-modules --no-typescript
"$WASM_OPT" "$NOMOD/wots_bg.wasm" -O3 -o "$NOMOD/wots_bg.wasm"
cmp "$NOMOD/wots_bg.wasm" "$OUT/wots_bg.wasm" || { echo "the two binding styles produced different modules" >&2; exit 1; }
cp "$NOMOD/wots.js" "$OUT/wots.nomodules.js"

echo
echo "rustc:        $(rustc --version)"
echo "wasm-bindgen: $WASM_BINDGEN_VERSION"
echo "wasm-opt:     version_$BINARYEN_VERSION"
echo
if [ "${1:-}" = "--check" ]; then
  (cd "$OUT" && sha -c SHA256SUMS)
else
  (cd "$OUT" && sha wots_bg.wasm wots.js wots.nomodules.js wots.d.ts wots_bg.wasm.d.ts | tee SHA256SUMS)
fi
