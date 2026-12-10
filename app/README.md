# Winternitz vault app, self-hosted

This folder is the vault app as plain static files. It opens a vault, deposits into it, withdraws to any address, restores a vault from its 24 words or its backup file, and rotates to a new key tree. There is no backend. The page makes JSON-RPC requests to the Starknet node you choose and talks to the wallet extension in your browser, and it makes no other request of any kind.

It is built from the same code as the hosted site, with everything that needed a server taken out.

## Run it

You need Node 22.12 or newer. No Rust toolchain is needed, because the signer is taken ready built from `../signer/pkg`.

```sh
cd app
npm ci
npm run dev
```

`npm run dev` prints a local address, normally `http://localhost:5173`. Open it in a browser that has a Starknet wallet extension (Ready or Braavos, or any wallet that puts a `window.starknet_*` object on the page).

## Build it and host it yourself

```sh
npm run build
npm run check
```

`npm run build` writes the whole app to `dist/`. Every path in it is relative, so the folder works at the root of a site or in any sub folder. Serve it with any static file server. `npm run preview` serves it locally, and any other static server does the same job:

```sh
npm run preview
python3 -m http.server --directory dist 8080
```

Two things to know when you host it:

- It has to be served over `https`, or from `localhost`. Browsers only allow the cryptography and the background worker the signer needs on those.
- Opening `dist/index.html` straight from the disk with a `file://` address does not work, for the same reason.

The built page carries a Content-Security-Policy that allows scripts, styles, fonts and images from its own folder only, and connections to `https` nodes and to a node on `localhost`.

## Use another Starknet node

Open **Settings** in the app. Under **Starknet nodes**, put one JSON-RPC address per line and press **Check and save**. The app asks each node for its chain id and block number first, and it refuses a list where a node serves the wrong network or where no node answers. The list is kept in your browser and tried in order.

Any public Starknet JSON-RPC endpoint works if it accepts requests from a browser, and so does your own node at `http://localhost:<port>`. The defaults are in `src/config.ts`, together with every address the app uses. To ship a build with other defaults, change that one file and build again.

Settings also has the network switch (mainnet or Sepolia testnet) and, under **Advanced**, a field for another vault contract in case you deployed your own copy. The app checks that a vault answers at that address before it accepts it. The Vault v2 address has its own field, described below.

## Vault v2

Vault v2 is a second contract next to the first one. It holds xSTRK as well as STRK, ETH and USDC, and it charges fees that it publishes on chain. The app works with both contracts at once.

- **The address.** `vault2` in `src/config.ts` is empty until Vault v2 is deployed, and it is filled in at launch. Before that, or for your own deployment, type the address under **Settings**, **Vault v2 contract**. The app accepts it only if a Vault v2 contract answers there and names the first vault contract in use as the one it was built next to. It refuses a v2 address in the field of the first contract, and the other way round. While no address is set, the app behaves exactly as it did before v2.
- **A separate key path.** A one-time key that signs two different messages is broken, and a v1 message is never equal to a v2 message. So the two contracts never share a key tree. Both come from the same 24 words, v1 trees under account `0` and v2 trees under account `0x80000002` (`vault_v2_account()` in the signer). `src/lib/vault/gen.ts` holds this rule, and every function that hashes, signs or builds a call checks it. The worker that holds the keys checks it once more before each signature. Your backup stays the same: one phrase opens your vaults on both contracts.
- **Fees.** Nothing about fees is written into the app. The withdrawal fee, the yield fee on xSTRK, the $WOTS tiers and the minimum stake age are read from the contract, and an announced change is shown with its date. Before a withdrawal is signed the app shows the fee and what arrives, computes both itself, and signs only if the contract's own `quote_withdraw` gives the same numbers. The amount that must arrive is part of the signed message, so a relayer or a later fee change cannot lower it.
- **What you can do.** New vaults open on Vault v2. My Vaults lists vaults of both contracts with a small v1 or v2 mark. "Add an existing vault" searches both contracts, each under its own key path. A v2 vault can deposit and withdraw the four tokens, rotate keys, and carry a $WOTS stake that lowers its fees. A v1 vault gets a "Move to v2" action: one transaction pays the v1 vault out to your wallet and deposits the same amount into your v2 vault, and if any part fails nothing moves.

`npm run check` also tests the key path rule against the signer package.

## What is left out, compared with the hosted site

- Sign-in with email or a social account. Here you connect a Starknet wallet extension, which pays the network fee and funds deposits.
- The account layer: two-step confirmation, the security center, the saved recipients list and spending limits.
- Passkey backups. A passkey is bound to the site that made it, so a passkey backup file from the hosted site cannot be opened here. The password backup file and the 24 words both work.
- Transaction history, token prices, and the helpers for buying or bridging funds.
- Analytics, the guided tour and the installable app mode.

A vault opened on the hosted site works here and the other way round, because both use the same contracts, the same signer, the same key paths and the same backup file format.

## One-time keys: what you must know

A vault is controlled by a tree of one-time keys derived from your 24 words. Each withdrawal uses one key, and a key that signs two different messages can be forged. The app prevents that in four ways, all of which are the same code the hosted site runs:

1. Before a key signs, the browser writes down which key is about to sign which message. If the transaction then fails or is never sent, that key can only ever sign the same message again.
2. Before signing, the app computes the message hash itself and compares it with the hash the contract returns. It signs only if they match.
3. The last key of every tree is reserved for rotation, so a vault can always move to a fresh tree.
4. A browser that has no record for a tree refuses to withdraw with it and asks you to rotate first. Rotation uses the reserved last key, which no withdrawal can have used.

What follows from this for you:

- **Use one browser per key tree.** The record of used keys lives in the browser that signed. If you restore the same vault in a second browser, or after clearing site data, rotate keys there before you withdraw. The app tells you when this applies.
- Do not copy the browser's storage between machines and keep using both.
- Rotate when the app says the tree is running low.
- The 24 words are the vault. Write them on paper and keep the password backup file. If you lose both, nobody can open the vault.

## Check the signer you are running

Key generation and signing are done by one WebAssembly file, `wots_bg.wasm`, built from the Rust source in `../signer`. The app does not let the bundler touch it: `scripts/sync-signer.mjs` verifies the file against `../signer/pkg/SHA256SUMS` and copies it byte for byte, and the build ships it as `dist/signer/wots_bg.wasm`.

```sh
npm run check
sha256sum dist/signer/wots_bg.wasm
grep wots_bg.wasm$ ../signer/pkg/SHA256SUMS
```

`npm run check` runs the type check, then confirms that the build holds exactly one WebAssembly file, that its SHA-256 is the published one, and that the page and its stylesheet load nothing from another host. The two commands after it let you compare the hashes by hand.

The running app shows the same comparison under **Settings**, **Signer file**: the browser hashes the file it was actually served and prints it next to the published hash. To rebuild the signer from source and get the same hash, follow the build steps in `../signer`.

## What is in here

| Path | What it holds |
| --- | --- |
| `src/config.ts` | Every default: networks, node addresses, vault and token addresses |
| `src/lib/wots/` | The signer worker, the one-time key records, restore and the backup file format |
| `src/lib/vault/` | Contract reads, the calls each action sends, the vault list kept in the browser |
| `src/lib/vault/gen.ts` | The rule that keeps v1 and v2 key trees apart, and the fee arithmetic of Vault v2. No imports |
| `src/lib/rpc.ts` | JSON-RPC over `fetch`, about 100 lines |
| `src/lib/wallet.ts` | The wallet extension's request interface |
| `src/pages/`, `src/ui/` | The three pages and their parts |
| `scripts/` | The signer copy step and the check script |
| `public/` | Fonts (SIL Open Font License, see `public/fonts/LICENSE.md`), the logo and token icons |

Runtime dependencies are `react`, `react-dom` and `@noble/hashes` (for the keccak that names contract functions), each pinned to an exact version in `package.json` and `package-lock.json`. The icons are five paths taken from Phosphor Icons under the MIT licence.

The app stores a few things in your browser's `localStorage` and nowhere else: the network, the node list and the contract addresses you chose, your vault ids, the record of used one-time keys, and the encrypted backup if you asked to keep it there. The 24 words are never stored.
