// Winternitz emergency exit. Everything below runs in this page. The only network traffic it can
// make is JSON-RPC to the Starknet node address typed into the page, and only after a button asks
// for it. The recovery phrase never leaves the page and is never stored.
"use strict";

// ---------- Public settings ----------
const STRK = "0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d";
const ETH = "0x049d36570d4e46f48e99674bd3fcc84644ddd6b96f7c741b1562b82f9e004dc7";
const NETS = {
  mainnet: {
    name: "Starknet mainnet",
    chainId: "0x534e5f4d41494e",
    vault: "0x04c45b7f3e0fa499ef3441c98a6f285093676000c338356c11ba0ab039189666",
    rpc: "https://starknet-rpc.publicnode.com",
    explorer: "https://voyager.online",
    tokens: [
      { symbol: "STRK", address: STRK, decimals: 18 },
      { symbol: "ETH", address: ETH, decimals: 18 },
      { symbol: "USDC", address: "0x033068f6539f8e6e6b131e6b2b814e6c34a5224bc66947c47dab9dfee93b35fb", decimals: 6 },
    ],
  },
  sepolia: {
    name: "Starknet Sepolia",
    chainId: "0x534e5f5345504f4c4941",
    vault: "0x04405835fab86a2c6ae91461330bc882cb4e66688b1b12caba1e7fa2624ce6fd",
    rpc: "https://starknet-sepolia-rpc.publicnode.com",
    explorer: "https://sepolia.voyager.online",
    tokens: [
      { symbol: "STRK", address: STRK, decimals: 18 },
      { symbol: "ETH", address: ETH, decimals: 18 },
      { symbol: "USDC", address: "0x0512feac6339ff7889822cb5aa2a86c848e9d392bb0e3e237c008674feed8343", decimals: 6 },
    ],
  },
};
/** Key tree heights the Winternitz site has offered, most common first, then the rare ones. */
const SIZES = [6, 4, 8];
const RARE_SIZES = [5, 7, 3, 2, 9, 10];
/** How many key trees of one phrase are searched for the vault's current one. */
const MAX_TREES = 24;
const FELT_MAX = (1n << 251n) + 17n * (1n << 192n);

// ---------- Small helpers ----------
const $ = (id) => document.getElementById(id);
const hex = (v) => "0x" + BigInt(v).toString(16);
const eq = (a, b) => BigInt(a) === BigInt(b);
const short = (v) => {
  const s = hex(v);
  return s.length > 20 ? s.slice(0, 10) + "..." + s.slice(-8) : s;
};
const tick = () => new Promise((r) => setTimeout(r, 0));
const show = (el, on) => {
  el.hidden = !on;
};

function felt(text, what) {
  const t = String(text).trim();
  if (!/^(0x[0-9a-fA-F]+|[0-9]+)$/.test(t)) throw new Error(`${what} must be a number or a 0x value.`);
  const v = BigInt(t);
  if (v >= FELT_MAX) throw new Error(`${what} is too large to be a Starknet value.`);
  return v;
}

function parseAmount(text, decimals) {
  const t = String(text).trim().replace(",", ".");
  if (!/^\d+(\.\d+)?$/.test(t)) throw new Error("Enter the amount as a number, for example 12.5.");
  const [whole, frac = ""] = t.split(".");
  if (frac.length > decimals) throw new Error(`This token has ${decimals} decimal places at most.`);
  return BigInt(whole) * 10n ** BigInt(decimals) + BigInt(frac.padEnd(decimals, "0") || "0");
}

function formatAmount(v, decimals) {
  const s = v.toString().padStart(decimals + 1, "0");
  const whole = s.slice(0, s.length - decimals);
  const frac = s.slice(s.length - decimals).replace(/0+$/, "");
  return frac ? `${whole}.${frac}` : whole;
}

// ---------- Keccak-256, for Starknet function selectors ----------
const RC = [0x1n, 0x8082n, 0x800000000000808an, 0x8000000080008000n, 0x808bn, 0x80000001n, 0x8000000080008081n, 0x8000000000008009n, 0x8an, 0x88n, 0x80008009n, 0x8000000an, 0x8000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n, 0x8000000000008002n, 0x8000000000000080n, 0x800an, 0x800000008000000an, 0x8000000080008081n, 0x8000000000008080n, 0x80000001n, 0x8000000080008008n];
const ROT = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
const M64 = (1n << 64n) - 1n;
const rol = (v, n) => (n ? ((v << BigInt(n)) | (v >> BigInt(64 - n))) & M64 : v);

function keccakF(s) {
  for (let round = 0; round < 24; round++) {
    const c = [0, 1, 2, 3, 4].map((x) => s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20]);
    for (let x = 0; x < 5; x++) {
      const d = c[(x + 4) % 5] ^ rol(c[(x + 1) % 5], 1);
      for (let y = 0; y < 25; y += 5) s[x + y] ^= d;
    }
    const b = new Array(25);
    for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) b[y + 5 * ((2 * x + 3 * y) % 5)] = rol(s[x + 5 * y], ROT[x + 5 * y]);
    for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) s[x + 5 * y] = b[x + 5 * y] ^ (~b[((x + 1) % 5) + 5 * y] & M64 & b[((x + 2) % 5) + 5 * y]);
    s[0] ^= RC[round];
  }
}

function keccak256(bytes) {
  const rate = 136;
  const padded = new Uint8Array(Math.ceil((bytes.length + 1) / rate) * rate);
  padded.set(bytes);
  padded[bytes.length] ^= 0x01;
  padded[padded.length - 1] ^= 0x80;
  const s = new Array(25).fill(0n);
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < rate / 8; i++) {
      let lane = 0n;
      for (let j = 7; j >= 0; j--) lane = (lane << 8n) | BigInt(padded[off + i * 8 + j]);
      s[i] ^= lane;
    }
    keccakF(s);
  }
  let out = 0n;
  for (let i = 0; i < 4; i++) for (let j = 0; j < 8; j++) out = (out << 8n) | ((s[i] >> BigInt(8 * j)) & 0xffn);
  return out;
}

/** The Starknet selector of a function name: Keccak-256 of the name, kept to 250 bits. */
const selector = (name) => hex(keccak256(new TextEncoder().encode(name)) & ((1n << 250n) - 1n));

// ---------- The signer ----------
let W = null;
async function loadSigner() {
  const bytes = Uint8Array.from(atob(document.getElementById("wots-wasm").textContent.trim()), (c) => c.charCodeAt(0));
  await wasm_bindgen({ module_or_path: bytes });
  W = wasm_bindgen;
  let digest = EMBEDDED_WASM_SHA256;
  if (globalThis.crypto && crypto.subtle) {
    const d = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
    digest = Array.from(d, (x) => x.toString(16).padStart(2, "0")).join("");
  }
  return digest;
}

/** Builds one key tree in small pieces, so the page can show progress and stay responsive. */
async function buildTree(keys, h, onProgress) {
  const total = 2 ** h;
  const step = 4;
  const leaves = new Uint8Array(total * 32);
  for (let start = 0; start < total; start += step) {
    const count = Math.min(step, total - start);
    leaves.set(W.keygen_leaves(keys.sk_seed, keys.pub_seed, start, count), start * 32);
    onProgress((start + count) / total);
    await tick();
  }
  const t = W.tree_from_leaves(keys.pub_seed, h, leaves);
  return { h, skSeed: keys.sk_seed, pubSeed: keys.pub_seed, root: t.root, keyId: t.key_id, nodes: t.nodes };
}

// ---------- Reading the chain ----------
let requests = 0;
async function rpc(url, method, params) {
  requests++;
  $("fact-requests").textContent = String(requests);
  let res;
  try {
    res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: requests, method, params }), credentials: "omit", referrerPolicy: "no-referrer" });
  } catch {
    throw new Error("The node did not answer. Check the address and your connection, or enter the vault state by hand.");
  }
  const j = await res.json().catch(() => null);
  if (!j) throw new Error(`The node answered with something that is not JSON (status ${res.status}).`);
  if (j.error) throw new Error(`The node refused the request: ${j.error.message || "unknown error"}`);
  return j.result;
}
const callRequest = (to, name, calldata) => ({ contract_address: hex(to), entry_point_selector: selector(name), calldata: calldata.map(hex) });
const read = (url, to, name, calldata) => rpc(url, "starknet_call", [callRequest(to, name, calldata), "latest"]);

// ---------- State ----------
const state = {
  net: "mainnet",
  /** First trees by height: the vault id is the key id of the first tree. */
  firsts: new Map(),
  phrase: "",
  /** { vaultId, pubSeed, root, h, nextLeaf, nonce, balances: Map(address -> bigint) | null, source } */
  vault: null,
  /** The vault's current key tree, with its number in the phrase. */
  tree: null,
  signed: null,
};
const net = () => NETS[state.net];
const vaultAddress = () => felt($("vault-address").value, "The vault contract address");

function setBusy(barId, fraction, text) {
  const wrap = $(barId);
  show(wrap, fraction !== null);
  if (fraction === null) return;
  wrap.querySelector(".bar-fill").style.setProperty("transform", `scaleX(${Math.max(0.02, Math.min(1, fraction))})`);
  wrap.querySelector(".bar-text").textContent = text;
}
function fail(id, err) {
  const el = $(id);
  el.textContent = err ? String(err.message || err) : "";
  show(el, Boolean(err));
}
function lock(button, on) {
  button.disabled = on;
}

// ---------- Step: network ----------
function applyNet() {
  for (const b of document.querySelectorAll("[data-net]")) b.setAttribute("aria-pressed", String(b.dataset.net === state.net));
  $("vault-address").value = net().vault;
  $("rpc-url").value = net().rpc;
  $("chain-name").textContent = `${net().name}, chain id ${net().chainId}`;
  const sel = $("token");
  sel.textContent = "";
  for (const t of net().tokens) sel.append(new Option(t.symbol, t.address));
  sel.append(new Option("Another token", "other"));
  resetVault();
}

// ---------- Step: phrase ----------
function cleanPhrase(text) {
  return text.toLowerCase().replace(/[^a-z]+/g, " ").trim();
}
function onPhraseInput() {
  const words = cleanPhrase($("phrase").value).split(" ").filter(Boolean);
  $("phrase-count").textContent = `${words.length} of 24 words`;
}

async function derive(sizes) {
  fail("phrase-error", null);
  const phrase = cleanPhrase($("phrase").value);
  if (phrase.split(" ").length !== 24) return fail("phrase-error", new Error("A Winternitz recovery phrase has exactly 24 words."));
  if (!W.validate_mnemonic(phrase)) return fail("phrase-error", new Error("These words are not a valid recovery phrase. Check the spelling and the order."));
  if (phrase !== state.phrase) {
    state.firsts.clear();
    state.phrase = phrase;
    resetVault();
  }
  lock($("derive"), true);
  lock($("derive-more"), true);
  try {
    const keys = W.derive_keys(phrase, 0, 0);
    let done = 0;
    for (const h of sizes) {
      if (!state.firsts.has(h)) {
        const t = await buildTree(keys, h, (p) => setBusy("derive-bar", (done + p) / sizes.length, `Building the ${2 ** h} one-time keys of size ${2 ** h}`));
        state.firsts.set(h, t);
      }
      done++;
    }
  } catch (e) {
    fail("phrase-error", e);
  } finally {
    setBusy("derive-bar", null);
    lock($("derive"), false);
    lock($("derive-more"), false);
  }
  renderCandidates();
}

function renderCandidates() {
  const list = $("candidates");
  list.textContent = "";
  const pick = $("hand-candidate");
  pick.textContent = "";
  for (const [h, t] of state.firsts) {
    const row = document.createElement("div");
    row.className = "row";
    row.dataset.candidate = String(h);
    const label = document.createElement("span");
    label.className = "row-label";
    label.textContent = `${2 ** h} keys`;
    const value = document.createElement("code");
    value.textContent = hex(t.keyId);
    row.append(label, value, copyButton(() => hex(t.keyId), "Copy id"));
    list.append(row);
    pick.append(new Option(`${2 ** h} keys, id ${short(t.keyId)}`, String(h)));
  }
  show($("step-vault"), state.firsts.size > 0);
  show($("candidates-wrap"), state.firsts.size > 0);
  renderHandCommand();
}

// ---------- Step: vault state ----------
function resetVault() {
  state.vault = null;
  state.tree = null;
  state.signed = null;
  show($("vault-summary"), false);
  show($("step-withdraw"), false);
  show($("step-result"), false);
  fail("vault-error", null);
}

function setMode(mode) {
  for (const b of document.querySelectorAll("[data-mode]")) b.setAttribute("aria-pressed", String(b.dataset.mode === mode));
  show($("mode-chain"), mode === "chain");
  show($("mode-hand"), mode === "hand");
}

function renderHandCommand() {
  const h = Number($("hand-candidate").value);
  const t = state.firsts.get(h);
  if (!t) return;
  let vault;
  try {
    vault = vaultAddress();
  } catch {
    return;
  }
  const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "starknet_call", params: [callRequest(vault, "get_vault", [t.keyId]), "latest"] });
  $("hand-command").textContent = `curl -s ${net().rpc} -H 'content-type: application/json' -d '${body}'`;
  $("hand-explorer").textContent = `${net().explorer}/contract/${hex(vault)}`;
  $("hand-id").textContent = hex(t.keyId);
}

async function readChain() {
  fail("vault-error", null);
  resetVault();
  lock($("read-chain"), true);
  try {
    const url = $("rpc-url").value.trim();
    if (!/^https?:\/\//.test(url)) throw new Error("The node address must start with https://.");
    const vault = vaultAddress();
    setBusy("vault-bar", 0.1, "Asking the node which network it is on");
    const chain = await rpc(url, "starknet_chainId", []);
    if (!eq(chain, net().chainId)) throw new Error(`This node is on another network (chain id ${chain}). Choose the matching network above or use another node.`);
    let found = null;
    let i = 0;
    for (const [h, t] of state.firsts) {
      setBusy("vault-bar", 0.2 + (0.4 * i++) / state.firsts.size, `Looking for a vault opened with ${2 ** h} keys`);
      const v = await read(url, vault, "get_vault", [t.keyId]);
      if (BigInt(v[0]) === 1n) {
        found = { first: t, raw: v };
        break;
      }
    }
    if (!found) throw new Error("No vault on this contract was opened with this phrase at the sizes tried. Check the network, or try the other sizes under the phrase.");
    const balances = new Map();
    for (const t of net().tokens) {
      setBusy("vault-bar", 0.7, `Reading the ${t.symbol} balance`);
      const b = await read(url, vault, "balance_of", [found.first.keyId, t.address]);
      balances.set(t.address, BigInt(b[0]) + (BigInt(b[1]) << 128n));
    }
    await adoptVault(found.first.keyId, found.raw, balances, url);
  } catch (e) {
    fail("vault-error", e);
  } finally {
    setBusy("vault-bar", null);
    lock($("read-chain"), false);
  }
}

function parseHand(text) {
  let values = null;
  const t = text.trim();
  try {
    const j = JSON.parse(t);
    values = Array.isArray(j) ? j : Array.isArray(j.result) ? j.result : null;
  } catch {
    values = t.split(/[\s,;\[\]"']+/).filter(Boolean);
  }
  if (!values || values.length !== 8) throw new Error("Paste the whole answer of get_vault: eight values, starting with 0x1 for an existing vault.");
  return values.map((v, i) => felt(String(v), `Value ${i + 1}`));
}

async function useHand() {
  fail("vault-error", null);
  resetVault();
  lock($("use-hand"), true);
  try {
    const first = state.firsts.get(Number($("hand-candidate").value));
    const raw = parseHand($("hand-result").value);
    if (raw[0] !== 1n) throw new Error("This answer says no vault exists under that id. Try the id of another size.");
    await adoptVault(first.keyId, raw, null, null);
  } catch (e) {
    fail("vault-error", e);
  } finally {
    setBusy("vault-bar", null);
    lock($("use-hand"), false);
  }
}

/** Takes the eight values of get_vault and finds the key tree of this phrase that the vault is on now. */
async function adoptVault(vaultId, raw, balances, url) {
  const v = { vaultId: BigInt(vaultId), pubSeed: BigInt(raw[1]), root: BigInt(raw[2]), h: Number(BigInt(raw[3])), nextLeaf: Number(BigInt(raw[4])), nonce: BigInt(raw[5]), balances, url };
  if (v.h < 2 || v.h > 20) throw new Error("The key tree size in this answer is not one a vault can have.");
  let tree = null;
  for (let index = 0; index < MAX_TREES && !tree; index++) {
    const keys = W.derive_keys(state.phrase, 0, index);
    // The public seed is different for every tree of a phrase, so it names the tree without building it.
    if (!eq(keys.pub_seed, v.pubSeed)) continue;
    const known = index === 0 ? state.firsts.get(v.h) : null;
    const t = known || (await buildTree(keys, v.h, (p) => setBusy("vault-bar", 0.75 + 0.25 * p, `Building key tree ${index + 1} of this phrase`)));
    if (!eq(t.root, v.root)) throw new Error("The phrase matches the vault's public seed but not its key tree. Check the values that were typed in.");
    tree = { ...t, index };
  }
  if (!tree) throw new Error(`The vault's current key tree is not among the first ${MAX_TREES} trees of this phrase.`);
  state.vault = v;
  state.tree = tree;
  renderVault();
}

function renderVault() {
  const v = state.vault;
  const last = 2 ** v.h - 1;
  const left = Math.max(0, last - v.nextLeaf);
  $("sum-id").textContent = hex(v.vaultId);
  $("sum-tree").textContent = `Tree ${state.tree.index + 1} of this phrase, ${2 ** v.h} one-time keys`;
  $("sum-keys").textContent = left > 0 ? `${left} left for withdrawals, next is key ${v.nextLeaf}` : "None left for withdrawals";
  $("sum-nonce").textContent = v.nonce.toString();
  const bal = $("sum-balances");
  bal.textContent = "";
  if (v.balances) {
    for (const t of net().tokens) {
      const line = document.createElement("div");
      line.textContent = `${formatAmount(v.balances.get(t.address) ?? 0n, t.decimals)} ${t.symbol}`;
      bal.append(line);
    }
  } else {
    bal.textContent = "Not read. The contract refuses a withdrawal larger than the balance.";
  }
  show($("vault-summary"), true);
  show($("step-withdraw"), left > 0);
  fail("vault-error", left > 0 ? null : new Error("Only the last one-time key of this tree is left, and the contract accepts it for a rotation only. Rotate the vault to a new key tree with the self-hosted app, then withdraw."));
  $("leaf").value = String(v.nextLeaf);
  $("leaf").min = String(v.nextLeaf);
  $("leaf").max = String(last - 1);
  onTokenChange();
}

// ---------- Step: withdrawal ----------
function currentToken() {
  const a = $("token").value;
  if (a !== "other") return net().tokens.find((t) => t.address === a);
  const decimals = Number($("other-decimals").value);
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 36) throw new Error("Enter the token's number of decimal places.");
  return { symbol: "tokens", address: hex(felt($("other-address").value, "The token address")), decimals };
}
function onTokenChange() {
  const other = $("token").value === "other";
  show($("other-token"), other);
  const v = state.vault;
  const known = !other && v && v.balances ? v.balances.get($("token").value) : undefined;
  const t = other ? null : net().tokens.find((x) => x.address === $("token").value);
  $("balance-hint").textContent = known !== undefined ? `The vault holds ${formatAmount(known, t.decimals)} ${t.symbol}.` : "";
  show($("max"), known !== undefined && known > 0n);
}

const recordKey = (keyId) => `winternitz-exit:used:${hex(keyId)}`;
function readRecord(keyId) {
  try {
    return JSON.parse(localStorage.getItem(recordKey(keyId)) || "{}");
  } catch {
    return {};
  }
}
function writeRecord(keyId, rec) {
  try {
    localStorage.setItem(recordKey(keyId), JSON.stringify(rec));
  } catch {
    // Some browsers give a page opened from a file no storage. The page then keeps the record in memory only.
  }
}
const memoryRecord = new Map();

async function signWithdrawal() {
  fail("withdraw-error", null);
  show($("step-result"), false);
  lock($("sign"), true);
  try {
    const v = state.vault;
    const tree = state.tree;
    const vault = vaultAddress();
    const token = currentToken();
    const amount = parseAmount($("amount").value, token.decimals);
    if (amount === 0n) throw new Error("Enter an amount above zero.");
    if (amount >= 1n << 128n) throw new Error("That amount is larger than the vault can hold.");
    const held = v.balances ? v.balances.get(token.address) : undefined;
    if (held !== undefined && amount > held) throw new Error(`The vault holds ${formatAmount(held, token.decimals)} ${token.symbol}. Enter that much or less.`);
    const recipient = felt($("recipient").value, "The recipient address");
    if (recipient === 0n) throw new Error("Enter the address that should receive the funds.");
    if (recipient === vault) throw new Error("The recipient cannot be the vault contract itself.");
    const leaf = Number($("leaf").value);
    const last = 2 ** v.h - 1;
    if (!Number.isInteger(leaf) || leaf < v.nextLeaf) throw new Error(`The one-time key number must be ${v.nextLeaf} or higher. Lower keys are already used on chain.`);
    if (leaf >= last) throw new Error(`Key ${last} is the last key of this tree and is kept for rotating to a new tree. Use a key up to ${last - 1}.`);
    const lifetime = Number($("lifetime").value);
    const expiry = BigInt(Math.floor(Date.now() / 1000) + lifetime);

    const msg = W.vault_withdraw_hash(net().chainId, hex(vault), hex(v.vaultId), token.address, hex(recipient), amount.toString(), v.nonce.toString(), expiry.toString());

    // One key, one message. The page refuses to sign a second, different message with a key it has used.
    const rec = { ...readRecord(tree.keyId), ...(memoryRecord.get(hex(tree.keyId)) || {}) };
    if (rec[leaf] && !eq(rec[leaf], msg)) throw new Error(`Key ${leaf} has already signed a different withdrawal in this browser. Use key ${leaf + 1} instead.`);

    // When a node is at hand, the contract's own view of the message must agree before anything is signed.
    let agreed = null;
    if (v.url) {
      const onChain = await read(v.url, vault, "get_withdraw_hash", [v.vaultId, token.address, recipient, amount & ((1n << 128n) - 1n), amount >> 128n, v.nonce, expiry]);
      if (!eq(onChain[0], msg)) throw new Error("The contract computes a different message for this withdrawal. Nothing was signed.");
      agreed = true;
    }

    rec[leaf] = msg;
    memoryRecord.set(hex(tree.keyId), rec);
    writeRecord(tree.keyId, rec);
    const sig = W.sign(tree.skSeed, tree.pubSeed, tree.h, tree.nodes, leaf, msg);
    if (!W.verify(tree.pubSeed, tree.root, tree.h, msg, sig)) throw new Error("The signature did not verify in this page. Nothing usable was produced.");

    const calldata = [hex(v.vaultId), token.address, hex(recipient), hex(amount & ((1n << 128n) - 1n)), hex(amount >> 128n), hex(expiry), hex(sig.length), ...sig.map(hex)];
    state.signed = { vault: hex(vault), calldata, msg, leaf, expiry, amount, token, recipient: hex(recipient), agreed };
    renderResult();
  } catch (e) {
    fail("withdraw-error", e);
  } finally {
    lock($("sign"), false);
  }
}

// ---------- Step: result ----------
function renderResult() {
  const s = state.signed;
  const when = new Date(Number(s.expiry) * 1000);
  $("res-what").textContent = `${formatAmount(s.amount, s.token.decimals)} ${s.token.symbol} to ${s.recipient}`;
  $("res-key").textContent = `Key ${s.leaf}, a signature of ${s.calldata.length - 7} values`;
  $("res-expiry").textContent = `${when.toLocaleString()} on this device (unix time ${s.expiry})`;
  $("res-hash").textContent = hex(s.msg);
  $("res-check").textContent = s.agreed ? "Checked in this page, and the contract computes the same message." : "Checked in this page. The contract was not asked, because the vault state was entered by hand.";
  const call = { contractAddress: s.vault, entrypoint: "withdraw", calldata: s.calldata };
  $("out-json").textContent = JSON.stringify(call, null, 2);
  $("out-sncast").textContent = `sncast --account YOUR_ACCOUNT invoke --network ${state.net} --contract-address ${s.vault} --function withdraw --calldata ${s.calldata.join(" ")}`;
  $("out-starkli").textContent = `starkli invoke ${s.vault} withdraw ${s.calldata.join(" ")}`;
  const fields = [
    ["vault_id", s.calldata[0]],
    ["token", s.calldata[1]],
    ["recipient", s.calldata[2]],
    ["amount", `${s.amount.toString()} (low ${s.calldata[3]}, high ${s.calldata[4]})`],
    ["expiry", s.expiry.toString()],
    ["sig", s.calldata.slice(7).join(", ")],
  ];
  const tab = $("out-fields");
  tab.textContent = "";
  for (const [k, val] of fields) {
    const row = document.createElement("div");
    row.className = "row";
    const label = document.createElement("span");
    label.className = "row-label";
    label.textContent = k;
    const value = document.createElement("code");
    value.textContent = val;
    row.append(label, value, copyButton(() => (k === "amount" ? s.amount.toString() : val), "Copy"));
    tab.append(row);
  }
  const wallets = injectedWallets();
  show($("wallet-send"), wallets.length > 0);
  show($("wallet-none"), wallets.length === 0);
  $("wallet-result").textContent = "";
  show($("step-result"), true);
  $("step-result").scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
}

function injectedWallets() {
  const found = [];
  for (const key of Object.getOwnPropertyNames(window)) {
    if (!key.startsWith("starknet")) continue;
    let w = null;
    try {
      w = window[key];
    } catch {
      w = null;
    }
    if (w && typeof w.request === "function" && !found.includes(w)) found.push(w);
  }
  return found;
}

async function sendWithWallet() {
  fail("wallet-error", null);
  lock($("wallet-send-go"), true);
  try {
    const w = injectedWallets()[0];
    const s = state.signed;
    await w.request({ type: "wallet_requestAccounts" });
    const chain = await w.request({ type: "wallet_requestChainId" }).catch(() => null);
    if (chain && !eq(chain, net().chainId)) throw new Error(`The wallet is on another network. Switch it to ${net().name} and try again.`);
    const r = await w.request({ type: "wallet_addInvokeTransaction", params: { calls: [{ contract_address: s.vault, entry_point: "withdraw", calldata: s.calldata }] } });
    const hash = r && r.transaction_hash;
    $("wallet-result").textContent = hash ? `Sent. Transaction ${hash}. Look it up on ${net().explorer}/tx/${hash}` : "The wallet took the transaction.";
  } catch (e) {
    fail("wallet-error", new Error(/reject|abort|cancel|denied/i.test(String(e && e.message)) ? "The wallet did not send it. The signed withdrawal above is still good until it runs out." : String((e && e.message) || e)));
  } finally {
    lock($("wallet-send-go"), false);
  }
}

// ---------- Copy and download ----------
async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.className = "offscreen";
    document.body.append(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch {
      ok = false;
    }
    ta.remove();
    return ok;
  }
}
function copyButton(getText, label) {
  const b = document.createElement("button");
  b.type = "button";
  b.className = "btn btn-quiet";
  b.textContent = label;
  b.addEventListener("click", async () => {
    const ok = await copyText(getText());
    b.textContent = ok ? "Copied" : "Select and copy by hand";
    setTimeout(() => (b.textContent = label), 1600);
  });
  return b;
}
function download(name, text) {
  const url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

function wipe() {
  $("phrase").value = "";
  state.phrase = "";
  state.firsts.clear();
  onPhraseInput();
  resetVault();
  show($("step-vault"), false);
  show($("candidates-wrap"), false);
  $("hand-result").value = "";
}

// ---------- Start ----------
function onlineFact() {
  $("fact-online").textContent = navigator.onLine ? "Connected to a network" : "Offline";
}

async function start() {
  try {
    const digest = await loadSigner();
    $("fact-wasm").textContent = digest;
    $("fact-wasm").dataset.match = String(digest === EMBEDDED_WASM_SHA256);
    if (digest !== EMBEDDED_WASM_SHA256) throw new Error("The signer inside this file is not the one it was built with. Do not use this copy.");
  } catch (e) {
    fail("boot-error", new Error(`The signer could not start in this browser. ${e.message || e}`));
    return;
  }
  show($("steps"), true);
  onlineFact();
  addEventListener("online", onlineFact);
  addEventListener("offline", onlineFact);
  for (const b of document.querySelectorAll("[data-net]"))
    b.addEventListener("click", () => {
      state.net = b.dataset.net;
      applyNet();
      renderHandCommand();
    });
  for (const b of document.querySelectorAll("[data-mode]")) b.addEventListener("click", () => setMode(b.dataset.mode));
  $("vault-address").addEventListener("input", () => {
    resetVault();
    renderHandCommand();
  });
  $("phrase").addEventListener("input", onPhraseInput);
  $("derive").addEventListener("click", () => derive(SIZES));
  $("derive-more").addEventListener("click", () => derive([...SIZES, ...RARE_SIZES]));
  $("wipe").addEventListener("click", wipe);
  $("read-chain").addEventListener("click", readChain);
  $("hand-candidate").addEventListener("change", renderHandCommand);
  $("hand-copy").append(copyButton(() => $("hand-command").textContent, "Copy command"));
  $("use-hand").addEventListener("click", useHand);
  $("token").addEventListener("change", onTokenChange);
  $("max").addEventListener("click", () => {
    const t = net().tokens.find((x) => x.address === $("token").value);
    $("amount").value = formatAmount(state.vault.balances.get(t.address), t.decimals);
  });
  $("sign").addEventListener("click", signWithdrawal);
  $("copy-json").append(copyButton(() => $("out-json").textContent, "Copy"));
  $("copy-sncast").append(copyButton(() => $("out-sncast").textContent, "Copy"));
  $("copy-starkli").append(copyButton(() => $("out-starkli").textContent, "Copy"));
  $("download-json").addEventListener("click", () => download("winternitz-withdrawal.json", $("out-json").textContent));
  $("wallet-send-go").addEventListener("click", sendWithWallet);
  applyNet();
  setMode(navigator.onLine ? "chain" : "hand");
  onPhraseInput();
}
start();
