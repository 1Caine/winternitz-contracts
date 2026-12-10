//! JavaScript bindings (feature `wasm`).
//!
//! Felts cross the boundary as `0x` prefixed hex strings. Inputs may also be
//! decimal strings, JS numbers (safe integers) or BigInts. The node cache
//! crosses as a `Uint8Array` (32 big endian bytes per node, leaves first).

use js_sys::{Array, BigInt, Function, Object, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;

use crate::msg::U256;
use crate::tree::Tree;
use crate::Felt;

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &'static str = r#"
/** A felt or integer input: 0x hex string, decimal string, safe integer or bigint. */
export type Num = string | number | bigint;

export interface DerivedKeys {
  /** Secret seed of the key tree. Never leaves the device. */
  sk_seed: string;
  /** Public seed of the key tree. */
  pub_seed: string;
  /** Stark curve private key of the account. Never leaves the device. */
  ec_priv: string;
}

export interface KeyTree {
  /** Merkle root of the tree. */
  root: string;
  /** key_id = Hn('WOTS_KEY_V1', pub_seed, root, h). */
  key_id: string;
  /** Node cache: (2^(h+1) - 1) * 32 bytes. Public data. Pass it back to sign(). */
  nodes: Uint8Array;
}

/** Called during keygen with (leaves_done, leaves_total). */
export type ProgressCallback = (done: number, total: number) => void;
"#;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(typescript_type = "DerivedKeys")]
    pub type JsDerivedKeys;
    #[wasm_bindgen(typescript_type = "KeyTree")]
    pub type JsKeyTree;
    #[wasm_bindgen(typescript_type = "Num")]
    pub type JsNum;
    #[wasm_bindgen(typescript_type = "ProgressCallback")]
    pub type JsProgress;
    #[wasm_bindgen(typescript_type = "string[]")]
    pub type JsStringArray;
    #[wasm_bindgen(typescript_type = "Num[]")]
    pub type JsNumArray;
}

fn err(msg: impl core::fmt::Display) -> JsError {
    JsError::new(&msg.to_string())
}

fn hex(f: &Felt) -> String {
    format!("{:#x}", f)
}

/// Parse an unsigned integer of at most 256 bits into 32 big endian bytes.
fn parse_uint(v: &JsValue, what: &str) -> Result<[u8; 32], JsError> {
    let text: String = if let Some(s) = v.as_string() {
        s
    } else if let Some(n) = v.as_f64() {
        if !(n >= 0.0 && n <= 9007199254740991.0 && n.fract() == 0.0) {
            return Err(err(format!("{what}: number must be a non negative safe integer")));
        }
        format!("{}", n as u64)
    } else if v.is_bigint() {
        let b: &BigInt = v.unchecked_ref();
        let s = b.to_string(10).map_err(|_| err(format!("{what}: bad bigint")))?;
        String::from(s)
    } else {
        return Err(err(format!("{what}: expected a string, number or bigint")));
    };
    let t = text.trim();
    let mut out = [0u8; 32];
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        if h.is_empty() || h.len() > 64 {
            return Err(err(format!("{what}: hex value must have 1 to 64 digits")));
        }
        let mut nibbles = [0u8; 64];
        let off = 64 - h.len();
        for (i, c) in h.bytes().enumerate() {
            nibbles[off + i] = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return Err(err(format!("{what}: invalid hex digit"))),
            };
        }
        for i in 0..32 {
            out[i] = (nibbles[2 * i] << 4) | nibbles[2 * i + 1];
        }
    } else {
        if t.is_empty() || t.len() > 78 {
            return Err(err(format!("{what}: invalid decimal value")));
        }
        for c in t.bytes() {
            if !c.is_ascii_digit() {
                return Err(err(format!("{what}: invalid decimal digit")));
            }
            // out = out * 10 + digit, big endian bytes
            let mut carry = (c - b'0') as u32;
            for b in out.iter_mut().rev() {
                let x = (*b as u32) * 10 + carry;
                *b = x as u8;
                carry = x >> 8;
            }
            if carry != 0 {
                return Err(err(format!("{what}: value does not fit in 256 bits")));
            }
        }
    }
    Ok(out)
}

fn parse_felt(v: &JsValue, what: &str) -> Result<Felt, JsError> {
    let raw = parse_uint(v, what)?;
    let f = Felt::from_bytes_be(&raw);
    if f.to_bytes_be() != raw {
        return Err(err(format!("{what}: value is not below the field prime")));
    }
    Ok(f)
}

fn parse_u256(v: &JsValue, what: &str) -> Result<U256, JsError> {
    let raw = parse_uint(v, what)?;
    let mut hi = [0u8; 16];
    let mut lo = [0u8; 16];
    hi.copy_from_slice(&raw[..16]);
    lo.copy_from_slice(&raw[16..]);
    Ok(U256 { low: u128::from_be_bytes(lo), high: u128::from_be_bytes(hi) })
}

fn parse_u64(v: &JsValue, what: &str) -> Result<u64, JsError> {
    let raw = parse_uint(v, what)?;
    if raw[..24].iter().any(|b| *b != 0) {
        return Err(err(format!("{what}: value does not fit in 64 bits")));
    }
    let mut lo = [0u8; 8];
    lo.copy_from_slice(&raw[24..]);
    Ok(u64::from_be_bytes(lo))
}

fn set(obj: &Object, key: &str, value: &JsValue) {
    let _ = Reflect::set(obj, &JsValue::from_str(key), value);
}

fn tree_to_js(pub_seed: &Felt, tree: &Tree) -> JsKeyTree {
    let obj = Object::new();
    let root = tree.root();
    set(&obj, "root", &JsValue::from_str(&hex(&root)));
    set(&obj, "key_id", &JsValue::from_str(&hex(&crate::key_id(pub_seed, &root, tree.height()))));
    let bytes = tree.to_bytes();
    set(&obj, "nodes", &Uint8Array::from(bytes.as_slice()).into());
    obj.unchecked_into()
}

/// A fresh 24 word English BIP39 mnemonic from the platform CSPRNG.
#[wasm_bindgen]
pub fn generate_mnemonic() -> Result<String, JsError> {
    crate::seed::generate_mnemonic().map_err(err)
}

/// True when `mnemonic` is a valid 24 word English BIP39 phrase.
#[wasm_bindgen]
pub fn validate_mnemonic(mnemonic: &str) -> bool {
    crate::seed::validate_mnemonic(mnemonic)
}

/// Derive `{ sk_seed, pub_seed, ec_priv }` for `(account, tree)` (spec section 8).
#[wasm_bindgen]
pub fn derive_keys(mnemonic: &str, account: u32, tree: u32) -> Result<JsDerivedKeys, JsError> {
    let k = crate::seed::derive_keys(mnemonic, account, tree).map_err(err)?;
    let obj = Object::new();
    set(&obj, "sk_seed", &JsValue::from_str(&hex(&k.sk_seed)));
    set(&obj, "pub_seed", &JsValue::from_str(&hex(&k.pub_seed)));
    set(&obj, "ec_priv", &JsValue::from_str(&hex(&k.ec_priv)));
    Ok(obj.unchecked_into())
}

/// Generate a key tree of height `h`. Returns `{ root, key_id, nodes }`.
///
/// This is the slow call: `2^h * 1139` permutations. Run it in a Web Worker.
/// `progress`, when given, is called about 100 times with `(done, total)`.
#[wasm_bindgen]
pub fn keygen(
    sk_seed: JsNum,
    pub_seed: JsNum,
    h: u32,
    progress: Option<JsProgress>,
) -> Result<JsKeyTree, JsError> {
    let sk = parse_felt(&sk_seed, "sk_seed")?;
    let ps = parse_felt(&pub_seed, "pub_seed")?;
    let cb: Option<Function> = match progress {
        Some(p) => {
            let v: JsValue = p.into();
            if v.is_function() {
                Some(v.unchecked_into())
            } else if v.is_undefined() || v.is_null() {
                None
            } else {
                return Err(err("progress must be a function"));
            }
        }
        None => None,
    };
    let total = 1u32.checked_shl(h).unwrap_or(0);
    let every = core::cmp::max(1, total / 128);
    let mut report = |done: u32, total: u32| {
        if let Some(f) = &cb {
            if done % every == 0 || done == total {
                let _ = f.call2(&JsValue::NULL, &JsValue::from(done), &JsValue::from(total));
            }
        }
    };
    let tree = Tree::generate_seq(&sk, &ps, h, Some(&mut report)).map_err(err)?;
    Ok(tree_to_js(&ps, &tree))
}

/// Compute the leaf public keys `start .. start + count` as `count * 32` bytes.
///
/// Use this to split key generation over several Web Workers, then join the
/// chunks in leaf order and call `tree_from_leaves`.
#[wasm_bindgen]
pub fn keygen_leaves(
    sk_seed: JsNum,
    pub_seed: JsNum,
    start: u32,
    count: u32,
) -> Result<Uint8Array, JsError> {
    let sk = parse_felt(&sk_seed, "sk_seed")?;
    let ps = parse_felt(&pub_seed, "pub_seed")?;
    let end = start.checked_add(count).ok_or_else(|| err("leaf range overflows"))?;
    if end > (1u32 << crate::MAX_H) {
        return Err(err("leaf range is out of range"));
    }
    let mut out = Vec::with_capacity(count as usize * 32);
    for leaf in start..end {
        out.extend_from_slice(&crate::wots::leaf_public_key(&sk, &ps, leaf).to_bytes_be());
    }
    Ok(Uint8Array::from(out.as_slice()))
}

/// Build `{ root, key_id, nodes }` from the `2^h * 32` bytes of leaf public keys.
#[wasm_bindgen]
pub fn tree_from_leaves(pub_seed: JsNum, h: u32, leaves: &[u8]) -> Result<JsKeyTree, JsError> {
    let ps = parse_felt(&pub_seed, "pub_seed")?;
    if !crate::params::valid_height(h) {
        return Err(err(crate::Error::BadHeight));
    }
    if leaves.len() != (1usize << h) * 32 {
        return Err(err("leaves must hold 2^h * 32 bytes"));
    }
    let mut felts = Vec::with_capacity(1usize << h);
    for chunk in leaves.chunks_exact(32) {
        let mut raw = [0u8; 32];
        raw.copy_from_slice(chunk);
        let f = Felt::from_bytes_be(&raw);
        if f.to_bytes_be() != raw {
            return Err(err(crate::Error::BadNodeCache));
        }
        felts.push(f);
    }
    let tree = Tree::from_leaves(&ps, h, felts).map_err(err)?;
    Ok(tree_to_js(&ps, &tree))
}

/// The root stored in a node cache.
#[wasm_bindgen]
pub fn root_from_nodes(h: u32, nodes: &[u8]) -> Result<String, JsError> {
    let tree = Tree::from_bytes(h, nodes).map_err(err)?;
    Ok(hex(&tree.root()))
}

/// Sign `msg_hash` with one-time key `leaf`. Returns the serialized signature
/// `[leaf, sig[0..65], path[0..h]]` as hex strings (length `66 + h`).
///
/// `nodes` is the cache returned by `keygen`. It is checked against the seeds
/// before the signature is returned. The caller must never sign two different
/// messages with the same leaf.
#[wasm_bindgen]
pub fn sign(
    sk_seed: JsNum,
    pub_seed: JsNum,
    h: u32,
    nodes: &[u8],
    leaf: u32,
    msg_hash: JsNum,
) -> Result<JsStringArray, JsError> {
    let sk = parse_felt(&sk_seed, "sk_seed")?;
    let ps = parse_felt(&pub_seed, "pub_seed")?;
    let msg = parse_felt(&msg_hash, "msg_hash")?;
    let tree = Tree::from_bytes(h, nodes).map_err(err)?;
    let sig = crate::sign(&sk, &ps, &tree, leaf, &msg).map_err(err)?;
    let arr = Array::new_with_length(sig.len() as u32);
    for (i, f) in sig.iter().enumerate() {
        arr.set(i as u32, JsValue::from_str(&hex(f)));
    }
    Ok(arr.unchecked_into())
}

/// Verify a serialized signature against `(pub_seed, root, h)`.
#[wasm_bindgen]
pub fn verify(
    pub_seed: JsNum,
    root: JsNum,
    h: u32,
    msg_hash: JsNum,
    sig: JsNumArray,
) -> Result<bool, JsError> {
    let ps = parse_felt(&pub_seed, "pub_seed")?;
    let rt = parse_felt(&root, "root")?;
    let msg = parse_felt(&msg_hash, "msg_hash")?;
    let v: JsValue = sig.into();
    if !Array::is_array(&v) {
        return Err(err("sig must be an array"));
    }
    let arr: Array = v.unchecked_into();
    let mut felts = Vec::with_capacity(arr.length() as usize);
    for item in arr.iter() {
        match parse_felt(&item, "sig element") {
            Ok(f) => felts.push(f),
            // A non canonical felt can never verify on chain either.
            Err(_) => return Ok(false),
        }
    }
    Ok(crate::verify(&ps, &rt, h, &msg, &felts))
}

/// `key_id = Hn('WOTS_KEY_V1', pub_seed, root, h)`.
#[wasm_bindgen]
pub fn key_id(pub_seed: JsNum, root: JsNum, h: u32) -> Result<String, JsError> {
    let ps = parse_felt(&pub_seed, "pub_seed")?;
    let rt = parse_felt(&root, "root")?;
    Ok(hex(&crate::key_id(&ps, &rt, h)))
}

/// Serialized signature length in felts for a tree of height `h`: `66 + h`.
#[wasm_bindgen]
pub fn signature_length(h: u32) -> u32 {
    crate::SIG_HEADER_LEN as u32 + h
}

/// Spec section 9, vault withdraw hash (V2). `amount` is a u256, `nonce` a
/// u64, `expiry` a u64 unix time in seconds and the last argument.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn vault_withdraw_hash(
    chain_id: JsNum,
    vault_address: JsNum,
    vault_id: JsNum,
    token: JsNum,
    recipient: JsNum,
    amount: JsNum,
    nonce: JsNum,
    expiry: JsNum,
) -> Result<String, JsError> {
    Ok(hex(&crate::msg::vault_withdraw_hash(
        &parse_felt(&chain_id, "chain_id")?,
        &parse_felt(&vault_address, "vault_address")?,
        &parse_felt(&vault_id, "vault_id")?,
        &parse_felt(&token, "token")?,
        &parse_felt(&recipient, "recipient")?,
        parse_u256(&amount, "amount")?,
        parse_u64(&nonce, "nonce")?,
        parse_u64(&expiry, "expiry")?,
    )))
}

/// Spec section 9, vault rotate hash (V2). `nonce` is a u64, `expiry` a u64
/// unix time in seconds and the last argument.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn vault_rotate_hash(
    chain_id: JsNum,
    vault_address: JsNum,
    vault_id: JsNum,
    new_pub_seed: JsNum,
    new_root: JsNum,
    new_h: u32,
    nonce: JsNum,
    expiry: JsNum,
) -> Result<String, JsError> {
    Ok(hex(&crate::msg::vault_rotate_hash(
        &parse_felt(&chain_id, "chain_id")?,
        &parse_felt(&vault_address, "vault_address")?,
        &parse_felt(&vault_id, "vault_id")?,
        &parse_felt(&new_pub_seed, "new_pub_seed")?,
        &parse_felt(&new_root, "new_root")?,
        new_h,
        parse_u64(&nonce, "nonce")?,
        parse_u64(&expiry, "expiry")?,
    )))
}

/// The `account` number of Quantum Vault v2 key trees. Pass it to
/// `derive_keys`. v1 vault trees use account 0, and the two must never mix.
#[wasm_bindgen]
pub fn vault_v2_account() -> u32 {
    crate::seed::VAULT_V2_ACCOUNT
}

/// Quantum Vault v2 withdraw hash (docs/SPEC-V2.md section 8). `amount` and
/// `min_received` are u256, `nonce` and `expiry` u64.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn vault_withdraw_hash_v3(
    chain_id: JsNum,
    vault_address: JsNum,
    vault_id: JsNum,
    token: JsNum,
    recipient: JsNum,
    amount: JsNum,
    min_received: JsNum,
    nonce: JsNum,
    expiry: JsNum,
) -> Result<String, JsError> {
    Ok(hex(&crate::msg::vault_withdraw_hash_v3(
        &parse_felt(&chain_id, "chain_id")?,
        &parse_felt(&vault_address, "vault_address")?,
        &parse_felt(&vault_id, "vault_id")?,
        &parse_felt(&token, "token")?,
        &parse_felt(&recipient, "recipient")?,
        parse_u256(&amount, "amount")?,
        parse_u256(&min_received, "min_received")?,
        parse_u64(&nonce, "nonce")?,
        parse_u64(&expiry, "expiry")?,
    )))
}

/// Quantum Vault v2 rotate hash (docs/SPEC-V2.md section 8).
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn vault_rotate_hash_v3(
    chain_id: JsNum,
    vault_address: JsNum,
    vault_id: JsNum,
    new_pub_seed: JsNum,
    new_root: JsNum,
    new_h: u32,
    nonce: JsNum,
    expiry: JsNum,
) -> Result<String, JsError> {
    Ok(hex(&crate::msg::vault_rotate_hash_v3(
        &parse_felt(&chain_id, "chain_id")?,
        &parse_felt(&vault_address, "vault_address")?,
        &parse_felt(&vault_id, "vault_id")?,
        &parse_felt(&new_pub_seed, "new_pub_seed")?,
        &parse_felt(&new_root, "new_root")?,
        new_h,
        parse_u64(&nonce, "nonce")?,
        parse_u64(&expiry, "expiry")?,
    )))
}

/// Spec section 9, account transaction hash.
#[wasm_bindgen]
pub fn account_tx_hash(
    chain_id: JsNum,
    account_address: JsNum,
    tx_hash: JsNum,
) -> Result<String, JsError> {
    Ok(hex(&crate::msg::account_tx_hash(
        &parse_felt(&chain_id, "chain_id")?,
        &parse_felt(&account_address, "account_address")?,
        &parse_felt(&tx_hash, "tx_hash")?,
    )))
}

/// Spec section 9, account off-chain message hash.
#[wasm_bindgen]
pub fn account_msg_hash(
    chain_id: JsNum,
    account_address: JsNum,
    message_hash: JsNum,
) -> Result<String, JsError> {
    Ok(hex(&crate::msg::account_msg_hash(
        &parse_felt(&chain_id, "chain_id")?,
        &parse_felt(&account_address, "account_address")?,
        &parse_felt(&message_hash, "message_hash")?,
    )))
}
