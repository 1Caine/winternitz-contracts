/* tslint:disable */
/* eslint-disable */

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



/**
 * Spec section 9, account off-chain message hash.
 */
export function account_msg_hash(chain_id: Num, account_address: Num, message_hash: Num): string;

/**
 * Spec section 9, account transaction hash.
 */
export function account_tx_hash(chain_id: Num, account_address: Num, tx_hash: Num): string;

/**
 * Derive `{ sk_seed, pub_seed, ec_priv }` for `(account, tree)` (spec section 8).
 */
export function derive_keys(mnemonic: string, account: number, tree: number): DerivedKeys;

/**
 * A fresh 24 word English BIP39 mnemonic from the platform CSPRNG.
 */
export function generate_mnemonic(): string;

/**
 * `key_id = Hn('WOTS_KEY_V1', pub_seed, root, h)`.
 */
export function key_id(pub_seed: Num, root: Num, h: number): string;

/**
 * Generate a key tree of height `h`. Returns `{ root, key_id, nodes }`.
 *
 * This is the slow call: `2^h * 1139` permutations. Run it in a Web Worker.
 * `progress`, when given, is called about 100 times with `(done, total)`.
 */
export function keygen(sk_seed: Num, pub_seed: Num, h: number, progress?: ProgressCallback | null): KeyTree;

/**
 * Compute the leaf public keys `start .. start + count` as `count * 32` bytes.
 *
 * Use this to split key generation over several Web Workers, then join the
 * chunks in leaf order and call `tree_from_leaves`.
 */
export function keygen_leaves(sk_seed: Num, pub_seed: Num, start: number, count: number): Uint8Array;

/**
 * The root stored in a node cache.
 */
export function root_from_nodes(h: number, nodes: Uint8Array | number[]): string;

/**
 * Sign `msg_hash` with one-time key `leaf`. Returns the serialized signature
 * `[leaf, sig[0..65], path[0..h]]` as hex strings (length `66 + h`).
 *
 * `nodes` is the cache returned by `keygen`. It is checked against the seeds
 * before the signature is returned. The caller must never sign two different
 * messages with the same leaf.
 */
export function sign(sk_seed: Num, pub_seed: Num, h: number, nodes: Uint8Array | number[], leaf: number, msg_hash: Num): string[];

/**
 * Serialized signature length in felts for a tree of height `h`: `66 + h`.
 */
export function signature_length(h: number): number;

/**
 * Build `{ root, key_id, nodes }` from the `2^h * 32` bytes of leaf public keys.
 */
export function tree_from_leaves(pub_seed: Num, h: number, leaves: Uint8Array | number[]): KeyTree;

/**
 * True when `mnemonic` is a valid 24 word English BIP39 phrase.
 */
export function validate_mnemonic(mnemonic: string): boolean;

/**
 * Spec section 9, vault rotate hash (V2). `nonce` is a u64, `expiry` a u64
 * unix time in seconds and the last argument.
 */
export function vault_rotate_hash(chain_id: Num, vault_address: Num, vault_id: Num, new_pub_seed: Num, new_root: Num, new_h: number, nonce: Num, expiry: Num): string;

/**
 * Quantum Vault v2 rotate hash (docs/SPEC-V2.md section 8).
 */
export function vault_rotate_hash_v3(chain_id: Num, vault_address: Num, vault_id: Num, new_pub_seed: Num, new_root: Num, new_h: number, nonce: Num, expiry: Num): string;

/**
 * The `account` number of Quantum Vault v2 key trees. Pass it to
 * `derive_keys`. v1 vault trees use account 0, and the two must never mix.
 */
export function vault_v2_account(): number;

/**
 * Spec section 9, vault withdraw hash (V2). `amount` is a u256, `nonce` a
 * u64, `expiry` a u64 unix time in seconds and the last argument.
 */
export function vault_withdraw_hash(chain_id: Num, vault_address: Num, vault_id: Num, token: Num, recipient: Num, amount: Num, nonce: Num, expiry: Num): string;

/**
 * Quantum Vault v2 withdraw hash (docs/SPEC-V2.md section 8). `amount` and
 * `min_received` are u256, `nonce` and `expiry` u64.
 */
export function vault_withdraw_hash_v3(chain_id: Num, vault_address: Num, vault_id: Num, token: Num, recipient: Num, amount: Num, min_received: Num, nonce: Num, expiry: Num): string;

/**
 * Verify a serialized signature against `(pub_seed, root, h)`.
 */
export function verify(pub_seed: Num, root: Num, h: number, msg_hash: Num, sig: Num[]): boolean;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly account_msg_hash: (a: any, b: any, c: any) => [number, number, number, number];
    readonly account_tx_hash: (a: any, b: any, c: any) => [number, number, number, number];
    readonly derive_keys: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly generate_mnemonic: () => [number, number, number, number];
    readonly key_id: (a: any, b: any, c: number) => [number, number, number, number];
    readonly keygen: (a: any, b: any, c: number, d: number) => [number, number, number];
    readonly keygen_leaves: (a: any, b: any, c: number, d: number) => [number, number, number];
    readonly root_from_nodes: (a: number, b: number, c: number) => [number, number, number, number];
    readonly sign: (a: any, b: any, c: number, d: number, e: number, f: number, g: any) => [number, number, number];
    readonly signature_length: (a: number) => number;
    readonly tree_from_leaves: (a: any, b: number, c: number, d: number) => [number, number, number];
    readonly validate_mnemonic: (a: number, b: number) => number;
    readonly vault_rotate_hash: (a: any, b: any, c: any, d: any, e: any, f: number, g: any, h: any) => [number, number, number, number];
    readonly vault_rotate_hash_v3: (a: any, b: any, c: any, d: any, e: any, f: number, g: any, h: any) => [number, number, number, number];
    readonly vault_v2_account: () => number;
    readonly vault_withdraw_hash: (a: any, b: any, c: any, d: any, e: any, f: any, g: any, h: any) => [number, number, number, number];
    readonly vault_withdraw_hash_v3: (a: any, b: any, c: any, d: any, e: any, f: any, g: any, h: any, i: any) => [number, number, number, number];
    readonly verify: (a: any, b: any, c: number, d: any, e: any) => [number, number, number];
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
