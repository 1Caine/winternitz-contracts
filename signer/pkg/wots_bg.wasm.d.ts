/* tslint:disable */
/* eslint-disable */
export const memory: WebAssembly.Memory;
export const account_msg_hash: (a: any, b: any, c: any) => [number, number, number, number];
export const account_tx_hash: (a: any, b: any, c: any) => [number, number, number, number];
export const derive_keys: (a: number, b: number, c: number, d: number) => [number, number, number];
export const generate_mnemonic: () => [number, number, number, number];
export const key_id: (a: any, b: any, c: number) => [number, number, number, number];
export const keygen: (a: any, b: any, c: number, d: number) => [number, number, number];
export const keygen_leaves: (a: any, b: any, c: number, d: number) => [number, number, number];
export const root_from_nodes: (a: number, b: number, c: number) => [number, number, number, number];
export const sign: (a: any, b: any, c: number, d: number, e: number, f: number, g: any) => [number, number, number];
export const signature_length: (a: number) => number;
export const tree_from_leaves: (a: any, b: number, c: number, d: number) => [number, number, number];
export const validate_mnemonic: (a: number, b: number) => number;
export const vault_rotate_hash: (a: any, b: any, c: any, d: any, e: any, f: number, g: any, h: any) => [number, number, number, number];
export const vault_rotate_hash_v3: (a: any, b: any, c: any, d: any, e: any, f: number, g: any, h: any) => [number, number, number, number];
export const vault_v2_account: () => number;
export const vault_withdraw_hash: (a: any, b: any, c: any, d: any, e: any, f: any, g: any, h: any) => [number, number, number, number];
export const vault_withdraw_hash_v3: (a: any, b: any, c: any, d: any, e: any, f: any, g: any, h: any, i: any) => [number, number, number, number];
export const verify: (a: any, b: any, c: number, d: any, e: any) => [number, number, number];
export const __wbindgen_malloc: (a: number, b: number) => number;
export const __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
export const __wbindgen_free: (a: number, b: number, c: number) => void;
export const __wbindgen_exn_store: (a: number) => void;
export const __externref_table_alloc: () => number;
export const __wbindgen_externrefs: WebAssembly.Table;
export const __externref_table_dealloc: (a: number) => void;
export const __wbindgen_start: () => void;
