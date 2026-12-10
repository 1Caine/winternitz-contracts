let wasm_bindgen = (function(exports) {
    let script_src;
    if (typeof document !== 'undefined' && document.currentScript !== null) {
        script_src = new URL(document.currentScript.src, location.href).toString();
    }

    /**
     * Spec section 9, account off-chain message hash.
     * @param {Num} chain_id
     * @param {Num} account_address
     * @param {Num} message_hash
     * @returns {string}
     */
    function account_msg_hash(chain_id, account_address, message_hash) {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.account_msg_hash(chain_id, account_address, message_hash);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    exports.account_msg_hash = account_msg_hash;

    /**
     * Spec section 9, account transaction hash.
     * @param {Num} chain_id
     * @param {Num} account_address
     * @param {Num} tx_hash
     * @returns {string}
     */
    function account_tx_hash(chain_id, account_address, tx_hash) {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.account_tx_hash(chain_id, account_address, tx_hash);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    exports.account_tx_hash = account_tx_hash;

    /**
     * Derive `{ sk_seed, pub_seed, ec_priv }` for `(account, tree)` (spec section 8).
     * @param {string} mnemonic
     * @param {number} account
     * @param {number} tree
     * @returns {DerivedKeys}
     */
    function derive_keys(mnemonic, account, tree) {
        const val2 = +account;
        const val3 = +tree;
        const ptr0 = passStringToWasm0(mnemonic, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.derive_keys(ptr0, len0, val2, val3);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return takeFromExternrefTable0(ret[0]);
    }
    exports.derive_keys = derive_keys;

    /**
     * A fresh 24 word English BIP39 mnemonic from the platform CSPRNG.
     * @returns {string}
     */
    function generate_mnemonic() {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.generate_mnemonic();
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    exports.generate_mnemonic = generate_mnemonic;

    /**
     * `key_id = Hn('WOTS_KEY_V1', pub_seed, root, h)`.
     * @param {Num} pub_seed
     * @param {Num} root
     * @param {number} h
     * @returns {string}
     */
    function key_id(pub_seed, root, h) {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.key_id(pub_seed, root, h);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    exports.key_id = key_id;

    /**
     * Generate a key tree of height `h`. Returns `{ root, key_id, nodes }`.
     *
     * This is the slow call: `2^h * 1139` permutations. Run it in a Web Worker.
     * `progress`, when given, is called about 100 times with `(done, total)`.
     * @param {Num} sk_seed
     * @param {Num} pub_seed
     * @param {number} h
     * @param {ProgressCallback | null} [progress]
     * @returns {KeyTree}
     */
    function keygen(sk_seed, pub_seed, h, progress) {
        const val1 = +h;
        const ret = wasm.keygen(sk_seed, pub_seed, val1, isLikeNone(progress) ? 0 : addToExternrefTable0(progress));
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return takeFromExternrefTable0(ret[0]);
    }
    exports.keygen = keygen;

    /**
     * Compute the leaf public keys `start .. start + count` as `count * 32` bytes.
     *
     * Use this to split key generation over several Web Workers, then join the
     * chunks in leaf order and call `tree_from_leaves`.
     * @param {Num} sk_seed
     * @param {Num} pub_seed
     * @param {number} start
     * @param {number} count
     * @returns {Uint8Array}
     */
    function keygen_leaves(sk_seed, pub_seed, start, count) {
        const ret = wasm.keygen_leaves(sk_seed, pub_seed, start, count);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return takeFromExternrefTable0(ret[0]);
    }
    exports.keygen_leaves = keygen_leaves;

    /**
     * The root stored in a node cache.
     * @param {number} h
     * @param {Uint8Array | number[]} nodes
     * @returns {string}
     */
    function root_from_nodes(h, nodes) {
        let deferred4_0;
        let deferred4_1;
        try {
            const val2 = +h;
            const ptr0 = passArray8ToWasm0(nodes, wasm.__wbindgen_malloc);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.root_from_nodes(val2, ptr0, len0);
            var ptr3 = ret[0];
            var len3 = ret[1];
            if (ret[3]) {
                ptr3 = 0; len3 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred4_0 = ptr3;
            deferred4_1 = len3;
            return getStringFromWasm0(ptr3, len3);
        } finally {
            wasm.__wbindgen_free(deferred4_0, deferred4_1, 1);
        }
    }
    exports.root_from_nodes = root_from_nodes;

    /**
     * Sign `msg_hash` with one-time key `leaf`. Returns the serialized signature
     * `[leaf, sig[0..65], path[0..h]]` as hex strings (length `66 + h`).
     *
     * `nodes` is the cache returned by `keygen`. It is checked against the seeds
     * before the signature is returned. The caller must never sign two different
     * messages with the same leaf.
     * @param {Num} sk_seed
     * @param {Num} pub_seed
     * @param {number} h
     * @param {Uint8Array | number[]} nodes
     * @param {number} leaf
     * @param {Num} msg_hash
     * @returns {string[]}
     */
    function sign(sk_seed, pub_seed, h, nodes, leaf, msg_hash) {
        const val2 = +h;
        const val3 = +leaf;
        const ptr0 = passArray8ToWasm0(nodes, wasm.__wbindgen_malloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.sign(sk_seed, pub_seed, val2, ptr0, len0, val3, msg_hash);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return takeFromExternrefTable0(ret[0]);
    }
    exports.sign = sign;

    /**
     * Serialized signature length in felts for a tree of height `h`: `66 + h`.
     * @param {number} h
     * @returns {number}
     */
    function signature_length(h) {
        const ret = wasm.signature_length(h);
        return ret >>> 0;
    }
    exports.signature_length = signature_length;

    /**
     * Build `{ root, key_id, nodes }` from the `2^h * 32` bytes of leaf public keys.
     * @param {Num} pub_seed
     * @param {number} h
     * @param {Uint8Array | number[]} leaves
     * @returns {KeyTree}
     */
    function tree_from_leaves(pub_seed, h, leaves) {
        const val2 = +h;
        const ptr0 = passArray8ToWasm0(leaves, wasm.__wbindgen_malloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.tree_from_leaves(pub_seed, val2, ptr0, len0);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return takeFromExternrefTable0(ret[0]);
    }
    exports.tree_from_leaves = tree_from_leaves;

    /**
     * True when `mnemonic` is a valid 24 word English BIP39 phrase.
     * @param {string} mnemonic
     * @returns {boolean}
     */
    function validate_mnemonic(mnemonic) {
        const ptr0 = passStringToWasm0(mnemonic, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.validate_mnemonic(ptr0, len0);
        return ret !== 0;
    }
    exports.validate_mnemonic = validate_mnemonic;

    /**
     * Spec section 9, vault rotate hash (V2). `nonce` is a u64, `expiry` a u64
     * unix time in seconds and the last argument.
     * @param {Num} chain_id
     * @param {Num} vault_address
     * @param {Num} vault_id
     * @param {Num} new_pub_seed
     * @param {Num} new_root
     * @param {number} new_h
     * @param {Num} nonce
     * @param {Num} expiry
     * @returns {string}
     */
    function vault_rotate_hash(chain_id, vault_address, vault_id, new_pub_seed, new_root, new_h, nonce, expiry) {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.vault_rotate_hash(chain_id, vault_address, vault_id, new_pub_seed, new_root, new_h, nonce, expiry);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    exports.vault_rotate_hash = vault_rotate_hash;

    /**
     * Quantum Vault v2 rotate hash (docs/SPEC-V2.md section 8).
     * @param {Num} chain_id
     * @param {Num} vault_address
     * @param {Num} vault_id
     * @param {Num} new_pub_seed
     * @param {Num} new_root
     * @param {number} new_h
     * @param {Num} nonce
     * @param {Num} expiry
     * @returns {string}
     */
    function vault_rotate_hash_v3(chain_id, vault_address, vault_id, new_pub_seed, new_root, new_h, nonce, expiry) {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.vault_rotate_hash_v3(chain_id, vault_address, vault_id, new_pub_seed, new_root, new_h, nonce, expiry);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    exports.vault_rotate_hash_v3 = vault_rotate_hash_v3;

    /**
     * The `account` number of Quantum Vault v2 key trees. Pass it to
     * `derive_keys`. v1 vault trees use account 0, and the two must never mix.
     * @returns {number}
     */
    function vault_v2_account() {
        const ret = wasm.vault_v2_account();
        return ret >>> 0;
    }
    exports.vault_v2_account = vault_v2_account;

    /**
     * Spec section 9, vault withdraw hash (V2). `amount` is a u256, `nonce` a
     * u64, `expiry` a u64 unix time in seconds and the last argument.
     * @param {Num} chain_id
     * @param {Num} vault_address
     * @param {Num} vault_id
     * @param {Num} token
     * @param {Num} recipient
     * @param {Num} amount
     * @param {Num} nonce
     * @param {Num} expiry
     * @returns {string}
     */
    function vault_withdraw_hash(chain_id, vault_address, vault_id, token, recipient, amount, nonce, expiry) {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.vault_withdraw_hash(chain_id, vault_address, vault_id, token, recipient, amount, nonce, expiry);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    exports.vault_withdraw_hash = vault_withdraw_hash;

    /**
     * Quantum Vault v2 withdraw hash (docs/SPEC-V2.md section 8). `amount` and
     * `min_received` are u256, `nonce` and `expiry` u64.
     * @param {Num} chain_id
     * @param {Num} vault_address
     * @param {Num} vault_id
     * @param {Num} token
     * @param {Num} recipient
     * @param {Num} amount
     * @param {Num} min_received
     * @param {Num} nonce
     * @param {Num} expiry
     * @returns {string}
     */
    function vault_withdraw_hash_v3(chain_id, vault_address, vault_id, token, recipient, amount, min_received, nonce, expiry) {
        let deferred2_0;
        let deferred2_1;
        try {
            const ret = wasm.vault_withdraw_hash_v3(chain_id, vault_address, vault_id, token, recipient, amount, min_received, nonce, expiry);
            var ptr1 = ret[0];
            var len1 = ret[1];
            if (ret[3]) {
                ptr1 = 0; len1 = 0;
                throw takeFromExternrefTable0(ret[2]);
            }
            deferred2_0 = ptr1;
            deferred2_1 = len1;
            return getStringFromWasm0(ptr1, len1);
        } finally {
            wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
        }
    }
    exports.vault_withdraw_hash_v3 = vault_withdraw_hash_v3;

    /**
     * Verify a serialized signature against `(pub_seed, root, h)`.
     * @param {Num} pub_seed
     * @param {Num} root
     * @param {number} h
     * @param {Num} msg_hash
     * @param {Num[]} sig
     * @returns {boolean}
     */
    function verify(pub_seed, root, h, msg_hash, sig) {
        const ret = wasm.verify(pub_seed, root, h, msg_hash, sig);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return ret[0] !== 0;
    }
    exports.verify = verify;
    function __wbg_get_imports() {
        const import0 = {
            __proto__: null,
            __wbg_Error_208446807d0d1e30: function(arg0, arg1) {
                const ret = Error(getStringFromWasm0(arg0, arg1));
                return ret;
            },
            __wbg___wbindgen_is_bigint_5fa10641e039d3ef: function(arg0) {
                const ret = typeof(arg0) === 'bigint';
                return ret;
            },
            __wbg___wbindgen_is_function_741ff2bb612836f5: function(arg0) {
                const ret = typeof(arg0) === 'function';
                return ret;
            },
            __wbg___wbindgen_is_null_c22311b1cc228e3a: function(arg0) {
                const ret = arg0 === null;
                return ret;
            },
            __wbg___wbindgen_is_object_8b968c3ab8e96595: function(arg0) {
                const val = arg0;
                const ret = typeof(val) === 'object' && val !== null;
                return ret;
            },
            __wbg___wbindgen_is_string_fc456fee5d3317de: function(arg0) {
                const ret = typeof(arg0) === 'string';
                return ret;
            },
            __wbg___wbindgen_is_undefined_be5b34249ff1fc15: function(arg0) {
                const ret = arg0 === undefined;
                return ret;
            },
            __wbg___wbindgen_number_get_934b640d0889af78: function(arg0, arg1) {
                const obj = arg1;
                const ret = typeof(obj) === 'number' ? obj : undefined;
                getDataViewMemory0().setFloat64((arg0 >>> 0) + 8 * 1, isLikeNone(ret) ? 0 : ret, true);
                getDataViewMemory0().setInt32((arg0 >>> 0) + 4 * 0, !isLikeNone(ret), true);
            },
            __wbg___wbindgen_string_get_7ce8eee7fd327545: function(arg0, arg1) {
                const obj = arg1;
                const ret = typeof(obj) === 'string' ? obj : undefined;
                var ptr1 = isLikeNone(ret) ? 0 : passStringToWasm0(ret, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
                var len1 = WASM_VECTOR_LEN;
                getDataViewMemory0().setInt32((arg0 >>> 0) + 4 * 1, len1, true);
                getDataViewMemory0().setInt32((arg0 >>> 0) + 4 * 0, ptr1, true);
            },
            __wbg___wbindgen_throw_4c88d8bf264fd984: function(arg0, arg1) {
                throw new Error(getStringFromWasm0(arg0, arg1));
            },
            __wbg_call_a410eb4b59ed5965: function() { return handleError(function (arg0, arg1, arg2) {
                const ret = arg0.call(arg1, arg2);
                return ret;
            }, arguments); },
            __wbg_call_fc92fee6137d452d: function() { return handleError(function (arg0, arg1, arg2, arg3) {
                const ret = arg0.call(arg1, arg2, arg3);
                return ret;
            }, arguments); },
            __wbg_crypto_23f565a907d30078: function(arg0) {
                const ret = arg0.crypto;
                return ret;
            },
            __wbg_getRandomValues_d2908e0b99612b91: function() { return handleError(function (arg0, arg1) {
                arg0.getRandomValues(arg1);
            }, arguments); },
            __wbg_get_unchecked_e6325ad374eff861: function(arg0, arg1) {
                const ret = arg0[arg1 >>> 0];
                return ret;
            },
            __wbg_isArray_bcf1376d0d732d08: function(arg0) {
                const ret = Array.isArray(arg0);
                return ret;
            },
            __wbg_length_186163212ffe79c3: function(arg0) {
                const ret = arg0.length;
                return ret;
            },
            __wbg_length_b03a0fabb109b1e9: function(arg0) {
                const ret = arg0.length;
                return ret;
            },
            __wbg_msCrypto_d5f06fad6bf1409b: function(arg0) {
                const ret = arg0.msCrypto;
                return ret;
            },
            __wbg_new_cd4348290afae586: function() {
                const ret = new Object();
                return ret;
            },
            __wbg_new_from_slice_b8daf545a41c6aa0: function(arg0, arg1) {
                const ret = new Uint8Array(getArrayU8FromWasm0(arg0, arg1));
                return ret;
            },
            __wbg_new_with_length_01b143a7e5dd5a3e: function(arg0) {
                const ret = new Uint8Array(arg0 >>> 0);
                return ret;
            },
            __wbg_new_with_length_a3dc62dea6e2e158: function(arg0) {
                const ret = new Array(arg0 >>> 0);
                return ret;
            },
            __wbg_node_86166ff8ce1f2002: function(arg0) {
                const ret = arg0.node;
                return ret;
            },
            __wbg_process_91f425a63f58e399: function(arg0) {
                const ret = arg0.process;
                return ret;
            },
            __wbg_prototypesetcall_13162965d1fe7aa3: function(arg0, arg1, arg2) {
                Uint8Array.prototype.set.call(getArrayU8FromWasm0(arg0, arg1), arg2);
            },
            __wbg_randomFillSync_34b023059e3363de: function() { return handleError(function (arg0, arg1) {
                arg0.randomFillSync(arg1);
            }, arguments); },
            __wbg_require_9a7d8cc2e1d275c0: function() { return handleError(function () {
                const ret = module.require;
                return ret;
            }, arguments); },
            __wbg_set_2793479888329cb6: function() { return handleError(function (arg0, arg1, arg2) {
                const ret = Reflect.set(arg0, arg1, arg2);
                return ret;
            }, arguments); },
            __wbg_set_d2d33b52458e984a: function(arg0, arg1, arg2) {
                arg0[arg1 >>> 0] = arg2;
            },
            __wbg_static_accessor_GLOBAL_THIS_003ee833af9699fc: function() {
                const ret = typeof globalThis === 'undefined' ? undefined : globalThis;
                return isLikeNone(ret) ? 0 : addToExternrefTable0(ret);
            },
            __wbg_static_accessor_GLOBAL_e4293fb22cbe77da: function() {
                const ret = typeof global === 'undefined' ? undefined : global;
                return isLikeNone(ret) ? 0 : addToExternrefTable0(ret);
            },
            __wbg_static_accessor_SELF_53bb20457401453d: function() {
                const ret = typeof self === 'undefined' ? undefined : self;
                return isLikeNone(ret) ? 0 : addToExternrefTable0(ret);
            },
            __wbg_static_accessor_WINDOW_b5e0810bfecb7feb: function() {
                const ret = typeof window === 'undefined' ? undefined : window;
                return isLikeNone(ret) ? 0 : addToExternrefTable0(ret);
            },
            __wbg_subarray_58f388a9247ac0bb: function(arg0, arg1, arg2) {
                const ret = arg0.subarray(arg1 >>> 0, arg2 >>> 0);
                return ret;
            },
            __wbg_toString_ac62c4a5cb3e62c7: function() { return handleError(function (arg0, arg1) {
                const ret = arg0.toString(arg1);
                return ret;
            }, arguments); },
            __wbg_versions_6e128a981b0df859: function(arg0) {
                const ret = arg0.versions;
                return ret;
            },
            __wbindgen_generic_0000000000000001: function(arg0) {
                // Cast intrinsic for `F64 -> Externref`.
                const ret = arg0;
                return ret;
            },
            __wbindgen_generic_0000000000000002: function(arg0, arg1) {
                // Cast intrinsic for `Ref(Slice(U8)) -> NamedExternref("Uint8Array")`.
                const ret = getArrayU8FromWasm0(arg0, arg1);
                return ret;
            },
            __wbindgen_generic_0000000000000003: function(arg0, arg1) {
                // Cast intrinsic for `Ref(String) -> Externref`.
                const ret = getStringFromWasm0(arg0, arg1);
                return ret;
            },
            __wbindgen_init_externref_table: function() {
                const table = wasm.__wbindgen_externrefs;
                table.set(0, undefined);
                table.set(1024, undefined);
                table.set(1025, null);
                table.set(1026, true);
                table.set(1027, false);
            },
        };
        return {
            __proto__: null,
            "./wots_bg.js": import0,
        };
    }

    function addToExternrefTable0(obj) {
        const idx = wasm.__externref_table_alloc();
        wasm.__wbindgen_externrefs.set(idx, obj);
        return idx;
    }

    function getArrayU8FromWasm0(ptr, len) {
        ptr = ptr >>> 0;
        return getUint8ArrayMemory0().subarray(ptr / 1, ptr / 1 + len);
    }

    let cachedDataViewMemory0 = null;
    function getDataViewMemory0() {
        if (cachedDataViewMemory0 === null || cachedDataViewMemory0.buffer.detached === true || (cachedDataViewMemory0.buffer.detached === undefined && cachedDataViewMemory0.buffer !== wasm.memory.buffer)) {
            cachedDataViewMemory0 = new DataView(wasm.memory.buffer);
        }
        return cachedDataViewMemory0;
    }

    function getStringFromWasm0(ptr, len) {
        ptr = ptr >>> 0;
        return decodeText(getUint8ArrayMemory0().subarray(ptr, ptr + len));
    }

    let cachedUint8ArrayMemory0 = null;
    function getUint8ArrayMemory0() {
        if (cachedUint8ArrayMemory0 === null || cachedUint8ArrayMemory0.byteLength === 0) {
            cachedUint8ArrayMemory0 = new Uint8Array(wasm.memory.buffer);
        }
        return cachedUint8ArrayMemory0;
    }

    function handleError(f, args) {
        try {
            return f.apply(this, args);
        } catch (e) {
            const idx = addToExternrefTable0(e);
            wasm.__wbindgen_exn_store(idx);
        }
    }

    function isLikeNone(x) {
        return x === undefined || x === null;
    }

    function passArray8ToWasm0(arg, malloc) {
        const ptr = malloc(arg.length * 1, 1) >>> 0;
        getUint8ArrayMemory0().set(arg, ptr / 1);
        WASM_VECTOR_LEN = arg.length;
        return ptr;
    }

    function passStringToWasm0(arg, malloc, realloc) {
        if (realloc === undefined) {
            const buf = cachedTextEncoder.encode(arg);
            const ptr = malloc(buf.length, 1) >>> 0;
            getUint8ArrayMemory0().subarray(ptr, ptr + buf.length).set(buf);
            WASM_VECTOR_LEN = buf.length;
            return ptr;
        }

        let len = arg.length;
        let ptr = malloc(len, 1) >>> 0;

        const mem = getUint8ArrayMemory0();

        let offset = 0;

        for (; offset < len; offset++) {
            const code = arg.charCodeAt(offset);
            if (code > 0x7F) break;
            mem[ptr + offset] = code;
        }
        if (offset !== len) {
            if (offset !== 0) {
                arg = arg.slice(offset);
            }
            ptr = realloc(ptr, len, len = offset + arg.length * 3, 1) >>> 0;
            const view = getUint8ArrayMemory0().subarray(ptr + offset, ptr + len);
            const ret = cachedTextEncoder.encodeInto(arg, view);

            offset += ret.written;
            ptr = realloc(ptr, len, offset, 1) >>> 0;
        }

        WASM_VECTOR_LEN = offset;
        return ptr;
    }

    function takeFromExternrefTable0(idx) {
        const value = wasm.__wbindgen_externrefs.get(idx);
        wasm.__externref_table_dealloc(idx);
        return value;
    }

    let cachedTextDecoder = new TextDecoder('utf-8', { ignoreBOM: true });
    cachedTextDecoder.decode();
    function decodeText(bytes) {
        return cachedTextDecoder.decode(bytes);
    }

    const cachedTextEncoder = new TextEncoder();

    if (!('encodeInto' in cachedTextEncoder)) {
        cachedTextEncoder.encodeInto = function (arg, view) {
            const buf = cachedTextEncoder.encode(arg);
            view.set(buf);
            return {
                read: arg.length,
                written: buf.length
            };
        };
    }

    let WASM_VECTOR_LEN = 0;

    let wasmModule, wasmInstance, wasm;
    function __wbg_finalize_init(instance, module) {
        wasmInstance = instance;
        wasm = instance.exports;
        wasmModule = module;
        cachedDataViewMemory0 = null;
        cachedUint8ArrayMemory0 = null;
        wasm.__wbindgen_start();
        return wasm;
    }

    async function __wbg_load(module, imports) {
        if (typeof Response === 'function' && module instanceof Response) {
            if (!module.ok) {
                throw new Error(`failed to fetch Wasm: ${module.status} ${module.statusText} fetching '${module.url}'`);
            }

            if (typeof WebAssembly.instantiateStreaming === 'function') {
                try {
                    return await WebAssembly.instantiateStreaming(module, imports);
                } catch (e) {
                    const validResponse = expectedResponseType(module.type);

                    if (validResponse && module.headers.get('Content-Type') !== 'application/wasm') {
                        console.warn("`WebAssembly.instantiateStreaming` failed because your server does not serve Wasm with `application/wasm` MIME type. Falling back to `WebAssembly.instantiate` which is slower. Original error:\n", e);

                    } else { throw e; }
                }
            }

            const bytes = await module.arrayBuffer();
            return await WebAssembly.instantiate(bytes, imports);
        } else {
            const instance = await WebAssembly.instantiate(module, imports);

            if (instance instanceof WebAssembly.Instance) {
                return { instance, module };
            } else {
                return instance;
            }
        }

        function expectedResponseType(type) {
            switch (type) {
                case 'basic': case 'cors': case 'default': return true;
            }
            return false;
        }
    }

    function initSync(module) {
        if (wasm !== undefined) return wasm;


        if (module !== undefined) {
            if (Object.getPrototypeOf(module) === Object.prototype) {
                ({module} = module)
            } else {
                console.warn('using deprecated parameters for `initSync()`; pass a single object instead')
            }
        }

        const imports = __wbg_get_imports();
        if (!(module instanceof WebAssembly.Module)) {
            module = new WebAssembly.Module(module);
        }
        const instance = new WebAssembly.Instance(module, imports);
        return __wbg_finalize_init(instance, module);
    }

    let __wbg_init_promise;
    async function __wbg_init(module_or_path) {
        if (wasm !== undefined) return wasm;
        if (__wbg_init_promise === undefined) {
            __wbg_init_promise = __wbg_init_once(module_or_path);
            __wbg_init_promise.catch(() => { __wbg_init_promise = undefined; });
        }
        return __wbg_init_promise;
    }

    async function __wbg_init_once(module_or_path) {

        if (module_or_path !== undefined) {
            if (Object.getPrototypeOf(module_or_path) === Object.prototype) {
                ({module_or_path} = module_or_path)
            } else {
                console.warn('using deprecated parameters for the initialization function; pass a single object instead')
            }
        }

        if (module_or_path === undefined && script_src !== undefined) {
            module_or_path = script_src.replace(/\.js$/, "_bg.wasm");
        }
        const imports = __wbg_get_imports();

        if (typeof module_or_path === 'string' || (typeof Request === 'function' && module_or_path instanceof Request) || (typeof URL === 'function' && module_or_path instanceof URL)) {
            module_or_path = fetch(module_or_path);
        }

        const { instance, module } = await __wbg_load(await module_or_path, imports);

        return __wbg_finalize_init(instance, module);
    }

    return Object.assign(__wbg_init, { initSync }, exports);
})({ __proto__: null });
