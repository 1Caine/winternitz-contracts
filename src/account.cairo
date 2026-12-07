//! WinternitzAccount: an SRC6 account that can require a hash-based
//! (WOTS+ / XMSS-style) signature next to, or instead of, a Stark curve
//! signature.
//!
//! Modes and transaction signature layouts:
//! - `EcOnly`: `[r, s]`
//! - `Dual`:   `[r, s, leaf, sig[65], path[h]]`
//! - `PqOnly`: `[leaf, sig[65], path[h]]`
//!
//! The EC part signs the transaction hash. The PQ part signs
//! `Hn('WOTS_ACCOUNT_TX_V1', chain_id, account_address, tx_hash)`.
//!
//! Privileged self-calls (`rotate_pq_root`, `set_mode`, `set_ec_public_key`,
//! `set_guardian`) are detected in `__validate__` by looking at the calls. A
//! transaction that contains one must carry both signatures even in `EcOnly`
//! mode, as soon as a PQ key is set. In `PqOnly` mode the PQ signature alone
//! is enough, in `Dual` mode both are always required.
//!
//! One-time rule (docs/SPEC.md section 7), exactly as implemented:
//! - `__validate__`, `__validate_declare__` and `__validate_deploy__` accept a
//!   PQ signature only if `leaf >= next_leaf` and then store
//!   `next_leaf = leaf + 1`. The write happens during validation, so it stays
//!   even when the execution phase reverts.
//! - The last leaf (`2^h - 1`) is accepted only for a transaction whose single
//!   call is `rotate_pq_root` on this account with parameters that
//!   `rotate_pq_root` will accept. For that transaction the counter is not
//!   advanced: the rotation itself resets it. If the execution phase still
//!   fails (out of gas), the last leaf stays valid on chain, so the account
//!   cannot lock itself out. Signing a second, different rotation with the
//!   last leaf weakens that one-time key, so clients should rotate early.
//! - `rotate_pq_root` and guardian recovery install a new tree with
//!   `next_leaf = 0`. The new tree must come with a public seed this account
//!   has never used. Every one-time key of a tree is tied to its public seed,
//!   so this refuses the same tree again and also every other tree built from
//!   the same keys: a subtree of a used tree or a taller tree that contains
//!   it. The leaf counter is therefore never rewound onto a used key.
//! - `is_valid_signature` is a view. It cannot consume a leaf and does not
//!   compare against `next_leaf`. Clients must treat a leaf used off-chain as
//!   spent and skip it in the next transaction.
//!
//! Fee estimation: for query transactions (version `2^128 + 3`, which the
//! protocol never includes in a block) the full verification runs but a wrong
//! PQ root is tolerated. This lets a wallet estimate fees with a dummy PQ part
//! of the right length instead of burning a one-time key on the estimate.

#[starknet::contract(account)]
pub mod WinternitzAccount {
    use core::ecdsa::check_ecdsa_signature;
    use core::num::traits::Zero;
    use starknet::account::Call;
    use starknet::storage::{
        Map, StoragePathEntry, StoragePointerReadAccess, StoragePointerWriteAccess,
    };
    use starknet::storage_access::StorePacking;
    use starknet::syscalls::call_contract_syscall;
    use starknet::{
        ContractAddress, SyscallResultTrait, TxInfo, VALIDATED, get_block_timestamp,
        get_caller_address, get_contract_address, get_execution_info, get_tx_info,
    };
    use crate::interfaces::{IWinternitzAccount, Mode, PqKeyInfo, Recovery};
    use crate::{hashes, wots};

    /// SRC5 id of the SRC5 interface itself.
    pub const ISRC5_ID: felt252 = 0x3f918d17e5ee77373b56385708f855659a07f75997f365cf87748628532a055;
    /// SRC5 id of the SRC6 account interface.
    pub const ISRC6_ID: felt252 = 0x2ceccef7f994940b3962a6c67e0ba4fcd37df7d131417c604f91e03caecc1cd;

    /// Guardian recovery timelock: 7 days.
    pub const RECOVERY_DELAY: u64 = 604800;

    /// Invoke, declare and deploy account transactions are version 3.
    const TX_V3: felt252 = 3;
    /// Version 3 with the query bit (2^128): fee estimation and simulation only.
    const TX_V3_QUERY: felt252 = 0x100000000000000000000000000000003;

    const SELECTOR_ROTATE_PQ_ROOT: felt252 = selector!("rotate_pq_root");
    const SELECTOR_SET_MODE: felt252 = selector!("set_mode");
    const SELECTOR_SET_EC_PUBLIC_KEY: felt252 = selector!("set_ec_public_key");
    const SELECTOR_SET_GUARDIAN: felt252 = selector!("set_guardian");

    pub mod Errors {
        pub const INVALID_CALLER: felt252 = 'Account: invalid caller';
        pub const INVALID_TX_VERSION: felt252 = 'Account: invalid tx version';
        pub const ONLY_SELF: felt252 = 'Account: only self';
        pub const BAD_SIG_LENGTH: felt252 = 'Account: bad signature length';
        pub const BAD_EC_SIG: felt252 = 'Account: invalid EC signature';
        pub const BAD_PQ_SIG: felt252 = 'Account: invalid PQ signature';
        pub const NO_PQ_KEY: felt252 = 'Account: no PQ key';
        pub const NO_EC_KEY: felt252 = 'Account: no EC key';
        pub const LEAF_USED: felt252 = 'Account: leaf already used';
        pub const LEAF_RANGE: felt252 = 'Account: leaf out of range';
        pub const LAST_LEAF: felt252 = 'Account: last leaf rotates only';
        pub const BAD_HEIGHT: felt252 = 'Account: h out of range';
        pub const ZERO_ROOT: felt252 = 'Account: root is zero';
        pub const TREE_REUSED: felt252 = 'Account: tree already used';
        pub const NOT_GUARDIAN: felt252 = 'Account: caller not guardian';
        pub const BAD_GUARDIAN: felt252 = 'Account: bad guardian';
        pub const NO_RECOVERY: felt252 = 'Account: no pending recovery';
        pub const RECOVERY_NOT_READY: felt252 = 'Account: recovery timelocked';
        pub const BAD_RECOVERY_KEYS: felt252 = 'Account: bad recovery keys';
    }

    /// Mode, tree height and leaf counter, packed into one storage slot:
    /// `mode` (8 bits: 0 EcOnly, 1 Dual, 2 PqOnly), `h` (8 bits),
    /// `next_leaf` (32 bits). Validation reads all three.
    #[derive(Drop, Copy)]
    struct Meta {
        mode: u8,
        h: u8,
        next_leaf: u32,
    }

    impl MetaPacking of StorePacking<Meta, felt252> {
        fn pack(value: Meta) -> felt252 {
            value.mode.into() + value.h.into() * 0x100 + value.next_leaf.into() * 0x10000
        }

        fn unpack(value: felt252) -> Meta {
            let value: u64 = value.try_into().unwrap();
            let (rest, mode) = DivRem::div_rem(value, 0x100);
            let (next_leaf, h) = DivRem::div_rem(rest, 0x100);
            Meta {
                mode: mode.try_into().unwrap(),
                h: h.try_into().unwrap(),
                next_leaf: next_leaf.try_into().unwrap(),
            }
        }
    }

    #[storage]
    struct Storage {
        /// Packed (mode, h, next_leaf).
        meta: Meta,
        ec_public_key: felt252,
        pq_pub_seed: felt252,
        /// 0 means no PQ key is set.
        pq_root: felt252,
        /// pub_seed -> this account has used a tree with this public seed. Keyed
        /// by the seed and not by the tree id, because many different trees
        /// share the one-time keys of one seed (every inner node of a tree is
        /// the root of a shorter tree over the same leaves). A used seed can
        /// never be installed again, so a leaf counter is never rewound onto a
        /// one-time key that has signed before.
        used_seeds: Map<felt252, bool>,
        guardian: ContractAddress,
        recovery_ec_public_key: felt252,
        recovery_pq_pub_seed: felt252,
        recovery_pq_root: felt252,
        recovery_pq_h: u8,
        /// 0 means no recovery is pending.
        recovery_ready_at: u64,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        AccountCreated: AccountCreated,
        PqLeafUsed: PqLeafUsed,
        KeyTreeLow: KeyTreeLow,
        PqRootRotated: PqRootRotated,
        ModeChanged: ModeChanged,
        EcPublicKeyChanged: EcPublicKeyChanged,
        GuardianChanged: GuardianChanged,
        RecoveryProposed: RecoveryProposed,
        RecoveryCancelled: RecoveryCancelled,
        RecoveryExecuted: RecoveryExecuted,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct AccountCreated {
        pub ec_public_key: felt252,
        pub pq_pub_seed: felt252,
        pub pq_root: felt252,
        pub pq_h: u32,
        pub mode: Mode,
    }

    /// Emitted during validation each time a PQ signature advances the counter.
    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct PqLeafUsed {
        pub leaf: u32,
        pub next_leaf: u32,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct KeyTreeLow {
        pub next_leaf: u32,
        pub leaves_left: u32,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct PqRootRotated {
        pub old_root: felt252,
        pub new_pub_seed: felt252,
        pub new_root: felt252,
        pub new_h: u32,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct ModeChanged {
        pub old_mode: Mode,
        pub new_mode: Mode,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct EcPublicKeyChanged {
        pub old_public_key: felt252,
        pub new_public_key: felt252,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct GuardianChanged {
        pub old_guardian: ContractAddress,
        pub new_guardian: ContractAddress,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct RecoveryProposed {
        pub guardian: ContractAddress,
        pub new_ec_public_key: felt252,
        pub new_pq_pub_seed: felt252,
        pub new_pq_root: felt252,
        pub new_pq_h: u32,
        pub ready_at: u64,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct RecoveryCancelled {}

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct RecoveryExecuted {
        pub guardian: ContractAddress,
        pub new_ec_public_key: felt252,
        pub new_pq_pub_seed: felt252,
        pub new_pq_root: felt252,
        pub new_pq_h: u32,
    }

    /// What a transaction has to be signed with.
    #[derive(Drop, Copy, PartialEq)]
    enum Required {
        Ec,
        Both,
        Pq,
    }

    /// `pq_pub_seed`, `pq_root`, `pq_h` may all be 0 in `EcOnly` mode (no PQ key
    /// yet). `ec_public_key` may be 0 in `PqOnly` mode. Every key a mode needs
    /// must be present.
    #[constructor]
    fn constructor(
        ref self: ContractState,
        ec_public_key: felt252,
        pq_pub_seed: felt252,
        pq_root: felt252,
        pq_h: u32,
        mode: Mode,
    ) {
        if pq_root == 0 {
            assert(pq_pub_seed == 0 && pq_h == 0, Errors::NO_PQ_KEY);
        } else {
            assert(wots::valid_height(pq_h), Errors::BAD_HEIGHT);
            self.used_seeds.entry(pq_pub_seed).write(true);
        }
        assert_keys_fit_mode(mode, ec_public_key, pq_root);
        self
            .meta
            .write(Meta { mode: mode_to_u8(mode), h: pq_h.try_into().unwrap(), next_leaf: 0 });
        self.ec_public_key.write(ec_public_key);
        self.pq_pub_seed.write(pq_pub_seed);
        self.pq_root.write(pq_root);
        self.emit(AccountCreated { ec_public_key, pq_pub_seed, pq_root, pq_h, mode });
    }

    #[abi(embed_v0)]
    impl WinternitzAccountImpl of IWinternitzAccount<ContractState> {
        fn __execute__(ref self: ContractState, calls: Array<Call>) -> Array<Span<felt252>> {
            // Only the protocol may start an execution, and only for a v3
            // transaction. This also rules out reentering through a call.
            let info = get_execution_info().unbox();
            assert(info.caller_address.is_zero(), Errors::INVALID_CALLER);
            is_query_version(info.tx_info.unbox().version);
            let mut results = array![];
            for call in calls {
                results
                    .append(
                        call_contract_syscall(call.to, call.selector, call.calldata)
                            .unwrap_syscall(),
                    );
            }
            results
        }

        fn __validate__(ref self: ContractState, calls: Array<Call>) -> felt252 {
            self.validate_transaction(calls.span())
        }

        fn is_valid_signature(
            self: @ContractState, hash: felt252, signature: Array<felt252>,
        ) -> felt252 {
            if self.is_valid_offchain_signature(hash, signature.span()) {
                VALIDATED
            } else {
                0
            }
        }

        fn __validate_declare__(ref self: ContractState, class_hash: felt252) -> felt252 {
            self.validate_transaction([].span())
        }

        /// The deploy account transaction must carry a valid signature for the
        /// mode given to the constructor. In `Dual` and `PqOnly` mode that
        /// includes a PQ signature, which proves the PQ key works before any
        /// funds depend on it, and uses up a leaf (normally leaf 0).
        fn __validate_deploy__(
            ref self: ContractState,
            class_hash: felt252,
            contract_address_salt: felt252,
            ec_public_key: felt252,
            pq_pub_seed: felt252,
            pq_root: felt252,
            pq_h: u32,
            mode: Mode,
        ) -> felt252 {
            self.validate_transaction([].span())
        }

        fn supports_interface(self: @ContractState, interface_id: felt252) -> bool {
            interface_id == ISRC5_ID || interface_id == ISRC6_ID
        }

        fn rotate_pq_root(
            ref self: ContractState, new_pub_seed: felt252, new_root: felt252, new_h: u32,
        ) {
            assert_only_self();
            assert(wots::valid_height(new_h), Errors::BAD_HEIGHT);
            assert(new_root != 0, Errors::ZERO_ROOT);
            assert(!self.used_seeds.entry(new_pub_seed).read(), Errors::TREE_REUSED);
            let old_root = self.pq_root.read();
            self.used_seeds.entry(new_pub_seed).write(true);
            self.pq_pub_seed.write(new_pub_seed);
            self.pq_root.write(new_root);
            let mode = self.meta.read().mode;
            self.meta.write(Meta { mode, h: new_h.try_into().unwrap(), next_leaf: 0 });
            self.emit(PqRootRotated { old_root, new_pub_seed, new_root, new_h });
        }

        fn set_mode(ref self: ContractState, mode: Mode) {
            assert_only_self();
            assert_keys_fit_mode(mode, self.ec_public_key.read(), self.pq_root.read());
            let meta = self.meta.read();
            self.meta.write(Meta { mode: mode_to_u8(mode), h: meta.h, next_leaf: meta.next_leaf });
            self.emit(ModeChanged { old_mode: u8_to_mode(meta.mode), new_mode: mode });
        }

        fn set_ec_public_key(ref self: ContractState, new_public_key: felt252) {
            assert_only_self();
            assert_keys_fit_mode(
                u8_to_mode(self.meta.read().mode), new_public_key, self.pq_root.read(),
            );
            let old_public_key = self.ec_public_key.read();
            self.ec_public_key.write(new_public_key);
            self.emit(EcPublicKeyChanged { old_public_key, new_public_key });
        }

        fn set_guardian(ref self: ContractState, guardian: ContractAddress) {
            assert_only_self();
            assert(guardian != get_contract_address(), Errors::BAD_GUARDIAN);
            let old_guardian = self.guardian.read();
            self.guardian.write(guardian);
            // A pending recovery belongs to the guardian that proposed it.
            if self.recovery_ready_at.read() != 0 {
                self.clear_recovery();
                self.emit(RecoveryCancelled {});
            }
            self.emit(GuardianChanged { old_guardian, new_guardian: guardian });
        }

        fn cancel_recovery(ref self: ContractState) {
            assert_only_self();
            assert(self.recovery_ready_at.read() != 0, Errors::NO_RECOVERY);
            self.clear_recovery();
            self.emit(RecoveryCancelled {});
        }

        fn propose_recovery(
            ref self: ContractState,
            new_ec_public_key: felt252,
            new_pq_pub_seed: felt252,
            new_pq_root: felt252,
            new_pq_h: u32,
        ) {
            let guardian = self.assert_only_guardian();
            if new_pq_root == 0 {
                assert(new_pq_pub_seed == 0 && new_pq_h == 0, Errors::BAD_RECOVERY_KEYS);
            } else {
                assert(wots::valid_height(new_pq_h), Errors::BAD_HEIGHT);
                assert(!self.used_seeds.entry(new_pq_pub_seed).read(), Errors::TREE_REUSED);
            }
            // The recovered account must be usable in its current mode.
            assert_keys_fit_mode(
                u8_to_mode(self.meta.read().mode), new_ec_public_key, new_pq_root,
            );

            let ready_at = get_block_timestamp() + RECOVERY_DELAY;
            self.recovery_ec_public_key.write(new_ec_public_key);
            self.recovery_pq_pub_seed.write(new_pq_pub_seed);
            self.recovery_pq_root.write(new_pq_root);
            self.recovery_pq_h.write(new_pq_h.try_into().unwrap());
            self.recovery_ready_at.write(ready_at);
            self
                .emit(
                    RecoveryProposed {
                        guardian,
                        new_ec_public_key,
                        new_pq_pub_seed,
                        new_pq_root,
                        new_pq_h,
                        ready_at,
                    },
                );
        }

        fn execute_recovery(ref self: ContractState) {
            let guardian = self.assert_only_guardian();
            let ready_at = self.recovery_ready_at.read();
            assert(ready_at != 0, Errors::NO_RECOVERY);
            assert(get_block_timestamp() >= ready_at, Errors::RECOVERY_NOT_READY);

            let new_ec_public_key = self.recovery_ec_public_key.read();
            let new_pq_pub_seed = self.recovery_pq_pub_seed.read();
            let new_pq_root = self.recovery_pq_root.read();
            let new_pq_h = self.recovery_pq_h.read();
            // The mode or the trees may have changed since the proposal.
            let mode = self.meta.read().mode;
            assert_keys_fit_mode(u8_to_mode(mode), new_ec_public_key, new_pq_root);
            if new_pq_root != 0 {
                assert(!self.used_seeds.entry(new_pq_pub_seed).read(), Errors::TREE_REUSED);
                self.used_seeds.entry(new_pq_pub_seed).write(true);
            }
            self.ec_public_key.write(new_ec_public_key);
            self.pq_pub_seed.write(new_pq_pub_seed);
            self.pq_root.write(new_pq_root);
            self.meta.write(Meta { mode, h: new_pq_h, next_leaf: 0 });
            self.clear_recovery();
            self
                .emit(
                    RecoveryExecuted {
                        guardian,
                        new_ec_public_key,
                        new_pq_pub_seed,
                        new_pq_root,
                        new_pq_h: new_pq_h.into(),
                    },
                );
        }

        fn get_mode(self: @ContractState) -> Mode {
            u8_to_mode(self.meta.read().mode)
        }

        fn get_ec_public_key(self: @ContractState) -> felt252 {
            self.ec_public_key.read()
        }

        fn get_pq_key(self: @ContractState) -> PqKeyInfo {
            let meta = self.meta.read();
            let root = self.pq_root.read();
            let h: u32 = meta.h.into();
            PqKeyInfo {
                pub_seed: self.pq_pub_seed.read(),
                root,
                h,
                next_leaf: meta.next_leaf,
                leaves_left: if root == 0 {
                    0
                } else {
                    pow2(h) - meta.next_leaf
                },
            }
        }

        fn is_low(self: @ContractState) -> bool {
            let meta = self.meta.read();
            self.pq_root.read() != 0 && low(meta.next_leaf, meta.h.into())
        }

        fn get_guardian(self: @ContractState) -> ContractAddress {
            self.guardian.read()
        }

        fn get_pending_recovery(self: @ContractState) -> Recovery {
            Recovery {
                new_ec_public_key: self.recovery_ec_public_key.read(),
                new_pq_pub_seed: self.recovery_pq_pub_seed.read(),
                new_pq_root: self.recovery_pq_root.read(),
                new_pq_h: self.recovery_pq_h.read().into(),
                ready_at: self.recovery_ready_at.read(),
            }
        }

        fn get_recovery_delay(self: @ContractState) -> u64 {
            RECOVERY_DELAY
        }

        fn get_tx_message_hash(self: @ContractState, tx_hash: felt252) -> felt252 {
            hashes::account_tx_hash(get_tx_info().unbox().chain_id, get_contract_address(), tx_hash)
        }

        fn get_offchain_message_hash(self: @ContractState, message_hash: felt252) -> felt252 {
            hashes::account_msg_hash(
                get_tx_info().unbox().chain_id, get_contract_address(), message_hash,
            )
        }
    }

    #[generate_trait]
    impl InternalImpl of InternalTrait {
        /// Shared by `__validate__`, `__validate_declare__` and
        /// `__validate_deploy__`. `calls` is empty for the last two.
        fn validate_transaction(ref self: ContractState, calls: Span<Call>) -> felt252 {
            // One syscall for caller, own address and transaction info.
            let info = get_execution_info().unbox();
            assert(info.caller_address.is_zero(), Errors::INVALID_CALLER);
            let tx_info = info.tx_info.unbox();
            let is_query = is_query_version(tx_info.version);
            let this = info.contract_address;
            let meta = self.meta.read();
            let pq_root = self.pq_root.read();

            let required = match u8_to_mode(meta.mode) {
                Mode::EcOnly => {
                    // Key management needs the PQ key too, once there is one.
                    if pq_root != 0 && has_privileged_call(calls, this) {
                        Required::Both
                    } else {
                        Required::Ec
                    }
                },
                Mode::Dual => Required::Both,
                Mode::PqOnly => Required::Pq,
            };

            let signature = tx_info.signature;
            let tx_hash = tx_info.transaction_hash;
            match required {
                Required::Ec => {
                    assert(signature.len() == 2, Errors::BAD_SIG_LENGTH);
                    self.assert_ec_signature(tx_hash, *signature[0], *signature[1]);
                },
                Required::Both => {
                    assert(signature.len() > 2, Errors::BAD_SIG_LENGTH);
                    self.assert_ec_signature(tx_hash, *signature[0], *signature[1]);
                    let pq_sig = signature.slice(2, signature.len() - 2);
                    self.consume_pq_signature(tx_info, this, meta, pq_root, pq_sig, calls, is_query);
                },
                Required::Pq => {
                    self
                        .consume_pq_signature(
                            tx_info, this, meta, pq_root, signature, calls, is_query,
                        );
                },
            }
            VALIDATED
        }

        fn assert_ec_signature(self: @ContractState, hash: felt252, r: felt252, s: felt252) {
            let public_key = self.ec_public_key.read();
            assert(public_key != 0, Errors::NO_EC_KEY);
            assert(check_ecdsa_signature(hash, public_key, r, s), Errors::BAD_EC_SIG);
        }

        /// Checks the PQ signature over the account transaction hash and applies
        /// the one-time rule.
        fn consume_pq_signature(
            ref self: ContractState,
            tx_info: TxInfo,
            this: ContractAddress,
            meta: Meta,
            root: felt252,
            pq_sig: Span<felt252>,
            calls: Span<Call>,
            is_query: bool,
        ) {
            assert(root != 0, Errors::NO_PQ_KEY);
            let h: u32 = meta.h.into();
            assert(pq_sig.len() == wots::SIG_HEADER_LEN + h, Errors::BAD_SIG_LENGTH);
            let leaf = match wots::signature_leaf(pq_sig) {
                Some(leaf) => leaf,
                None => core::panic_with_felt252(Errors::BAD_PQ_SIG),
            };
            assert(leaf >= meta.next_leaf, Errors::LEAF_USED);
            let last_leaf = pow2(h) - 1;
            assert(leaf <= last_leaf, Errors::LEAF_RANGE);
            let is_last = leaf == last_leaf;
            if is_last {
                // The last leaf may only sign a rotation that will succeed.
                assert(self.is_single_valid_rotation(calls, this), Errors::LAST_LEAF);
            }

            let msg = hashes::account_tx_hash(tx_info.chain_id, this, tx_info.transaction_hash);
            let valid = wots::verify(self.pq_pub_seed.read(), root, h, msg, pq_sig);
            // Query transactions never reach a block. See the module docs.
            assert(valid || is_query, Errors::BAD_PQ_SIG);

            if !is_last {
                let next_leaf = leaf + 1;
                self.meta.write(Meta { mode: meta.mode, h: meta.h, next_leaf });
                self.emit(PqLeafUsed { leaf, next_leaf });
                if low(next_leaf, h) {
                    self.emit(KeyTreeLow { next_leaf, leaves_left: pow2(h) - next_leaf });
                }
            }
        }

        fn is_valid_offchain_signature(
            self: @ContractState, hash: felt252, signature: Span<felt252>,
        ) -> bool {
            let meta = self.meta.read();
            let mode = u8_to_mode(meta.mode);
            let (needs_ec, pq_sig) = match mode {
                Mode::EcOnly => {
                    if signature.len() != 2 {
                        return false;
                    }
                    (true, [].span())
                },
                Mode::Dual => {
                    if signature.len() <= 2 {
                        return false;
                    }
                    (true, signature.slice(2, signature.len() - 2))
                },
                Mode::PqOnly => (false, signature),
            };
            if needs_ec {
                let public_key = self.ec_public_key.read();
                if public_key == 0
                    || !check_ecdsa_signature(hash, public_key, *signature[0], *signature[1]) {
                    return false;
                }
            }
            if mode == Mode::EcOnly {
                return true;
            }
            let root = self.pq_root.read();
            if root == 0 {
                return false;
            }
            let msg = hashes::account_msg_hash(
                get_tx_info().unbox().chain_id, get_contract_address(), hash,
            );
            wots::verify(self.pq_pub_seed.read(), root, meta.h.into(), msg, pq_sig)
        }

        /// True when `calls` is exactly one `rotate_pq_root` call on this account
        /// whose arguments `rotate_pq_root` accepts.
        fn is_single_valid_rotation(
            self: @ContractState, calls: Span<Call>, this: ContractAddress,
        ) -> bool {
            if calls.len() != 1 {
                return false;
            }
            let call = calls[0];
            if *call.to != this || *call.selector != SELECTOR_ROTATE_PQ_ROOT {
                return false;
            }
            let calldata = *call.calldata;
            if calldata.len() != 3 {
                return false;
            }
            let new_pub_seed = *calldata[0];
            let new_root = *calldata[1];
            let new_h: u32 = match (*calldata[2]).try_into() {
                Some(h) => h,
                None => { return false; },
            };
            wots::valid_height(new_h)
                && new_root != 0
                && !self.used_seeds.entry(new_pub_seed).read()
        }

        fn assert_only_guardian(self: @ContractState) -> ContractAddress {
            let guardian = self.guardian.read();
            assert(
                guardian.is_non_zero() && get_caller_address() == guardian, Errors::NOT_GUARDIAN,
            );
            guardian
        }

        fn clear_recovery(ref self: ContractState) {
            self.recovery_ec_public_key.write(0);
            self.recovery_pq_pub_seed.write(0);
            self.recovery_pq_root.write(0);
            self.recovery_pq_h.write(0);
            self.recovery_ready_at.write(0);
        }
    }

    fn assert_only_self() {
        assert(get_caller_address() == get_contract_address(), Errors::ONLY_SELF);
    }

    /// Accepts version 3 and its query form, reverts on anything else.
    /// Returns true for the query form.
    fn is_query_version(version: felt252) -> bool {
        if version == TX_V3 {
            false
        } else {
            assert(version == TX_V3_QUERY, Errors::INVALID_TX_VERSION);
            true
        }
    }

    /// Every key the mode relies on must be set.
    fn assert_keys_fit_mode(mode: Mode, ec_public_key: felt252, pq_root: felt252) {
        match mode {
            Mode::EcOnly => assert(ec_public_key != 0, Errors::NO_EC_KEY),
            Mode::Dual => {
                assert(ec_public_key != 0, Errors::NO_EC_KEY);
                assert(pq_root != 0, Errors::NO_PQ_KEY);
            },
            Mode::PqOnly => assert(pq_root != 0, Errors::NO_PQ_KEY),
        }
    }

    fn is_privileged_selector(selector: felt252) -> bool {
        selector == SELECTOR_ROTATE_PQ_ROOT
            || selector == SELECTOR_SET_MODE
            || selector == SELECTOR_SET_EC_PUBLIC_KEY
            || selector == SELECTOR_SET_GUARDIAN
    }

    fn has_privileged_call(mut calls: Span<Call>, this: ContractAddress) -> bool {
        loop {
            match calls.pop_front() {
                Some(call) => {
                    if *call.to == this && is_privileged_selector(*call.selector) {
                        break true;
                    }
                },
                None => { break false; },
            }
        }
    }

    fn mode_to_u8(mode: Mode) -> u8 {
        match mode {
            Mode::EcOnly => 0,
            Mode::Dual => 1,
            Mode::PqOnly => 2,
        }
    }

    fn u8_to_mode(value: u8) -> Mode {
        if value == 0 {
            Mode::EcOnly
        } else if value == 1 {
            Mode::Dual
        } else {
            Mode::PqOnly
        }
    }

    /// `2^h` for `h <= 20`.
    fn pow2(h: u32) -> u32 {
        let mut out: u32 = 1;
        for _ in 0..h {
            out *= 2;
        }
        out
    }

    /// Spec section 7: `next_leaf * 10 >= 9 * 2^h`.
    fn low(next_leaf: u32, h: u32) -> bool {
        next_leaf * 10 >= 9 * pow2(h)
    }
}
