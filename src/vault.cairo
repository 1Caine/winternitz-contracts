//! QuantumVault: token custody where the only authority over funds is a
//! hash-based (WOTS+ / XMSS-style) key tree.
//!
//! Security properties:
//! - The owner can do three things with the vault: `pause`, `unpause` and
//!   `set_caps`. Its only other call is `propose_owner`, which names a
//!   successor. Ownership moves in two steps: the proposed address has to call
//!   `accept_ownership` itself, and until it does it has no powers at all.
//!   There is no one-step hand over and no renounce, so the owner can never
//!   become zero or an address that did not agree. A new owner gets the same
//!   three calls and nothing more.
//! - There is no entry point through which the owner, or anyone without a
//!   valid tree signature, can move, freeze or redirect vault funds.
//! - `pause` blocks `open_vault` and `deposit` only. `withdraw` and
//!   `rotate_root` have no pause check at all.
//! - Not upgradeable: no `replace_class`, no library call, no proxy. The only
//!   external calls are `transfer_from`, `transfer` and `balance_of` on an
//!   allowlisted token.
//! - `deposit`, `withdraw` and `rotate_root` are guarded against reentrancy.
//!   `deposit` and `withdraw` follow checks, effects, interactions.
//! - Every token call is checked twice: its boolean result must be true, and
//!   the vault's own token balance must have moved by exactly the amount that
//!   was booked. A token that reports success without moving the amount makes
//!   the call revert.
//! - Every signed message is bound to the chain id, this contract address, the
//!   vault id, the vault nonce and an expiry time (docs/SPEC.md section 9).
//! - A signature must hold exactly `66 + h` felts, so the authentication path
//!   always has exactly `h` nodes.
//!
//! One-time rule (docs/SPEC.md section 7), exactly as implemented:
//! - A signature is accepted only if `leaf >= next_leaf`. Afterwards
//!   `next_leaf = leaf + 1`. Skipping forward is allowed.
//! - `withdraw` rejects the last leaf (`leaf == 2^h - 1`). Only `rotate_root`
//!   accepts it. A vault therefore always keeps one leaf that can install a
//!   new tree, and `next_leaf` can never reach `2^h`.
//! - `rotate_root` accepts any leaf `>= next_leaf`, installs the new tree with
//!   `next_leaf = 0` and keeps the vault id. The new tree must come with a
//!   public seed that this vault has never used. Every one-time key of a tree
//!   is tied to its public seed, so this refuses the same tree again and also
//!   every other tree built from the same keys: a subtree of the current tree
//!   (each inner node is the root of a shorter tree over the same leaves) or a
//!   taller tree that contains it. The leaf counter is therefore never rewound
//!   onto a one-time key that has signed before.
//! - What the contract cannot see is a signature that never landed. The signer
//!   must never let one leaf sign two different messages, and must use a new
//!   secret seed for every tree.

#[starknet::contract]
pub mod QuantumVault {
    use core::num::traits::Zero;
    use openzeppelin_interfaces::token::erc20::{IERC20Dispatcher, IERC20DispatcherTrait};
    use openzeppelin_security::reentrancyguard::ReentrancyGuardComponent;
    use starknet::storage::{
        Map, MutableVecTrait, StoragePathEntry, StoragePointerReadAccess,
        StoragePointerWriteAccess, Vec, VecTrait,
    };
    use starknet::storage_access::StorePacking;
    use starknet::{ContractAddress, get_caller_address, get_contract_address, get_execution_info};
    use crate::interfaces::{IQuantumVault, TokenConfig, TokenInfo, VaultInfo};
    use crate::{hashes, wots};

    component!(path: ReentrancyGuardComponent, storage: reentrancy, event: ReentrancyEvent);
    impl ReentrancyInternal = ReentrancyGuardComponent::InternalImpl<ContractState>;

    pub mod Errors {
        pub const NOT_OWNER: felt252 = 'Vault: caller is not owner';
        pub const ZERO_OWNER: felt252 = 'Vault: owner is zero';
        pub const NOT_PENDING_OWNER: felt252 = 'Vault: caller is not pending';
        pub const ZERO_TOKEN: felt252 = 'Vault: token is zero';
        pub const DUPLICATE_TOKEN: felt252 = 'Vault: duplicate token';
        pub const NO_TOKENS: felt252 = 'Vault: no tokens';
        pub const PAUSED: felt252 = 'Vault: paused';
        pub const NOT_PAUSED: felt252 = 'Vault: not paused';
        pub const BAD_HEIGHT: felt252 = 'Vault: h out of range';
        pub const ZERO_ROOT: felt252 = 'Vault: root is zero';
        pub const VAULT_EXISTS: felt252 = 'Vault: already exists';
        pub const NO_VAULT: felt252 = 'Vault: unknown vault';
        pub const TOKEN_NOT_ALLOWED: felt252 = 'Vault: token not allowed';
        pub const ZERO_AMOUNT: felt252 = 'Vault: amount is zero';
        pub const VAULT_CAP: felt252 = 'Vault: vault cap exceeded';
        pub const GLOBAL_CAP: felt252 = 'Vault: global cap exceeded';
        pub const TRANSFER_FAILED: felt252 = 'Vault: transfer failed';
        pub const BAD_RECIPIENT: felt252 = 'Vault: bad recipient';
        pub const INSUFFICIENT: felt252 = 'Vault: insufficient balance';
        pub const BAD_SIG_FORMAT: felt252 = 'Vault: malformed signature';
        pub const LEAF_USED: felt252 = 'Vault: leaf already used';
        pub const LAST_LEAF: felt252 = 'Vault: last leaf rotates only';
        pub const LEAF_RANGE: felt252 = 'Vault: leaf out of range';
        pub const BAD_SIG: felt252 = 'Vault: invalid signature';
        pub const TREE_REUSED: felt252 = 'Vault: tree already used';
        pub const AMOUNT_TOO_LARGE: felt252 = 'Vault: amount above 2^128';
        pub const EXPIRED: felt252 = 'Vault: signature expired';
        pub const BALANCE_MISMATCH: felt252 = 'Vault: token balance mismatch';
    }

    /// The small mutable part of a vault, packed into one storage slot:
    /// `h` (8 bits), `next_leaf` (32 bits), `nonce` (64 bits).
    #[derive(Drop, Copy)]
    struct VaultMeta {
        h: u8,
        next_leaf: u32,
        nonce: u64,
    }

    const SHIFT_8: felt252 = 0x100;
    const SHIFT_40: felt252 = 0x10000000000;

    impl VaultMetaPacking of StorePacking<VaultMeta, felt252> {
        fn pack(value: VaultMeta) -> felt252 {
            value.h.into() + value.next_leaf.into() * SHIFT_8 + value.nonce.into() * SHIFT_40
        }

        fn unpack(value: felt252) -> VaultMeta {
            let value: u128 = value.try_into().unwrap();
            let (rest, h) = DivRem::div_rem(value, 0x100);
            let (nonce, next_leaf) = DivRem::div_rem(rest, 0x100000000);
            VaultMeta {
                h: h.try_into().unwrap(),
                next_leaf: next_leaf.try_into().unwrap(),
                nonce: nonce.try_into().unwrap(),
            }
        }
    }

    #[storage]
    struct Storage {
        owner: ContractAddress,
        /// The successor named by the owner, zero when there is none. It has
        /// no powers until it calls `accept_ownership`.
        pending_owner: ContractAddress,
        paused: bool,
        /// Allowlist, fixed at construction.
        tokens: Vec<ContractAddress>,
        token_allowed: Map<ContractAddress, bool>,
        // Amounts are kept as u128 (one storage slot instead of two). The
        // public interface stays u256 and rejects anything above 2^128 - 1.
        vault_cap: Map<ContractAddress, u128>,
        global_cap: Map<ContractAddress, u128>,
        /// Sum of all vault balances per token.
        total_deposited: Map<ContractAddress, u128>,
        /// vault_id -> current tree.
        vault_pub_seed: Map<felt252, felt252>,
        vault_root: Map<felt252, felt252>,
        /// vault_id -> packed (h, next_leaf, nonce). `h == 0` means no vault.
        vault_meta: Map<felt252, VaultMeta>,
        /// (vault_id, pub_seed) -> this vault has used a tree with this public
        /// seed. Keyed by the seed and not by the tree id, because many
        /// different trees share the one-time keys of one seed.
        used_seeds: Map<(felt252, felt252), bool>,
        /// (vault_id, token) -> balance.
        balances: Map<(felt252, ContractAddress), u128>,
        #[substorage(v0)]
        reentrancy: ReentrancyGuardComponent::Storage,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        VaultOpened: VaultOpened,
        Deposited: Deposited,
        Withdrawn: Withdrawn,
        RootRotated: RootRotated,
        KeyTreeLow: KeyTreeLow,
        Paused: Paused,
        Unpaused: Unpaused,
        CapChanged: CapChanged,
        OwnershipProposed: OwnershipProposed,
        OwnershipTransferred: OwnershipTransferred,
        #[flat]
        ReentrancyEvent: ReentrancyGuardComponent::Event,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct VaultOpened {
        #[key]
        pub vault_id: felt252,
        pub pub_seed: felt252,
        pub root: felt252,
        pub h: u32,
        pub opener: ContractAddress,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct Deposited {
        #[key]
        pub vault_id: felt252,
        #[key]
        pub token: ContractAddress,
        pub from: ContractAddress,
        pub amount: u256,
        /// Vault balance in this token after the deposit.
        pub balance: u256,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct Withdrawn {
        #[key]
        pub vault_id: felt252,
        #[key]
        pub token: ContractAddress,
        #[key]
        pub recipient: ContractAddress,
        pub amount: u256,
        /// Leaf that signed.
        pub leaf: u32,
        /// Nonce that was signed. The vault nonce is now `nonce + 1`.
        pub nonce: u64,
        /// Expiry time that was signed.
        pub expiry: u64,
        /// Account that submitted the transaction.
        pub relayer: ContractAddress,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct RootRotated {
        #[key]
        pub vault_id: felt252,
        pub old_root: felt252,
        pub new_pub_seed: felt252,
        pub new_root: felt252,
        pub new_h: u32,
        /// Leaf of the old tree that signed.
        pub leaf: u32,
        /// Nonce that was signed. The vault nonce is now `nonce + 1`.
        pub nonce: u64,
        /// Expiry time that was signed.
        pub expiry: u64,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct KeyTreeLow {
        #[key]
        pub vault_id: felt252,
        pub next_leaf: u32,
        pub leaves_left: u32,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct Paused {
        pub by: ContractAddress,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct Unpaused {
        pub by: ContractAddress,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct CapChanged {
        #[key]
        pub token: ContractAddress,
        pub vault_cap: u256,
        pub global_cap: u256,
    }

    /// A successor was named or, when `proposed` is zero, the pending proposal
    /// was cleared.
    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct OwnershipProposed {
        #[key]
        pub current: ContractAddress,
        #[key]
        pub proposed: ContractAddress,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct OwnershipTransferred {
        #[key]
        pub previous: ContractAddress,
        #[key]
        pub new: ContractAddress,
    }

    /// `owner` may pause deposits, change caps and name a successor, nothing
    /// else. Besides this constructor the owner is written in one place only,
    /// `accept_ownership`, and only to the address that calls it.
    /// `tokens` is the allowlist with its initial caps. It cannot change later.
    #[constructor]
    fn constructor(ref self: ContractState, owner: ContractAddress, tokens: Array<TokenConfig>) {
        assert(owner.is_non_zero(), Errors::ZERO_OWNER);
        assert(tokens.len() != 0, Errors::NO_TOKENS);
        self.owner.write(owner);
        for config in tokens {
            assert(config.token.is_non_zero(), Errors::ZERO_TOKEN);
            assert(!self.token_allowed.entry(config.token).read(), Errors::DUPLICATE_TOKEN);
            self.token_allowed.entry(config.token).write(true);
            self.tokens.push(config.token);
            self.vault_cap.entry(config.token).write(to_u128(config.vault_cap));
            self.global_cap.entry(config.token).write(to_u128(config.global_cap));
            self
                .emit(
                    CapChanged {
                        token: config.token,
                        vault_cap: config.vault_cap,
                        global_cap: config.global_cap,
                    },
                );
        }
    }

    #[abi(embed_v0)]
    impl QuantumVaultImpl of IQuantumVault<ContractState> {
        fn open_vault(ref self: ContractState, pub_seed: felt252, root: felt252, h: u32) -> felt252 {
            assert(!self.paused.read(), Errors::PAUSED);
            assert(wots::valid_height(h), Errors::BAD_HEIGHT);
            assert(root != 0, Errors::ZERO_ROOT);
            let vault_id = wots::key_id(pub_seed, root, h);
            assert(self.vault_meta.entry(vault_id).read().h == 0, Errors::VAULT_EXISTS);

            self.vault_pub_seed.entry(vault_id).write(pub_seed);
            self.vault_root.entry(vault_id).write(root);
            self
                .vault_meta
                .entry(vault_id)
                .write(VaultMeta { h: h.try_into().unwrap(), next_leaf: 0, nonce: 0 });
            self.used_seeds.entry((vault_id, pub_seed)).write(true);
            self.emit(VaultOpened { vault_id, pub_seed, root, h, opener: get_caller_address() });
            vault_id
        }

        fn deposit(ref self: ContractState, vault_id: felt252, token: ContractAddress, amount: u256) {
            self.reentrancy.start();
            // checks
            assert(!self.paused.read(), Errors::PAUSED);
            assert(self.token_allowed.entry(token).read(), Errors::TOKEN_NOT_ALLOWED);
            assert(self.vault_meta.entry(vault_id).read().h != 0, Errors::NO_VAULT);
            assert(amount != 0, Errors::ZERO_AMOUNT);
            // `amount` is compared with the cap before anything is added, so no
            // amount, up to the largest u256, can overflow ahead of the cap checks.
            let held: u256 = self.balances.entry((vault_id, token)).read().into();
            let vault_cap: u256 = self.vault_cap.entry(token).read().into();
            assert(amount <= vault_cap && held <= vault_cap - amount, Errors::VAULT_CAP);
            let balance = held + amount;
            let deposited: u256 = self.total_deposited.entry(token).read().into();
            let global_cap: u256 = self.global_cap.entry(token).read().into();
            assert(amount <= global_cap && deposited <= global_cap - amount, Errors::GLOBAL_CAP);
            let total = deposited + amount;

            // effects. Both sums are at most a cap, so they fit a u128.
            self.balances.entry((vault_id, token)).write(to_u128(balance));
            self.total_deposited.entry(token).write(to_u128(total));
            let from = get_caller_address();
            self.emit(Deposited { vault_id, token, from, amount, balance });

            // interaction. The token must report success and the vault's own
            // token balance must have grown by exactly `amount`. The reads
            // around the transfer are views on the token and write nothing here.
            let this = get_contract_address();
            let erc20 = IERC20Dispatcher { contract_address: token };
            let held_before = erc20.balance_of(this);
            let ok = erc20.transfer_from(from, this, amount);
            assert(ok, Errors::TRANSFER_FAILED);
            assert(erc20.balance_of(this) == held_before + amount, Errors::BALANCE_MISMATCH);
            self.reentrancy.end();
        }

        fn withdraw(
            ref self: ContractState,
            vault_id: felt252,
            token: ContractAddress,
            recipient: ContractAddress,
            amount: u256,
            expiry: u64,
            sig: Span<felt252>,
        ) {
            self.reentrancy.start();
            // checks. There is deliberately no pause check here.
            let meta = self.vault_meta.entry(vault_id).read();
            assert(meta.h != 0, Errors::NO_VAULT);
            assert(self.token_allowed.entry(token).read(), Errors::TOKEN_NOT_ALLOWED);
            assert(amount != 0, Errors::ZERO_AMOUNT);
            let info = get_execution_info().unbox();
            let this = info.contract_address;
            assert(recipient.is_non_zero() && recipient != this, Errors::BAD_RECIPIENT);
            assert(info.block_info.unbox().block_timestamp <= expiry, Errors::EXPIRED);
            let balance = self.balances.entry((vault_id, token)).read();
            assert(amount <= balance.into(), Errors::INSUFFICIENT);
            let amount_u128 = to_u128(amount);

            let h: u32 = meta.h.into();
            let leaf = checked_leaf(sig, h, meta.next_leaf);
            // `checked_leaf` gives `leaf <= 2^h - 1`. The last leaf only rotates.
            assert(leaf != pow2(h) - 1, Errors::LAST_LEAF);

            let msg = hashes::vault_withdraw_hash(
                info.tx_info.unbox().chain_id,
                this,
                vault_id,
                token,
                recipient,
                amount,
                meta.nonce,
                expiry,
            );
            let pub_seed = self.vault_pub_seed.entry(vault_id).read();
            let root = self.vault_root.entry(vault_id).read();
            assert(wots::verify(pub_seed, root, h, msg, sig), Errors::BAD_SIG);

            // effects
            let next_leaf = leaf + 1;
            self
                .vault_meta
                .entry(vault_id)
                .write(VaultMeta { h: meta.h, next_leaf, nonce: meta.nonce + 1 });
            self.balances.entry((vault_id, token)).write(balance - amount_u128);
            self
                .total_deposited
                .entry(token)
                .write(self.total_deposited.entry(token).read() - amount_u128);
            self
                .emit(
                    Withdrawn {
                        vault_id,
                        token,
                        recipient,
                        amount,
                        leaf,
                        nonce: meta.nonce,
                        expiry,
                        relayer: info.caller_address,
                    },
                );
            if low(next_leaf, h) {
                self.emit(KeyTreeLow { vault_id, next_leaf, leaves_left: pow2(h) - next_leaf });
            }

            // interaction. The token must report success and the vault's own
            // token balance must have dropped by exactly `amount`, so a token
            // can never take more out of the contract than this vault held.
            let erc20 = IERC20Dispatcher { contract_address: token };
            let held_before = erc20.balance_of(this);
            let ok = erc20.transfer(recipient, amount);
            assert(ok, Errors::TRANSFER_FAILED);
            assert(erc20.balance_of(this) + amount == held_before, Errors::BALANCE_MISMATCH);
            self.reentrancy.end();
        }

        fn rotate_root(
            ref self: ContractState,
            vault_id: felt252,
            new_pub_seed: felt252,
            new_root: felt252,
            new_h: u32,
            expiry: u64,
            sig: Span<felt252>,
        ) {
            // No token moves here. The guard only keeps a token from changing
            // a vault's key in the middle of a deposit or a withdrawal.
            self.reentrancy.start();
            // checks. There is deliberately no pause check here.
            let meta = self.vault_meta.entry(vault_id).read();
            assert(meta.h != 0, Errors::NO_VAULT);
            assert(wots::valid_height(new_h), Errors::BAD_HEIGHT);
            assert(new_root != 0, Errors::ZERO_ROOT);
            let info = get_execution_info().unbox();
            assert(info.block_info.unbox().block_timestamp <= expiry, Errors::EXPIRED);
            // A public seed is accepted once per vault. See the one-time rule above.
            assert(!self.used_seeds.entry((vault_id, new_pub_seed)).read(), Errors::TREE_REUSED);

            let h: u32 = meta.h.into();
            // Any unused leaf of the current tree may rotate, the last one included.
            let leaf = checked_leaf(sig, h, meta.next_leaf);

            let msg = hashes::vault_rotate_hash(
                info.tx_info.unbox().chain_id,
                info.contract_address,
                vault_id,
                new_pub_seed,
                new_root,
                new_h,
                meta.nonce,
                expiry,
            );
            let pub_seed = self.vault_pub_seed.entry(vault_id).read();
            let old_root = self.vault_root.entry(vault_id).read();
            assert(wots::verify(pub_seed, old_root, h, msg, sig), Errors::BAD_SIG);

            // effects
            self.used_seeds.entry((vault_id, new_pub_seed)).write(true);
            self.vault_pub_seed.entry(vault_id).write(new_pub_seed);
            self.vault_root.entry(vault_id).write(new_root);
            self
                .vault_meta
                .entry(vault_id)
                .write(
                    VaultMeta {
                        h: new_h.try_into().unwrap(), next_leaf: 0, nonce: meta.nonce + 1,
                    },
                );
            self
                .emit(
                    RootRotated {
                        vault_id,
                        old_root,
                        new_pub_seed,
                        new_root,
                        new_h,
                        leaf,
                        nonce: meta.nonce,
                        expiry,
                    },
                );
            self.reentrancy.end();
        }

        fn pause(ref self: ContractState) {
            self.assert_only_owner();
            assert(!self.paused.read(), Errors::PAUSED);
            self.paused.write(true);
            self.emit(Paused { by: get_caller_address() });
        }

        fn unpause(ref self: ContractState) {
            self.assert_only_owner();
            assert(self.paused.read(), Errors::NOT_PAUSED);
            self.paused.write(false);
            self.emit(Unpaused { by: get_caller_address() });
        }

        fn set_caps(
            ref self: ContractState, token: ContractAddress, vault_cap: u256, global_cap: u256,
        ) {
            self.assert_only_owner();
            assert(self.token_allowed.entry(token).read(), Errors::TOKEN_NOT_ALLOWED);
            self.vault_cap.entry(token).write(to_u128(vault_cap));
            self.global_cap.entry(token).write(to_u128(global_cap));
            self.emit(CapChanged { token, vault_cap, global_cap });
        }

        fn propose_owner(ref self: ContractState, new_owner: ContractAddress) {
            self.assert_only_owner();
            self.pending_owner.write(new_owner);
            self.emit(OwnershipProposed { current: get_caller_address(), proposed: new_owner });
        }

        fn accept_ownership(ref self: ContractState) {
            let caller = get_caller_address();
            // The zero address can never be a caller, so nothing pending means
            // nobody can accept.
            assert(
                caller.is_non_zero() && caller == self.pending_owner.read(),
                Errors::NOT_PENDING_OWNER,
            );
            let previous = self.owner.read();
            self.owner.write(caller);
            self.pending_owner.write(Zero::zero());
            self.emit(OwnershipTransferred { previous, new: caller });
        }

        fn get_vault(self: @ContractState, vault_id: felt252) -> VaultInfo {
            let meta = self.vault_meta.entry(vault_id).read();
            let h: u32 = meta.h.into();
            let exists = meta.h != 0;
            let leaves_left = if exists {
                pow2(h) - meta.next_leaf
            } else {
                0
            };
            VaultInfo {
                exists,
                pub_seed: self.vault_pub_seed.entry(vault_id).read(),
                root: self.vault_root.entry(vault_id).read(),
                h,
                next_leaf: meta.next_leaf,
                nonce: meta.nonce,
                leaves_left,
                withdrawals_left: if leaves_left == 0 {
                    0
                } else {
                    leaves_left - 1
                },
            }
        }

        fn balance_of(self: @ContractState, vault_id: felt252, token: ContractAddress) -> u256 {
            self.balances.entry((vault_id, token)).read().into()
        }

        fn get_token_info(self: @ContractState, token: ContractAddress) -> TokenInfo {
            TokenInfo {
                allowed: self.token_allowed.entry(token).read(),
                vault_cap: self.vault_cap.entry(token).read().into(),
                global_cap: self.global_cap.entry(token).read().into(),
                total_deposited: self.total_deposited.entry(token).read().into(),
            }
        }

        fn get_tokens(self: @ContractState) -> Array<ContractAddress> {
            let mut out = array![];
            for i in 0..self.tokens.len() {
                out.append(self.tokens.at(i).read());
            }
            out
        }

        fn is_paused(self: @ContractState) -> bool {
            self.paused.read()
        }

        fn owner(self: @ContractState) -> ContractAddress {
            self.owner.read()
        }

        fn pending_owner(self: @ContractState) -> ContractAddress {
            self.pending_owner.read()
        }

        fn is_low(self: @ContractState, vault_id: felt252) -> bool {
            let meta = self.vault_meta.entry(vault_id).read();
            meta.h != 0 && low(meta.next_leaf, meta.h.into())
        }

        fn compute_vault_id(
            self: @ContractState, pub_seed: felt252, root: felt252, h: u32,
        ) -> felt252 {
            wots::key_id(pub_seed, root, h)
        }

        fn get_withdraw_hash(
            self: @ContractState,
            vault_id: felt252,
            token: ContractAddress,
            recipient: ContractAddress,
            amount: u256,
            nonce: u64,
            expiry: u64,
        ) -> felt252 {
            hashes::vault_withdraw_hash(
                get_execution_info().unbox().tx_info.unbox().chain_id,
                get_contract_address(),
                vault_id,
                token,
                recipient,
                amount,
                nonce,
                expiry,
            )
        }

        fn get_rotate_hash(
            self: @ContractState,
            vault_id: felt252,
            new_pub_seed: felt252,
            new_root: felt252,
            new_h: u32,
            nonce: u64,
            expiry: u64,
        ) -> felt252 {
            hashes::vault_rotate_hash(
                get_execution_info().unbox().tx_info.unbox().chain_id,
                get_contract_address(),
                vault_id,
                new_pub_seed,
                new_root,
                new_h,
                nonce,
                expiry,
            )
        }
    }

    #[generate_trait]
    impl InternalImpl of InternalTrait {
        fn assert_only_owner(self: @ContractState) {
            assert(get_caller_address() == self.owner.read(), Errors::NOT_OWNER);
        }
    }

    /// The leaf index of a signature, after the three structural checks that
    /// do not need a hash: the signature holds exactly `66 + h` felts (so its
    /// authentication path has exactly `h` nodes), the leaf has not been used
    /// (`leaf >= next_leaf`) and it exists in the tree (`leaf <= 2^h - 1`).
    /// `wots::verify` repeats the length and range checks on its own.
    fn checked_leaf(sig: Span<felt252>, h: u32, next_leaf: u32) -> u32 {
        assert(sig.len() == wots::signature_length(h), Errors::BAD_SIG_FORMAT);
        let leaf = wots::signature_leaf(sig).expect(Errors::BAD_SIG_FORMAT);
        assert(leaf >= next_leaf, Errors::LEAF_USED);
        assert(leaf < pow2(h), Errors::LEAF_RANGE);
        leaf
    }

    /// Amounts above 2^128 - 1 are not supported.
    fn to_u128(value: u256) -> u128 {
        assert(value.high == 0, Errors::AMOUNT_TOO_LARGE);
        value.low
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
