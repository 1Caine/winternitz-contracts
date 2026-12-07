//! Public interfaces and shared types.

use starknet::ContractAddress;
use starknet::account::Call;

// ---------------------------------------------------------------------------
// QuantumVault
// ---------------------------------------------------------------------------

/// One allowlisted token with its deposit caps. Constructor input.
#[derive(Drop, Copy, Serde, PartialEq, Debug)]
pub struct TokenConfig {
    pub token: ContractAddress,
    /// Largest balance a single vault may hold in this token.
    pub vault_cap: u256,
    /// Largest sum over all vaults in this token.
    pub global_cap: u256,
}

/// Caps and the current total of one token.
#[derive(Drop, Copy, Serde, PartialEq, Debug)]
pub struct TokenInfo {
    pub allowed: bool,
    pub vault_cap: u256,
    pub global_cap: u256,
    pub total_deposited: u256,
}

/// State of one vault.
#[derive(Drop, Copy, Serde, PartialEq, Debug)]
pub struct VaultInfo {
    pub exists: bool,
    /// Current key tree commitment.
    pub pub_seed: felt252,
    pub root: felt252,
    pub h: u32,
    /// Smallest leaf index the contract still accepts.
    pub next_leaf: u32,
    /// Counter bound into every signed message. Bumped by withdraw and rotate.
    pub nonce: u64,
    /// `2^h - next_leaf`. Includes the last leaf, which only `rotate_root` accepts.
    pub leaves_left: u32,
    /// Leaves still usable by `withdraw`: `leaves_left - 1`, or 0.
    pub withdrawals_left: u32,
}

#[starknet::interface]
pub trait IQuantumVault<TState> {
    // ---- users, permissionless ----

    /// Opens a vault for the key tree `(pub_seed, root, h)`. Returns
    /// `vault_id = key_id(pub_seed, root, h)`. Reverts if it already exists.
    fn open_vault(ref self: TState, pub_seed: felt252, root: felt252, h: u32) -> felt252;

    /// Pulls `amount` of `token` from the caller into `vault_id`.
    fn deposit(ref self: TState, vault_id: felt252, token: ContractAddress, amount: u256);

    /// Sends `amount` of `token` from `vault_id` to `recipient`. `sig` is a
    /// signature of the vault's current tree over
    /// `get_withdraw_hash(vault_id, token, recipient, amount, nonce, expiry)`
    /// with the vault's current nonce. `expiry` is a unix time in seconds: the
    /// call reverts once the block timestamp is above it. `sig` must hold
    /// exactly `66 + h` felts. Anyone may submit it.
    fn withdraw(
        ref self: TState,
        vault_id: felt252,
        token: ContractAddress,
        recipient: ContractAddress,
        amount: u256,
        expiry: u64,
        sig: Span<felt252>,
    );

    /// Replaces the vault's key tree. `sig` is a signature of the current tree
    /// over `get_rotate_hash(vault_id, new_pub_seed, new_root, new_h, nonce,
    /// expiry)`, with the same `expiry` rule and signature length as
    /// `withdraw`. This is the only call that accepts the last leaf. Anyone
    /// may submit it.
    fn rotate_root(
        ref self: TState,
        vault_id: felt252,
        new_pub_seed: felt252,
        new_root: felt252,
        new_h: u32,
        expiry: u64,
        sig: Span<felt252>,
    );

    // ---- owner: deposit side only ----
    //
    // These three calls are everything the owner can do with the vault. None
    // of them touches a balance, a key tree or a withdrawal.

    /// Blocks `open_vault` and `deposit`. Never blocks `withdraw` or `rotate_root`.
    fn pause(ref self: TState);
    fn unpause(ref self: TState);
    /// Sets the caps of an allowlisted token. Applies to future deposits only.
    fn set_caps(ref self: TState, token: ContractAddress, vault_cap: u256, global_cap: u256);

    // ---- ownership: two steps ----
    //
    // The owner names a successor, the successor accepts. There is no one-step
    // hand over and no renounce. A new owner has the three calls above and
    // nothing more.

    /// Owner only. Names the address that may take over, replacing any earlier
    /// proposal. The zero address clears the proposal. Changes no power by itself.
    fn propose_owner(ref self: TState, new_owner: ContractAddress);
    /// Only the proposed address. Makes the caller the owner and clears the
    /// proposal.
    fn accept_ownership(ref self: TState);

    // ---- views ----

    fn get_vault(self: @TState, vault_id: felt252) -> VaultInfo;
    fn balance_of(self: @TState, vault_id: felt252, token: ContractAddress) -> u256;
    fn get_token_info(self: @TState, token: ContractAddress) -> TokenInfo;
    fn get_tokens(self: @TState) -> Array<ContractAddress>;
    fn is_paused(self: @TState) -> bool;
    /// The address set in the constructor, or the last one that accepted ownership.
    fn owner(self: @TState) -> ContractAddress;
    /// The proposed successor, zero when there is none.
    fn pending_owner(self: @TState) -> ContractAddress;
    /// True when at least 90% of the vault's leaves are used.
    fn is_low(self: @TState, vault_id: felt252) -> bool;
    /// `key_id(pub_seed, root, h)`: the id a new vault for this tree would get.
    fn compute_vault_id(self: @TState, pub_seed: felt252, root: felt252, h: u32) -> felt252;
    /// The exact message hash `withdraw` checks, for this chain and this contract.
    fn get_withdraw_hash(
        self: @TState,
        vault_id: felt252,
        token: ContractAddress,
        recipient: ContractAddress,
        amount: u256,
        nonce: u64,
        expiry: u64,
    ) -> felt252;
    /// The exact message hash `rotate_root` checks, for this chain and this contract.
    fn get_rotate_hash(
        self: @TState,
        vault_id: felt252,
        new_pub_seed: felt252,
        new_root: felt252,
        new_h: u32,
        nonce: u64,
        expiry: u64,
    ) -> felt252;
}

// ---------------------------------------------------------------------------
// WinternitzAccount
// ---------------------------------------------------------------------------

/// Which keys a transaction must be signed with.
/// Serialized as the variant index: EcOnly = 0, Dual = 1, PqOnly = 2.
#[derive(Drop, Copy, Serde, PartialEq, Debug)]
pub enum Mode {
    /// Stark curve ECDSA only. Signature `[r, s]`. Meant for migration.
    EcOnly,
    /// ECDSA and WOTS, both required. Signature `[r, s, leaf, sig[65], path[h]]`.
    Dual,
    /// WOTS only. Signature `[leaf, sig[65], path[h]]`.
    PqOnly,
}

/// The account's hash-based key.
#[derive(Drop, Copy, Serde, PartialEq, Debug)]
pub struct PqKeyInfo {
    pub pub_seed: felt252,
    pub root: felt252,
    pub h: u32,
    pub next_leaf: u32,
    /// `2^h - next_leaf`. Includes the last leaf, which only signs a rotation.
    pub leaves_left: u32,
}

/// A recovery proposed by the guardian. `ready_at == 0` means none is pending.
#[derive(Drop, Copy, Serde, PartialEq, Debug)]
pub struct Recovery {
    pub new_ec_public_key: felt252,
    pub new_pq_pub_seed: felt252,
    pub new_pq_root: felt252,
    pub new_pq_h: u32,
    /// Block timestamp from which `execute_recovery` is accepted.
    pub ready_at: u64,
}

#[starknet::interface]
pub trait IWinternitzAccount<TState> {
    // ---- SRC6 and protocol entry points ----

    fn __execute__(ref self: TState, calls: Array<Call>) -> Array<Span<felt252>>;
    fn __validate__(ref self: TState, calls: Array<Call>) -> felt252;
    /// Returns 'VALID' or 0. Checks the signature layout of the current mode
    /// over `hash` (EC part) and over the off-chain message hash of spec
    /// section 9 (PQ part). Does not consume a leaf.
    fn is_valid_signature(self: @TState, hash: felt252, signature: Array<felt252>) -> felt252;
    fn __validate_declare__(ref self: TState, class_hash: felt252) -> felt252;
    fn __validate_deploy__(
        ref self: TState,
        class_hash: felt252,
        contract_address_salt: felt252,
        ec_public_key: felt252,
        pq_pub_seed: felt252,
        pq_root: felt252,
        pq_h: u32,
        mode: Mode,
    ) -> felt252;
    /// SRC5.
    fn supports_interface(self: @TState, interface_id: felt252) -> bool;

    // ---- key management: only callable by the account itself ----

    fn rotate_pq_root(ref self: TState, new_pub_seed: felt252, new_root: felt252, new_h: u32);
    fn set_mode(ref self: TState, mode: Mode);
    fn set_ec_public_key(ref self: TState, new_public_key: felt252);
    /// Sets or clears (zero address) the guardian. Drops any pending recovery.
    fn set_guardian(ref self: TState, guardian: ContractAddress);
    fn cancel_recovery(ref self: TState);

    // ---- guardian ----

    /// Starts the recovery timelock. Only the guardian.
    fn propose_recovery(
        ref self: TState,
        new_ec_public_key: felt252,
        new_pq_pub_seed: felt252,
        new_pq_root: felt252,
        new_pq_h: u32,
    );
    /// Applies the pending recovery after the timelock. Only the guardian.
    fn execute_recovery(ref self: TState);

    // ---- views ----

    fn get_mode(self: @TState) -> Mode;
    fn get_ec_public_key(self: @TState) -> felt252;
    fn get_pq_key(self: @TState) -> PqKeyInfo;
    /// True when at least 90% of the leaves of the PQ tree are used.
    fn is_low(self: @TState) -> bool;
    fn get_guardian(self: @TState) -> ContractAddress;
    fn get_pending_recovery(self: @TState) -> Recovery;
    /// Timelock length in seconds.
    fn get_recovery_delay(self: @TState) -> u64;
    /// The PQ message for a transaction hash (spec section 9, account tx).
    fn get_tx_message_hash(self: @TState, tx_hash: felt252) -> felt252;
    /// The PQ message for an off-chain hash (spec section 9, account off-chain message).
    fn get_offchain_message_hash(self: @TState, message_hash: felt252) -> felt252;
}
