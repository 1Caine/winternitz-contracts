//! Public interface and shared types of `QuantumVaultV2` (docs/SPEC-V2.md section 9).

use starknet::ContractAddress;

/// How a token is treated on withdrawal.
#[derive(Drop, Copy, Serde, PartialEq, Debug)]
pub enum TokenKind {
    /// STRK, ETH, USDC: the withdrawal fee only.
    Plain,
    /// An ERC-4626 share (xSTRK). Its value in the asset is read with
    /// `convert_to_assets` on the token itself, and the gain above what was
    /// deposited carries the yield fee.
    Yield4626,
}

#[derive(Drop, Copy, Serde, PartialEq, Debug)]
pub struct TokenConfig {
    pub token: ContractAddress,
    pub kind: TokenKind,
    pub vault_cap: u256,
    pub global_cap: u256,
    /// While set, only a vault with a mature tier 1 stake can receive this token.
    pub early_only: bool,
}

#[derive(Drop, Copy, Serde, PartialEq, Debug)]
pub struct TokenInfo {
    pub allowed: bool,
    pub kind: TokenKind,
    pub vault_cap: u256,
    pub global_cap: u256,
    /// Sum of all vault balances in this token. Fees are not part of it.
    pub total_deposited: u256,
    pub early_only: bool,
    /// Stored value of 1e18 shares in the asset. Zero for a plain token.
    pub rate: u256,
    /// Time the stored rate last changed.
    pub rate_at: u64,
    /// Fees taken in this token and not yet paid out.
    pub fees_accrued: u256,
}

#[derive(Drop, Copy, Serde, PartialEq, Debug)]
pub struct VaultInfo {
    pub exists: bool,
    pub pub_seed: felt252,
    pub root: felt252,
    pub h: u32,
    pub next_leaf: u32,
    pub nonce: u64,
    pub leaves_left: u32,
    pub withdrawals_left: u32,
}

/// Everything the owner can change about fees, as one set (spec section 5.5).
#[derive(Drop, Copy, Serde, PartialEq, Debug)]
pub struct FeeParams {
    /// Basis points of the withdrawn amount. At most 50.
    pub withdraw_fee_bps: u16,
    /// Basis points of the gain of a yield token. At most 2,000.
    pub yield_fee_bps: u16,
    /// Seconds a stake must be untouched before it counts. 1 to 30 days.
    pub min_stake_age: u64,
    /// Tier 1 (half fees) as parts per million of the $WOTS supply. 10 to 1,000.
    pub tier1_ppm: u32,
    /// Tier 2 (no fees) as parts per million of the $WOTS supply. 100 to 10,000.
    pub tier2_ppm: u32,
}

#[derive(Drop, Copy, Serde, PartialEq, Debug)]
pub struct WotsInfo {
    /// Zero until `set_wots_token` was called.
    pub token: ContractAddress,
    /// The supply the tier amounts are computed from.
    pub supply: u256,
    pub tier1_amount: u256,
    pub tier2_amount: u256,
    pub total_staked: u256,
}

#[derive(Drop, Copy, Serde, PartialEq, Debug)]
pub struct StakeInfo {
    pub amount: u256,
    /// Time of the last `stake` call on this position.
    pub since: u64,
    pub mature: bool,
    /// 0, 5,000 or 10,000.
    pub discount_bps: u16,
}

#[derive(Drop, Copy, Serde, PartialEq, Debug)]
pub struct WithdrawQuote {
    pub fee_withdraw: u256,
    pub fee_yield: u256,
    pub received: u256,
}

/// The one view of the v1 vault that v2 reads (spec section 3). The struct
/// has the layout of v1's `VaultInfo`.
#[starknet::interface]
pub trait IV1Vault<TState> {
    fn get_vault(self: @TState, vault_id: felt252) -> VaultInfo;
}

/// The rate view of an ERC-4626 share token.
#[starknet::interface]
pub trait IRateSource<TState> {
    fn convert_to_assets(self: @TState, shares: u256) -> u256;
}

#[starknet::interface]
pub trait IQuantumVaultV2<TState> {
    // ---- users, permissionless ----
    /// `vault_id = key_id(pub_seed, root, h)`. Reverts if it already exists
    /// here, and with 'V1_TREE' if the v1 vault has a vault under that id.
    fn open_vault(ref self: TState, pub_seed: felt252, root: felt252, h: u32) -> felt252;
    fn deposit(ref self: TState, vault_id: felt252, token: ContractAddress, amount: u256);
    /// `amount` leaves the vault balance, `amount - fees` reaches `recipient`.
    /// `staker` names the stake position whose discount applies. It is not
    /// signed: a wrong one only raises the fee, which `min_received` rejects.
    fn withdraw(
        ref self: TState,
        vault_id: felt252,
        token: ContractAddress,
        recipient: ContractAddress,
        amount: u256,
        min_received: u256,
        expiry: u64,
        staker: ContractAddress,
        sig: Span<felt252>,
    );
    fn rotate_root(
        ref self: TState,
        vault_id: felt252,
        new_pub_seed: felt252,
        new_root: felt252,
        new_h: u32,
        expiry: u64,
        sig: Span<felt252>,
    );
    fn stake(ref self: TState, vault_id: felt252, amount: u256);
    fn unstake(ref self: TState, vault_id: felt252, amount: u256);
    fn poke_rate(ref self: TState, token: ContractAddress);
    fn sweep_fees(ref self: TState, token: ContractAddress);
    fn sync_wots_supply(ref self: TState);

    // ---- owner ----
    //
    // None of these calls touches a vault balance, a key tree, a stake or a
    // withdrawal. What they can change about fees is bounded by constants.
    fn pause(ref self: TState);
    fn unpause(ref self: TState);
    fn set_caps(ref self: TState, token: ContractAddress, vault_cap: u256, global_cap: u256);
    fn open_to_public(ref self: TState, token: ContractAddress);
    fn schedule_fees(
        ref self: TState,
        withdraw_fee_bps: u16,
        yield_fee_bps: u16,
        min_stake_age: u64,
        tier1_ppm: u32,
        tier2_ppm: u32,
    );
    fn set_fee_wallets(ref self: TState, buyback: ContractAddress, treasury: ContractAddress);
    fn set_buyback_bps(ref self: TState, bps: u16);
    fn set_wots_token(ref self: TState, token: ContractAddress);

    // ---- ownership: two steps, as in v1 ----
    fn propose_owner(ref self: TState, new_owner: ContractAddress);
    fn accept_ownership(ref self: TState);

    // ---- views ----
    fn get_vault(self: @TState, vault_id: felt252) -> VaultInfo;
    fn balance_of(self: @TState, vault_id: felt252, token: ContractAddress) -> u256;
    /// Yield tokens: what the vault's shares were worth in the asset when deposited.
    fn basis_of(self: @TState, vault_id: felt252, token: ContractAddress) -> u256;
    fn get_token_info(self: @TState, token: ContractAddress) -> TokenInfo;
    fn get_tokens(self: @TState) -> Array<ContractAddress>;
    /// The fee set in force at this block's time.
    fn get_fees(self: @TState) -> FeeParams;
    /// The waiting fee set and the time it takes effect, or the set in force
    /// and 0 when nothing is waiting.
    fn get_pending_fees(self: @TState) -> (FeeParams, u64);
    /// Buyback wallet, treasury wallet, share of the buyback wallet in bps.
    fn get_fee_wallets(self: @TState) -> (ContractAddress, ContractAddress, u16);
    fn get_wots(self: @TState) -> WotsInfo;
    fn get_stake(self: @TState, vault_id: felt252, staker: ContractAddress) -> StakeInfo;
    /// What a withdrawal of `amount` would pay right now.
    fn quote_withdraw(
        self: @TState,
        vault_id: felt252,
        token: ContractAddress,
        amount: u256,
        staker: ContractAddress,
    ) -> WithdrawQuote;
    fn is_paused(self: @TState) -> bool;
    fn owner(self: @TState) -> ContractAddress;
    fn pending_owner(self: @TState) -> ContractAddress;
    fn is_low(self: @TState, vault_id: felt252) -> bool;
    fn v1_vault(self: @TState) -> ContractAddress;
    fn compute_vault_id(self: @TState, pub_seed: felt252, root: felt252, h: u32) -> felt252;
    fn get_withdraw_hash(
        self: @TState,
        vault_id: felt252,
        token: ContractAddress,
        recipient: ContractAddress,
        amount: u256,
        min_received: u256,
        nonce: u64,
        expiry: u64,
    ) -> felt252;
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
