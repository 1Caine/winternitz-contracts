//! QuantumVaultV2: token custody where the only authority over funds is a
//! hash-based (WOTS+ / XMSS-style) key tree, with capped fees and a stake
//! that lowers them. The behaviour is fixed by docs/SPEC-V2.md.
//!
//! Security properties:
//! - There is no entry point through which the owner, or anyone without a
//!   valid tree signature, can move, freeze or redirect vault funds. The
//!   owner can pause the deposit side, change caps, open a token to the
//!   public, change fees inside hard limits, name the two fee wallets and
//!   their split, name the $WOTS token once, and name a successor. The most
//!   it can ever take is the capped fee, and only when a user withdraws.
//! - Fees have hard caps that are constants of this class (`MAX_WITHDRAW_FEE_BPS`,
//!   `MAX_YIELD_FEE_BPS`). A fee set that is less favourable to users in any
//!   value takes effect `FEE_NOTICE` seconds after the owner's call, never
//!   earlier. The signed withdrawal carries `min_received`, so whatever
//!   happens between signing and inclusion, the recipient never gets less
//!   than the signer agreed to.
//! - `pause` blocks `open_vault`, `deposit` and `stake` only. `withdraw`,
//!   `rotate_root` and `unstake` have no pause check at all.
//! - `withdraw` calls no contract other than the token being withdrawn
//!   (`balance_of` and `transfer`). It reads no rate, no price, no fee wallet,
//!   not the $WOTS token and not the v1 vault. Every number it needs is in
//!   this contract's own storage, and none of its arithmetic can overflow.
//! - Fees are never pushed to anyone during a withdrawal. They accrue in a
//!   ledger (`fees_accrued`) and leave through `sweep_fees`, which can move
//!   nothing but that ledger.
//! - Not upgradeable: no class replacement, no library call, no deploy.
//! - Every function that moves a token or changes a key tree is guarded
//!   against reentrancy and follows checks, effects, interactions.
//! - Every token call is checked twice: its boolean result must be true, and
//!   the contract's own token balance must have moved by exactly the amount
//!   that was booked.
//! - Every signed message is bound to the chain id, this contract address, the
//!   vault id, the vault nonce and an expiry time, under tags that the v1
//!   vault does not use (docs/SPEC-V2.md section 8).
//!
//! The one-time rule is the one of v1 (docs/SPEC.md section 7): a signature
//! is accepted only if `leaf >= next_leaf`, the last leaf only rotates, and a
//! public seed is accepted once per vault.
//!
//! v1 and v2 must never share a key tree (docs/SPEC-V2.md section 3). On
//! chain, `open_vault` refuses a tree under whose id the v1 vault has a
//! vault, and `rotate_root` refuses a tree under whose id the v1 vault has a
//! vault that has already accepted a signature.

#[starknet::contract]
pub mod QuantumVaultV2 {
    use core::num::traits::Zero;
    use openzeppelin_interfaces::token::erc20::{IERC20Dispatcher, IERC20DispatcherTrait};
    use openzeppelin_security::reentrancyguard::ReentrancyGuardComponent;
    use starknet::storage::{
        Map, MutableVecTrait, StoragePathEntry, StoragePointerReadAccess,
        StoragePointerWriteAccess, Vec, VecTrait,
    };
    use starknet::storage_access::StorePacking;
    use starknet::{ContractAddress, get_caller_address, get_contract_address, get_execution_info};
    use winternitz::wots;
    use crate::hashes;
    use crate::interfaces::{
        FeeParams, IQuantumVaultV2, IRateSourceDispatcher, IRateSourceDispatcherTrait,
        IV1VaultDispatcher, IV1VaultDispatcherTrait, StakeInfo, TokenConfig, TokenInfo, TokenKind,
        VaultInfo, WithdrawQuote, WotsInfo,
    };

    component!(path: ReentrancyGuardComponent, storage: reentrancy, event: ReentrancyEvent);
    impl ReentrancyInternal = ReentrancyGuardComponent::InternalImpl<ContractState>;

    // ---- constants of the class. No call can change them. ----

    /// Basis points and parts per million.
    const BPS: u256 = 10_000;
    const PPM: u256 = 1_000_000;
    /// One share of a yield token, the unit its rate is quoted for.
    const ONE: u256 = 1_000_000_000_000_000_000;
    const DAY: u64 = 86_400;
    const MAX_U128: u128 = 0xffffffffffffffffffffffffffffffff;

    /// Hard caps (spec section 5).
    pub const MAX_WITHDRAW_FEE_BPS: u16 = 50;
    pub const MAX_YIELD_FEE_BPS: u16 = 2_000;
    /// Values at deployment.
    pub const START_WITHDRAW_FEE_BPS: u16 = 25;
    pub const START_YIELD_FEE_BPS: u16 = 1_000;
    pub const START_MIN_STAKE_AGE: u64 = 7 * DAY;
    pub const START_TIER1_PPM: u32 = 100;
    pub const START_TIER2_PPM: u32 = 1_000;
    pub const START_BUYBACK_BPS: u16 = 3_000;
    /// Limits of what the owner can schedule (spec section 5.5).
    pub const MIN_STAKE_AGE: u64 = DAY;
    pub const MAX_STAKE_AGE: u64 = 30 * DAY;
    pub const MIN_TIER1_PPM: u32 = 10;
    pub const MAX_TIER1_PPM: u32 = 1_000;
    pub const MIN_TIER2_PPM: u32 = 100;
    pub const MAX_TIER2_PPM: u32 = 10_000;
    /// Buybacks never get less than this share of the fees.
    pub const MIN_BUYBACK_BPS: u16 = 3_000;
    /// A less favourable fee set waits this long.
    pub const FEE_NOTICE: u64 = 7 * DAY;
    /// The stored rate of a yield token may rise by this much per day.
    pub const RATE_GROWTH_BPS_PER_DAY: u256 = 10;
    /// Discounts of the two tiers, in basis points of the fee.
    pub const TIER1_DISCOUNT_BPS: u16 = 5_000;
    pub const TIER2_DISCOUNT_BPS: u16 = 10_000;

    pub mod Errors {
        pub const NOT_OWNER: felt252 = 'Vault: caller is not owner';
        pub const ZERO_OWNER: felt252 = 'Vault: owner is zero';
        pub const NOT_PENDING_OWNER: felt252 = 'Vault: caller is not pending';
        pub const ZERO_V1: felt252 = 'Vault: v1 vault is zero';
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
        // ---- new in v2 ----
        /// The tree belongs to the v1 vault (spec section 3).
        pub const V1_TREE: felt252 = 'V1_TREE';
        /// The recipient would get less than the signed minimum (spec section 5.4).
        pub const MIN_RECEIVED: felt252 = 'MIN_RECEIVED';
        pub const NOT_YIELD_TOKEN: felt252 = 'Vault: not a yield token';
        pub const ZERO_RATE: felt252 = 'Vault: rate is zero';
        pub const RATE_TOO_LARGE: felt252 = 'Vault: rate above 2^128';
        pub const EARLY_ONLY: felt252 = 'Vault: early access only';
        pub const ALREADY_PUBLIC: felt252 = 'Vault: already public';
        pub const FEE_ABOVE_CAP: felt252 = 'Vault: fee above cap';
        pub const BAD_STAKE_AGE: felt252 = 'Vault: stake age out of range';
        pub const BAD_TIER: felt252 = 'Vault: tier out of range';
        pub const BAD_WALLET: felt252 = 'Vault: bad fee wallet';
        pub const NO_WALLETS: felt252 = 'Vault: fee wallets not set';
        pub const BAD_BUYBACK_BPS: felt252 = 'Vault: buyback share off range';
        pub const NOTHING_TO_SWEEP: felt252 = 'Vault: nothing to sweep';
        pub const WOTS_SET: felt252 = 'Vault: wots token already set';
        pub const WOTS_NOT_SET: felt252 = 'Vault: wots token not set';
        pub const WOTS_IS_VAULT_TOKEN: felt252 = 'Vault: wots is a vault token';
        pub const BAD_WOTS_SUPPLY: felt252 = 'Vault: bad wots supply';
        pub const STAKE_TOO_LOW: felt252 = 'Vault: stake too low';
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
    const SHIFT_16: felt252 = 0x10000;
    const SHIFT_32: felt252 = 0x100000000;
    const SHIFT_40: felt252 = 0x10000000000;
    const SHIFT_96: felt252 = 0x1000000000000000000000000;
    const SHIFT_128: felt252 = 0x100000000000000000000000000000000;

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

    /// An amount and a time in one storage slot: `amount` in the low 128 bits,
    /// `at` above. Used for a stake position (amount, time of the last stake)
    /// and for the stored rate of a yield token (rate, time of its last change).
    #[derive(Drop, Copy)]
    struct Stamped {
        amount: u128,
        at: u64,
    }

    impl StampedPacking of StorePacking<Stamped, felt252> {
        fn pack(value: Stamped) -> felt252 {
            value.amount.into() + value.at.into() * SHIFT_128
        }

        fn unpack(value: felt252) -> Stamped {
            let value: u256 = value.into();
            Stamped { amount: value.low, at: value.high.try_into().unwrap() }
        }
    }

    /// A fee set in one storage slot: `withdraw_fee_bps` (16 bits),
    /// `yield_fee_bps` (16), `min_stake_age` (64), `tier1_ppm` (32) in the
    /// low 128 bits, `tier2_ppm` above.
    impl FeeParamsPacking of StorePacking<FeeParams, felt252> {
        fn pack(value: FeeParams) -> felt252 {
            value.withdraw_fee_bps.into()
                + value.yield_fee_bps.into() * SHIFT_16
                + value.min_stake_age.into() * SHIFT_32
                + value.tier1_ppm.into() * SHIFT_96
                + value.tier2_ppm.into() * SHIFT_128
        }

        fn unpack(value: felt252) -> FeeParams {
            let value: u256 = value.into();
            let (rest, withdraw_fee_bps) = DivRem::div_rem(value.low, 0x10000);
            let (rest, yield_fee_bps) = DivRem::div_rem(rest, 0x10000);
            let (tier1_ppm, min_stake_age) = DivRem::div_rem(rest, 0x10000000000000000);
            FeeParams {
                withdraw_fee_bps: withdraw_fee_bps.try_into().unwrap(),
                yield_fee_bps: yield_fee_bps.try_into().unwrap(),
                min_stake_age: min_stake_age.try_into().unwrap(),
                tier1_ppm: tier1_ppm.try_into().unwrap(),
                tier2_ppm: value.high.try_into().unwrap(),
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
        /// The v1 vault, fixed at construction. Read by `open_vault` and
        /// `rotate_root` only.
        v1: ContractAddress,
        /// Allowlist, fixed at construction.
        tokens: Vec<ContractAddress>,
        token_allowed: Map<ContractAddress, bool>,
        /// True for an ERC-4626 share token. Fixed at construction.
        token_is_yield: Map<ContractAddress, bool>,
        /// Early access flag. Set at construction, cleared by `open_to_public`.
        token_early_only: Map<ContractAddress, bool>,
        // Amounts are kept as u128 (one storage slot instead of two). The
        // public interface stays u256 and rejects anything above 2^128 - 1.
        vault_cap: Map<ContractAddress, u128>,
        global_cap: Map<ContractAddress, u128>,
        /// Sum of all vault balances per token. Fees are not part of it.
        total_deposited: Map<ContractAddress, u128>,
        /// Fees taken per token and not yet paid out.
        fees_accrued: Map<ContractAddress, u128>,
        /// Yield tokens: the stored value of `ONE` share in the asset, and the
        /// time it last changed. Withdrawals use this and never the live rate.
        rates: Map<ContractAddress, Stamped>,
        /// vault_id -> current tree.
        vault_pub_seed: Map<felt252, felt252>,
        vault_root: Map<felt252, felt252>,
        /// vault_id -> packed (h, next_leaf, nonce). `h == 0` means no vault.
        vault_meta: Map<felt252, VaultMeta>,
        /// (vault_id, pub_seed) -> this vault has used a tree with this public seed.
        used_seeds: Map<(felt252, felt252), bool>,
        /// (vault_id, token) -> balance.
        balances: Map<(felt252, ContractAddress), u128>,
        /// (vault_id, yield token) -> cost basis: what the balance was worth
        /// in the asset when it was deposited.
        basis: Map<(felt252, ContractAddress), u128>,
        /// The fee set that was last put in force.
        fees: FeeParams,
        /// The waiting fee set and the time it takes effect. `0` means none.
        /// Once the time has come this set IS the one in force (`fees_in_force`),
        /// with no further call.
        pending_fees: FeeParams,
        pending_fees_at: u64,
        buyback_wallet: ContractAddress,
        treasury_wallet: ContractAddress,
        buyback_bps: u16,
        /// The $WOTS token, zero until `set_wots_token`.
        wots_token: ContractAddress,
        /// The supply the tier amounts are a share of. Kept as u128 so that
        /// the tier arithmetic in the withdraw path cannot overflow.
        wots_supply: u128,
        total_staked: u128,
        /// (vault_id, staker) -> (amount, time of the last `stake`).
        stakes: Map<(felt252, ContractAddress), Stamped>,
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
        Staked: Staked,
        Unstaked: Unstaked,
        RatePoked: RatePoked,
        FeesScheduled: FeesScheduled,
        FeesSwept: FeesSwept,
        FeeWalletsSet: FeeWalletsSet,
        BuybackShareSet: BuybackShareSet,
        WotsTokenSet: WotsTokenSet,
        WotsSupplySynced: WotsSupplySynced,
        OpenedToPublic: OpenedToPublic,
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
        /// What left the vault balance.
        pub amount: u256,
        /// Leaf that signed.
        pub leaf: u32,
        /// Nonce that was signed. The vault nonce is now `nonce + 1`.
        pub nonce: u64,
        /// Expiry time that was signed.
        pub expiry: u64,
        /// Account that submitted the transaction.
        pub relayer: ContractAddress,
        /// What the recipient got: `amount - fee_withdraw - fee_yield`.
        pub received: u256,
        pub fee_withdraw: u256,
        pub fee_yield: u256,
        /// The stake position that was named, and the discount it gave.
        pub staker: ContractAddress,
        pub discount_bps: u16,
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

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct Staked {
        #[key]
        pub vault_id: felt252,
        #[key]
        pub staker: ContractAddress,
        pub amount: u256,
        /// The position after this stake.
        pub total: u256,
        /// The position counts from this time.
        pub since: u64,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct Unstaked {
        #[key]
        pub vault_id: felt252,
        #[key]
        pub staker: ContractAddress,
        pub amount: u256,
        /// The position after this call.
        pub total: u256,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct RatePoked {
        #[key]
        pub token: ContractAddress,
        /// The rate now stored.
        pub rate: u256,
        /// What the token reported.
        pub live: u256,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct FeesScheduled {
        pub fees: FeeParams,
        /// The time the set takes effect: the time of the call when it is not
        /// less favourable than the set in force, `FEE_NOTICE` later otherwise.
        pub effective_at: u64,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct FeesSwept {
        #[key]
        pub token: ContractAddress,
        pub to_buyback: u256,
        pub to_treasury: u256,
        pub by: ContractAddress,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct FeeWalletsSet {
        pub buyback: ContractAddress,
        pub treasury: ContractAddress,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct BuybackShareSet {
        pub bps: u16,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct WotsTokenSet {
        pub token: ContractAddress,
        pub supply: u256,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct WotsSupplySynced {
        pub supply: u256,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct OpenedToPublic {
        #[key]
        pub token: ContractAddress,
    }

    /// `owner` has the calls listed at the top of this file and nothing more.
    /// `v1_vault` is the deployed v1 vault whose trees v2 refuses. `tokens` is
    /// the allowlist with its kinds and initial caps. Neither can change later.
    #[constructor]
    fn constructor(
        ref self: ContractState,
        owner: ContractAddress,
        v1_vault: ContractAddress,
        tokens: Array<TokenConfig>,
    ) {
        assert(owner.is_non_zero(), Errors::ZERO_OWNER);
        assert(v1_vault.is_non_zero(), Errors::ZERO_V1);
        assert(tokens.len() != 0, Errors::NO_TOKENS);
        self.owner.write(owner);
        // The v1 vault must answer its view now. A wrong address then fails
        // the deployment and not the first `open_vault`.
        IV1VaultDispatcher { contract_address: v1_vault }.get_vault(0);
        self.v1.write(v1_vault);
        let fees = FeeParams {
            withdraw_fee_bps: START_WITHDRAW_FEE_BPS,
            yield_fee_bps: START_YIELD_FEE_BPS,
            min_stake_age: START_MIN_STAKE_AGE,
            tier1_ppm: START_TIER1_PPM,
            tier2_ppm: START_TIER2_PPM,
        };
        self.fees.write(fees);
        self.buyback_bps.write(START_BUYBACK_BPS);
        let now = get_execution_info().unbox().block_info.unbox().block_timestamp;
        self.emit(FeesScheduled { fees, effective_at: now });
        self.emit(BuybackShareSet { bps: START_BUYBACK_BPS });
        for config in tokens {
            assert(config.token.is_non_zero(), Errors::ZERO_TOKEN);
            assert(!self.token_allowed.entry(config.token).read(), Errors::DUPLICATE_TOKEN);
            self.token_allowed.entry(config.token).write(true);
            self.tokens.push(config.token);
            self.vault_cap.entry(config.token).write(to_u128(config.vault_cap));
            self.global_cap.entry(config.token).write(to_u128(config.global_cap));
            self.token_early_only.entry(config.token).write(config.early_only);
            self
                .emit(
                    CapChanged {
                        token: config.token,
                        vault_cap: config.vault_cap,
                        global_cap: config.global_cap,
                    },
                );
            if config.kind == TokenKind::Yield4626 {
                self.token_is_yield.entry(config.token).write(true);
                // The first stored rate is the live one, as it is. Every later
                // rise is limited by `RATE_GROWTH_BPS_PER_DAY`.
                let live = IRateSourceDispatcher { contract_address: config.token }
                    .convert_to_assets(ONE);
                assert(live != 0, Errors::ZERO_RATE);
                assert(live.high == 0, Errors::RATE_TOO_LARGE);
                self.rates.entry(config.token).write(Stamped { amount: live.low, at: now });
                self.emit(RatePoked { token: config.token, rate: live, live });
            }
        }
    }

    #[abi(embed_v0)]
    impl QuantumVaultV2Impl of IQuantumVaultV2<ContractState> {
        fn open_vault(ref self: ContractState, pub_seed: felt252, root: felt252, h: u32) -> felt252 {
            assert(!self.paused.read(), Errors::PAUSED);
            assert(wots::valid_height(h), Errors::BAD_HEIGHT);
            assert(root != 0, Errors::ZERO_ROOT);
            let vault_id = wots::key_id(pub_seed, root, h);
            assert(self.vault_meta.entry(vault_id).read().h == 0, Errors::VAULT_EXISTS);
            // v1 gives a tree the same id. If v1 has a vault under it, this is
            // a v1 tree, and a key that signs for both contracts is broken.
            let v1 = IV1VaultDispatcher { contract_address: self.v1.read() };
            assert(!v1.get_vault(vault_id).exists, Errors::V1_TREE);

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
            let info = get_execution_info().unbox();
            let now = info.block_info.unbox().block_timestamp;
            let from = info.caller_address;
            let this = info.contract_address;
            if self.token_early_only.entry(token).read() {
                // Early access: the depositor itself must hold a mature stake
                // on this vault that reaches tier 1.
                let discount = self.discount_of(vault_id, from, self.fees_in_force(now), now);
                assert(discount >= TIER1_DISCOUNT_BPS, Errors::EARLY_ONLY);
            }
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

            // A yield token is booked with what it is worth in its asset right
            // now. This is the only place besides `poke_rate` that reads the
            // live rate. If the token's rate call fails, the deposit fails. A
            // withdrawal never comes here.
            let mut new_basis: u128 = 0;
            let is_yield = self.token_is_yield.entry(token).read();
            if is_yield {
                let live = IRateSourceDispatcher { contract_address: token }.convert_to_assets(ONE);
                // A token that reports no value at all is broken. Nothing new
                // is taken in until it reports one again.
                assert(live != 0, Errors::ZERO_RATE);
                assert(live.high == 0, Errors::RATE_TOO_LARGE);
                // Booked at the live rate and rounded up, so the basis is never
                // below the value put in. `amount` and `live` are below 2^128.
                let value = ceil_div(amount * live, ONE);
                let basis: u256 = self.basis.entry((vault_id, token)).read().into();
                new_basis = to_u128(basis + value);
                self.refresh_rate(token, live, now);
            }

            // effects. Both sums are at most a cap, so they fit a u128.
            self.balances.entry((vault_id, token)).write(to_u128(balance));
            self.total_deposited.entry(token).write(to_u128(total));
            if is_yield {
                self.basis.entry((vault_id, token)).write(new_basis);
            }
            self.emit(Deposited { vault_id, token, from, amount, balance });

            // interaction. The token must report success and the contract's own
            // token balance must have grown by exactly `amount`. The reads
            // around the transfer are views on the token and write nothing here.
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
            min_received: u256,
            expiry: u64,
            staker: ContractAddress,
            sig: Span<felt252>,
        ) {
            self.reentrancy.start();
            // checks. There is deliberately no pause check here, and nothing
            // below reads another contract until the token transfer at the end.
            let meta = self.vault_meta.entry(vault_id).read();
            assert(meta.h != 0, Errors::NO_VAULT);
            assert(self.token_allowed.entry(token).read(), Errors::TOKEN_NOT_ALLOWED);
            assert(amount != 0, Errors::ZERO_AMOUNT);
            let info = get_execution_info().unbox();
            let this = info.contract_address;
            assert(recipient.is_non_zero() && recipient != this, Errors::BAD_RECIPIENT);
            let now = info.block_info.unbox().block_timestamp;
            assert(now <= expiry, Errors::EXPIRED);
            let balance = self.balances.entry((vault_id, token)).read();
            assert(amount <= balance.into(), Errors::INSUFFICIENT);
            let amount_u128 = amount.low;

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
                min_received,
                meta.nonce,
                expiry,
            );
            let pub_seed = self.vault_pub_seed.entry(vault_id).read();
            let root = self.vault_root.entry(vault_id).read();
            assert(wots::verify(pub_seed, root, h, msg, sig), Errors::BAD_SIG);

            // Fees, from this contract's storage alone.
            let split = self.split(vault_id, token, amount_u128, balance, staker, now);
            let mut fee = split.fee_withdraw + split.fee_yield;
            let mut fee_withdraw = split.fee_withdraw;
            let mut fee_yield = split.fee_yield;
            // The fee ledger is a u128. If it could not take this fee, the fee
            // is waived instead of the withdrawal failing.
            let accrued = self.fees_accrued.entry(token).read();
            if fee > MAX_U128 - accrued {
                fee = 0;
                fee_withdraw = 0;
                fee_yield = 0;
            }
            let received = amount_u128 - fee;
            assert(received.into() >= min_received, Errors::MIN_RECEIVED);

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
            if split.is_yield {
                self.basis.entry((vault_id, token)).write(split.basis - split.basis_out);
            }
            if fee != 0 {
                self.fees_accrued.entry(token).write(accrued + fee);
            }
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
                        received: received.into(),
                        fee_withdraw: fee_withdraw.into(),
                        fee_yield: fee_yield.into(),
                        staker,
                        discount_bps: split.discount_bps,
                    },
                );
            if low(next_leaf, h) {
                self.emit(KeyTreeLow { vault_id, next_leaf, leaves_left: pow2(h) - next_leaf });
            }

            // interaction. The token must report success and the contract's
            // own token balance must have dropped by exactly `received`, so a
            // token can never take more out of the contract than was booked.
            // The fee stays here, in the ledger.
            let erc20 = IERC20Dispatcher { contract_address: token };
            let held_before = erc20.balance_of(this);
            let ok = erc20.transfer(recipient, received.into());
            assert(ok, Errors::TRANSFER_FAILED);
            assert(
                erc20.balance_of(this) + received.into() == held_before, Errors::BALANCE_MISMATCH,
            );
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
            // A public seed is accepted once per vault.
            assert(!self.used_seeds.entry((vault_id, new_pub_seed)).read(), Errors::TREE_REUSED);
            // The new tree must not be a tree the v1 vault has taken a
            // signature from. Only a signed v1 vault counts here, not a merely
            // opened one: anyone can open any tree in v1 from its public values,
            // and if that alone stopped a rotation, a stranger who saw the
            // rotation coming could block it after its one-time key was spent
            // on it. A v1 nonce above zero can only be reached by the holder
            // of the tree's keys.
            let v1 = IV1VaultDispatcher { contract_address: self.v1.read() };
            let theirs = v1.get_vault(wots::key_id(new_pub_seed, new_root, new_h));
            assert(!(theirs.exists && theirs.nonce != 0), Errors::V1_TREE);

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

        fn stake(ref self: ContractState, vault_id: felt252, amount: u256) {
            self.reentrancy.start();
            // checks
            assert(!self.paused.read(), Errors::PAUSED);
            let token = self.wots_token.read();
            assert(token.is_non_zero(), Errors::WOTS_NOT_SET);
            assert(self.vault_meta.entry(vault_id).read().h != 0, Errors::NO_VAULT);
            assert(amount != 0, Errors::ZERO_AMOUNT);
            let info = get_execution_info().unbox();
            let now = info.block_info.unbox().block_timestamp;
            let staker = info.caller_address;
            let this = info.contract_address;
            let position = self.stakes.entry((vault_id, staker)).read();
            // u256 sums, then `to_u128`: an amount too large fails here cleanly.
            let total = to_u128(position.amount.into() + amount);
            let staked = to_u128(self.total_staked.read().into() + amount);

            // effects. Any stake restarts the position's clock, so tokens that
            // arrived a moment ago never count as old. Only the staker itself
            // can do that to its position: the key holds the caller.
            self.stakes.entry((vault_id, staker)).write(Stamped { amount: total, at: now });
            self.total_staked.write(staked);
            self.emit(Staked { vault_id, staker, amount, total: total.into(), since: now });

            // interaction, with the same two checks as a deposit.
            let erc20 = IERC20Dispatcher { contract_address: token };
            let held_before = erc20.balance_of(this);
            let ok = erc20.transfer_from(staker, this, amount);
            assert(ok, Errors::TRANSFER_FAILED);
            assert(erc20.balance_of(this) == held_before + amount, Errors::BALANCE_MISMATCH);
            self.reentrancy.end();
        }

        fn unstake(ref self: ContractState, vault_id: felt252, amount: u256) {
            self.reentrancy.start();
            // checks. There is deliberately no pause check here.
            assert(amount != 0, Errors::ZERO_AMOUNT);
            let staker = get_caller_address();
            let position = self.stakes.entry((vault_id, staker)).read();
            assert(amount <= position.amount.into(), Errors::STAKE_TOO_LOW);
            let amount_u128 = amount.low;
            let total = position.amount - amount_u128;

            // effects. The clock of what stays is not touched.
            self.stakes.entry((vault_id, staker)).write(Stamped { amount: total, at: position.at });
            self.total_staked.write(self.total_staked.read() - amount_u128);
            self.emit(Unstaked { vault_id, staker, amount, total: total.into() });

            // interaction. A position can only exist once the token is set.
            let this = get_contract_address();
            let erc20 = IERC20Dispatcher { contract_address: self.wots_token.read() };
            let held_before = erc20.balance_of(this);
            let ok = erc20.transfer(staker, amount);
            assert(ok, Errors::TRANSFER_FAILED);
            assert(erc20.balance_of(this) + amount == held_before, Errors::BALANCE_MISMATCH);
            self.reentrancy.end();
        }

        fn poke_rate(ref self: ContractState, token: ContractAddress) {
            self.reentrancy.start();
            assert(self.token_is_yield.entry(token).read(), Errors::NOT_YIELD_TOKEN);
            let live = IRateSourceDispatcher { contract_address: token }.convert_to_assets(ONE);
            // A reading of zero is refused and the stored rate stays. A rate
            // can only rise by a share of itself, so a stored zero could never
            // recover, and one bad reading would end the yield fee for good.
            assert(live != 0, Errors::ZERO_RATE);
            let now = get_execution_info().unbox().block_info.unbox().block_timestamp;
            self.refresh_rate(token, live, now);
            self.reentrancy.end();
        }

        fn sweep_fees(ref self: ContractState, token: ContractAddress) {
            self.reentrancy.start();
            // checks
            assert(self.token_allowed.entry(token).read(), Errors::TOKEN_NOT_ALLOWED);
            let buyback = self.buyback_wallet.read();
            let treasury = self.treasury_wallet.read();
            assert(buyback.is_non_zero() && treasury.is_non_zero(), Errors::NO_WALLETS);
            let amount = self.fees_accrued.entry(token).read();
            assert(amount != 0, Errors::NOTHING_TO_SWEEP);
            let total: u256 = amount.into();
            // Rounded down for the buyback wallet, the rest to the treasury.
            let to_buyback = total * self.buyback_bps.read().into() / BPS;
            let to_treasury = total - to_buyback;

            // effects. The ledger of this token is all this call can move.
            self.fees_accrued.entry(token).write(0);
            self.emit(FeesSwept { token, to_buyback, to_treasury, by: get_caller_address() });

            // interaction
            let this = get_contract_address();
            let erc20 = IERC20Dispatcher { contract_address: token };
            let held_before = erc20.balance_of(this);
            if to_buyback != 0 {
                assert(erc20.transfer(buyback, to_buyback), Errors::TRANSFER_FAILED);
            }
            if to_treasury != 0 {
                assert(erc20.transfer(treasury, to_treasury), Errors::TRANSFER_FAILED);
            }
            assert(erc20.balance_of(this) + total == held_before, Errors::BALANCE_MISMATCH);
            self.reentrancy.end();
        }

        fn sync_wots_supply(ref self: ContractState) {
            let token = self.wots_token.read();
            assert(token.is_non_zero(), Errors::WOTS_NOT_SET);
            let supply = IERC20Dispatcher { contract_address: token }.total_supply();
            // Only a lower supply is taken. Tier amounts are a share of it, so
            // a higher one would raise them, and with them the fees of vaults
            // that hold a stake, without the notice a fee rise must have.
            if supply != 0 && supply.high == 0 && supply.low < self.wots_supply.read() {
                self.wots_supply.write(supply.low);
                self.emit(WotsSupplySynced { supply });
            }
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

        fn open_to_public(ref self: ContractState, token: ContractAddress) {
            self.assert_only_owner();
            assert(self.token_allowed.entry(token).read(), Errors::TOKEN_NOT_ALLOWED);
            // One way: this is the only write of the flag after construction,
            // and it writes false.
            assert(self.token_early_only.entry(token).read(), Errors::ALREADY_PUBLIC);
            self.token_early_only.entry(token).write(false);
            self.emit(OpenedToPublic { token });
        }

        fn schedule_fees(
            ref self: ContractState,
            withdraw_fee_bps: u16,
            yield_fee_bps: u16,
            min_stake_age: u64,
            tier1_ppm: u32,
            tier2_ppm: u32,
        ) {
            self.assert_only_owner();
            // The limits. No set outside them can ever be stored.
            assert(
                withdraw_fee_bps <= MAX_WITHDRAW_FEE_BPS && yield_fee_bps <= MAX_YIELD_FEE_BPS,
                Errors::FEE_ABOVE_CAP,
            );
            assert(
                min_stake_age >= MIN_STAKE_AGE && min_stake_age <= MAX_STAKE_AGE,
                Errors::BAD_STAKE_AGE,
            );
            assert(
                tier1_ppm >= MIN_TIER1_PPM
                    && tier1_ppm <= MAX_TIER1_PPM
                    && tier2_ppm >= MIN_TIER2_PPM
                    && tier2_ppm <= MAX_TIER2_PPM
                    && tier1_ppm <= tier2_ppm,
                Errors::BAD_TIER,
            );
            let new = FeeParams {
                withdraw_fee_bps, yield_fee_bps, min_stake_age, tier1_ppm, tier2_ppm,
            };
            let now = get_execution_info().unbox().block_info.unbox().block_timestamp;
            // The set in force right now, a waiting set whose time has come included.
            let current = self.fees_in_force(now);
            // Not less favourable in any value: lower or equal fees, a stake
            // that matures no later, tiers that are no harder to reach.
            let favourable = new.withdraw_fee_bps <= current.withdraw_fee_bps
                && new.yield_fee_bps <= current.yield_fee_bps
                && new.min_stake_age <= current.min_stake_age
                && new.tier1_ppm <= current.tier1_ppm
                && new.tier2_ppm <= current.tier2_ppm;
            if favourable {
                // At once. A waiting set is dropped with it.
                self.fees.write(new);
                self.pending_fees_at.write(0);
                self.emit(FeesScheduled { fees: new, effective_at: now });
            } else {
                // After the notice. `fees` is brought up to the set in force
                // first, so that replacing a waiting set whose time had come
                // does not undo it.
                let effective_at = now + FEE_NOTICE;
                self.fees.write(current);
                self.pending_fees.write(new);
                self.pending_fees_at.write(effective_at);
                self.emit(FeesScheduled { fees: new, effective_at });
            }
        }

        fn set_fee_wallets(
            ref self: ContractState, buyback: ContractAddress, treasury: ContractAddress,
        ) {
            self.assert_only_owner();
            let this = get_contract_address();
            // A wallet can be anything but zero and this contract. A wallet
            // that cannot receive only makes `sweep_fees` fail. No withdrawal
            // ever sends to it.
            assert(
                buyback.is_non_zero()
                    && treasury.is_non_zero()
                    && buyback != this
                    && treasury != this,
                Errors::BAD_WALLET,
            );
            self.buyback_wallet.write(buyback);
            self.treasury_wallet.write(treasury);
            self.emit(FeeWalletsSet { buyback, treasury });
        }

        fn set_buyback_bps(ref self: ContractState, bps: u16) {
            self.assert_only_owner();
            assert(bps >= MIN_BUYBACK_BPS && bps.into() <= BPS, Errors::BAD_BUYBACK_BPS);
            self.buyback_bps.write(bps);
            self.emit(BuybackShareSet { bps });
        }

        fn set_wots_token(ref self: ContractState, token: ContractAddress) {
            self.assert_only_owner();
            assert(self.wots_token.read().is_zero(), Errors::WOTS_SET);
            assert(token.is_non_zero(), Errors::ZERO_TOKEN);
            // Kept apart from the vault tokens, so the stake ledger and the
            // vault ledgers never count the same balance.
            assert(!self.token_allowed.entry(token).read(), Errors::WOTS_IS_VAULT_TOKEN);
            let supply = IERC20Dispatcher { contract_address: token }.total_supply();
            assert(supply != 0 && supply.high == 0, Errors::BAD_WOTS_SUPPLY);
            self.wots_token.write(token);
            self.wots_supply.write(supply.low);
            self.emit(WotsTokenSet { token, supply });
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

        fn basis_of(self: @ContractState, vault_id: felt252, token: ContractAddress) -> u256 {
            self.basis.entry((vault_id, token)).read().into()
        }

        fn get_token_info(self: @ContractState, token: ContractAddress) -> TokenInfo {
            let rate = self.rates.entry(token).read();
            TokenInfo {
                allowed: self.token_allowed.entry(token).read(),
                kind: if self.token_is_yield.entry(token).read() {
                    TokenKind::Yield4626
                } else {
                    TokenKind::Plain
                },
                vault_cap: self.vault_cap.entry(token).read().into(),
                global_cap: self.global_cap.entry(token).read().into(),
                total_deposited: self.total_deposited.entry(token).read().into(),
                early_only: self.token_early_only.entry(token).read(),
                rate: rate.amount.into(),
                rate_at: rate.at,
                fees_accrued: self.fees_accrued.entry(token).read().into(),
            }
        }

        fn get_tokens(self: @ContractState) -> Array<ContractAddress> {
            let mut out = array![];
            for i in 0..self.tokens.len() {
                out.append(self.tokens.at(i).read());
            }
            out
        }

        fn get_fees(self: @ContractState) -> FeeParams {
            self.fees_in_force(get_execution_info().unbox().block_info.unbox().block_timestamp)
        }

        fn get_pending_fees(self: @ContractState) -> (FeeParams, u64) {
            let now = get_execution_info().unbox().block_info.unbox().block_timestamp;
            let at = self.pending_fees_at.read();
            if at != 0 && now < at {
                (self.pending_fees.read(), at)
            } else {
                (self.fees_in_force(now), 0)
            }
        }

        fn get_fee_wallets(self: @ContractState) -> (ContractAddress, ContractAddress, u16) {
            (self.buyback_wallet.read(), self.treasury_wallet.read(), self.buyback_bps.read())
        }

        fn get_wots(self: @ContractState) -> WotsInfo {
            let now = get_execution_info().unbox().block_info.unbox().block_timestamp;
            let fees = self.fees_in_force(now);
            let supply = self.wots_supply.read();
            WotsInfo {
                token: self.wots_token.read(),
                supply: supply.into(),
                tier1_amount: tier_amount(supply, fees.tier1_ppm),
                tier2_amount: tier_amount(supply, fees.tier2_ppm),
                total_staked: self.total_staked.read().into(),
            }
        }

        fn get_stake(self: @ContractState, vault_id: felt252, staker: ContractAddress) -> StakeInfo {
            let now = get_execution_info().unbox().block_info.unbox().block_timestamp;
            let fees = self.fees_in_force(now);
            let position = self.stakes.entry((vault_id, staker)).read();
            StakeInfo {
                amount: position.amount.into(),
                since: position.at,
                mature: position.amount != 0 && now >= position.at + fees.min_stake_age,
                discount_bps: self.discount_of(vault_id, staker, fees, now),
            }
        }

        fn quote_withdraw(
            self: @ContractState,
            vault_id: felt252,
            token: ContractAddress,
            amount: u256,
            staker: ContractAddress,
        ) -> WithdrawQuote {
            assert(self.token_allowed.entry(token).read(), Errors::TOKEN_NOT_ALLOWED);
            assert(amount != 0, Errors::ZERO_AMOUNT);
            let balance = self.balances.entry((vault_id, token)).read();
            assert(amount <= balance.into(), Errors::INSUFFICIENT);
            let now = get_execution_info().unbox().block_info.unbox().block_timestamp;
            let split = self.split(vault_id, token, amount.low, balance, staker, now);
            let fee = split.fee_withdraw + split.fee_yield;
            if fee > MAX_U128 - self.fees_accrued.entry(token).read() {
                // The same waiver as in `withdraw`.
                return WithdrawQuote { fee_withdraw: 0, fee_yield: 0, received: amount };
            }
            WithdrawQuote {
                fee_withdraw: split.fee_withdraw.into(),
                fee_yield: split.fee_yield.into(),
                received: (amount.low - fee).into(),
            }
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

        fn v1_vault(self: @ContractState) -> ContractAddress {
            self.v1.read()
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
            min_received: u256,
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
                min_received,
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

    /// What a withdrawal of `amount` splits into. All in units of the token.
    #[derive(Drop, Copy)]
    struct Split {
        fee_withdraw: u128,
        fee_yield: u128,
        discount_bps: u16,
        is_yield: bool,
        /// Yield tokens: the vault's basis before, and the part that leaves.
        basis: u128,
        basis_out: u128,
    }

    #[generate_trait]
    impl InternalImpl of InternalTrait {
        fn assert_only_owner(self: @ContractState) {
            assert(get_caller_address() == self.owner.read(), Errors::NOT_OWNER);
        }

        /// The fee set in force at `now`: the waiting set once its time has
        /// come, the stored set before. Nothing has to be called for a waiting
        /// set to take effect, and nothing can make it take effect earlier.
        fn fees_in_force(self: @ContractState, now: u64) -> FeeParams {
            let at = self.pending_fees_at.read();
            if at != 0 && now >= at {
                self.pending_fees.read()
            } else {
                self.fees.read()
            }
        }

        /// The discount of the position `(vault_id, staker)`, spec section 7.
        /// Storage reads only. A position counts when it is not empty and its
        /// last stake is at least `min_stake_age` old, so tokens that arrived
        /// in this transaction, borrowed or not, never count.
        fn discount_of(
            self: @ContractState,
            vault_id: felt252,
            staker: ContractAddress,
            fees: FeeParams,
            now: u64,
        ) -> u16 {
            let position = self.stakes.entry((vault_id, staker)).read();
            if position.amount == 0 {
                return 0;
            }
            // `at <= now` and the age is at most 30 days: no overflow.
            if now < position.at + fees.min_stake_age {
                return 0;
            }
            let supply = self.wots_supply.read();
            let amount: u256 = position.amount.into();
            if amount >= tier_amount(supply, fees.tier2_ppm) {
                TIER2_DISCOUNT_BPS
            } else if amount >= tier_amount(supply, fees.tier1_ppm) {
                TIER1_DISCOUNT_BPS
            } else {
                0
            }
        }

        /// Spec sections 5.1 and 5.2. `0 < amount <= balance` is the caller's
        /// duty. Storage reads only, and no step can overflow or divide by
        /// zero: every product is of two values below 2^128 (or smaller) in a
        /// u256, and the two divisors are `balance >= amount > 0` and a rate
        /// that is checked to be non-zero.
        fn split(
            self: @ContractState,
            vault_id: felt252,
            token: ContractAddress,
            amount: u128,
            balance: u128,
            staker: ContractAddress,
            now: u64,
        ) -> Split {
            let fees = self.fees_in_force(now);
            let discount_bps = self.discount_of(vault_id, staker, fees, now);
            let keep: u256 = BPS - discount_bps.into();
            let s: u256 = amount.into();
            // Rounded down twice: first the rate, then the fee.
            let w_bps: u256 = fees.withdraw_fee_bps.into() * keep / BPS;
            let fee_withdraw = (s * w_bps / BPS).low;
            if !self.token_is_yield.entry(token).read() {
                return Split {
                    fee_withdraw, fee_yield: 0, discount_bps, is_yield: false, basis: 0, basis_out: 0,
                };
            }
            let basis = self.basis.entry((vault_id, token)).read();
            // The part of the basis that leaves with these shares, rounded up.
            // It is at most `basis`, because `amount <= balance`.
            let basis_out = ceil_div(basis.into() * s, balance.into());
            let rate: u256 = self.rates.entry(token).read().amount.into();
            let mut fee_yield: u128 = 0;
            if rate != 0 {
                let value_out = s * rate / ONE;
                if value_out > basis_out {
                    let gain = value_out - basis_out;
                    let y_bps: u256 = fees.yield_fee_bps.into() * keep / BPS;
                    // In the asset first, then back into shares. Both rounded
                    // down. At most a fifth of `amount`: `gain <= value_out`.
                    fee_yield = ((gain * y_bps / BPS) * ONE / rate).low;
                }
            }
            Split {
                fee_withdraw,
                fee_yield,
                discount_bps,
                is_yield: true,
                basis,
                basis_out: basis_out.low,
            }
        }

        /// Spec section 5.3. Takes a fall at once. Lets a rise through only
        /// as far as `RATE_GROWTH_BPS_PER_DAY` for the time since the stored
        /// rate last changed, so a token that suddenly reports a far higher
        /// rate cannot make the yield fee read deposits as gain.
        fn refresh_rate(ref self: ContractState, token: ContractAddress, live: u256, now: u64) {
            let stored = self.rates.entry(token).read();
            let rate: u256 = stored.amount.into();
            let new = if live < rate {
                live
            } else {
                // Block time does not run backwards. If it ever did, nothing
                // is allowed and nothing fails.
                let elapsed: u256 = if now > stored.at {
                    (now - stored.at).into()
                } else {
                    0
                };
                let limit = rate + rate * RATE_GROWTH_BPS_PER_DAY * elapsed / (BPS * DAY.into());
                if live < limit {
                    live
                } else {
                    limit
                }
            };
            // A stored rate is at most 2^128 - 1.
            let new = if new.high != 0 {
                MAX_U128
            } else {
                new.low
            };
            if new != stored.amount {
                self.rates.entry(token).write(Stamped { amount: new, at: now });
                self.emit(RatePoked { token, rate: new.into(), live });
            }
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

    /// `ceil(a / b)` for `b > 0`.
    fn ceil_div(a: u256, b: u256) -> u256 {
        let (q, r) = DivRem::div_rem(a, b.try_into().unwrap());
        if r == 0 {
            q
        } else {
            q + 1
        }
    }

    /// The stake a tier needs: `ppm` millionths of the supply, rounded down.
    /// The product is below 2^160, no overflow.
    fn tier_amount(supply: u128, ppm: u32) -> u256 {
        supply.into() * ppm.into() / PPM
    }

    /// `2^h` for `h <= 20`.
    fn pow2(h: u32) -> u32 {
        let mut out: u32 = 1;
        for _ in 0..h {
            out *= 2;
        }
        out
    }

    /// Spec section 7 of docs/SPEC.md: `next_leaf * 10 >= 9 * 2^h`.
    fn low(next_leaf: u32, h: u32) -> bool {
        next_leaf * 10 >= 9 * pow2(h)
    }
}
