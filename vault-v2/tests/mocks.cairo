//! Test-only contracts. They live under `tests/`, so they are never part of
//! the deployed class.

use starknet::ContractAddress;
use winternitz_vault_v2::interfaces::VaultInfo;

#[starknet::interface]
pub trait IMintable<TState> {
    fn mint(ref self: TState, to: ContractAddress, amount: u256);
}

/// Plain ERC20 with open minting, built on a standard ERC20 component.
/// Allowances are enforced, so the vault's `transfer_from` is tested for real.
#[starknet::contract]
pub mod MockERC20 {
    use openzeppelin_token::erc20::{DefaultConfig, ERC20Component, ERC20HooksEmptyImpl};
    use starknet::ContractAddress;

    component!(path: ERC20Component, storage: erc20, event: ERC20Event);

    #[abi(embed_v0)]
    impl ERC20MixinImpl = ERC20Component::ERC20MixinImpl<ContractState>;
    impl ERC20InternalImpl = ERC20Component::InternalImpl<ContractState>;

    #[storage]
    struct Storage {
        #[substorage(v0)]
        erc20: ERC20Component::Storage,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    enum Event {
        #[flat]
        ERC20Event: ERC20Component::Event,
    }

    #[constructor]
    fn constructor(ref self: ContractState) {
        self.erc20.initializer("Mock Token", "MOCK");
    }

    #[abi(embed_v0)]
    impl MintableImpl of super::IMintable<ContractState> {
        fn mint(ref self: ContractState, to: ContractAddress, amount: u256) {
            self.erc20.mint(to, amount);
        }
    }
}

/// How `TestToken` moves tokens.
pub mod attack {
    /// Behave like a plain token.
    pub const NONE: u8 = 0;
    /// Move nothing and return false.
    pub const RETURN_FALSE: u8 = 3;
    /// Move nothing and return true.
    pub const LIE: u8 = 4;
    /// Fee on transfer: the sender pays `amount`, the recipient gets one less.
    pub const FEE_ON_RECIPIENT: u8 = 5;
    /// The sender pays `amount + 1`, the recipient gets `amount`.
    pub const OVERCHARGE_SENDER: u8 = 6;
    /// Replay the stored call (`set_payload`) on the vault from inside the
    /// transfer, then move the tokens.
    pub const REENTER_PAYLOAD: u8 = 7;
    /// Read the vault's views from inside the transfer and store what they
    /// say, then move the tokens. Shows the state a callee would see.
    pub const OBSERVE: u8 = 8;
    /// The recipient gets twice the amount, the sender pays `amount`.
    pub const INFLATE: u8 = 9;
}

/// How `TestToken` answers `convert_to_assets`.
pub mod rate_mode {
    /// `shares * rate / 1e18`.
    pub const OK: u8 = 0;
    /// Panic.
    pub const REVERT: u8 = 1;
    /// Loop until the transaction runs out of gas.
    pub const BURN_GAS: u8 = 2;
}

/// What `TestToken` saw inside its last transfer in `OBSERVE` mode.
#[derive(Drop, Copy, Serde, PartialEq, Debug)]
pub struct Observed {
    pub next_leaf: u32,
    pub nonce: u64,
    pub vault_balance: u256,
    pub total_deposited: u256,
    pub fees_accrued: u256,
}

#[starknet::interface]
pub trait ITestToken<TState> {
    // ---- controls ----
    /// Sets the transfer behaviour (see `attack`) and the vault to aim at.
    fn set_attack(ref self: TState, mode: u8, vault: ContractAddress, vault_id: felt252);
    /// The call that `REENTER_PAYLOAD` makes on the vault.
    fn set_payload(ref self: TState, selector: felt252, calldata: Span<felt252>);
    fn mint(ref self: TState, to: ContractAddress, amount: u256);
    /// Writes a balance directly, as a rebase would.
    fn set_balance(ref self: TState, account: ContractAddress, amount: u256);
    fn set_supply(ref self: TState, supply: u256);
    /// Value of 1e18 shares in the asset.
    fn set_rate(ref self: TState, rate: u256);
    fn set_rate_mode(ref self: TState, mode: u8);
    /// While set, every ERC20 entry point panics: transfers, balances, supply.
    fn set_broken(ref self: TState, broken: bool);
    /// Transfers to this address panic, as with a blocked account.
    fn set_blocked(ref self: TState, account: ContractAddress);
    fn observed(self: @TState) -> Observed;
    /// How often `convert_to_assets` was entered.
    fn rate_calls(self: @TState) -> u64;
    // ---- what the vault calls ----
    fn transfer(ref self: TState, recipient: ContractAddress, amount: u256) -> bool;
    fn transfer_from(
        ref self: TState, sender: ContractAddress, recipient: ContractAddress, amount: u256,
    ) -> bool;
    fn balance_of(self: @TState, account: ContractAddress) -> u256;
    fn total_supply(self: @TState) -> u256;
    /// Not a view here, so the mock can count the calls it gets.
    fn convert_to_assets(ref self: TState, shares: u256) -> u256;
}

/// A token that plays every hostile part the tests need: a misbehaving ERC20,
/// an ERC-4626 share with a settable, reverting or gas-burning rate, and a
/// stake token that can break completely. It keeps real balances and has no
/// allowances: anyone can move anyone's tokens.
#[starknet::contract]
pub mod TestToken {
    use starknet::storage::{
        Map, MutableVecTrait, StoragePathEntry, StoragePointerReadAccess,
        StoragePointerWriteAccess, Vec,
    };
    use starknet::syscalls::call_contract_syscall;
    use starknet::{ContractAddress, SyscallResultTrait, get_caller_address};
    use winternitz_vault_v2::interfaces::{
        IQuantumVaultV2Dispatcher, IQuantumVaultV2DispatcherTrait,
    };
    use super::{Observed, attack, rate_mode};

    const ONE: u256 = 1_000_000_000_000_000_000;

    #[storage]
    struct Storage {
        mode: u8,
        vault: ContractAddress,
        vault_id: felt252,
        balances: Map<ContractAddress, u256>,
        supply: u256,
        rate: u256,
        rate_mode: u8,
        rate_calls: u64,
        broken: bool,
        blocked: ContractAddress,
        payload_selector: felt252,
        payload: Vec<felt252>,
        payload_len: u64,
        seen_next_leaf: u32,
        seen_nonce: u64,
        seen_vault_balance: u256,
        seen_total_deposited: u256,
        seen_fees_accrued: u256,
    }

    #[constructor]
    fn constructor(ref self: ContractState) {
        self.rate.write(ONE);
    }

    #[generate_trait]
    impl Internal of InternalTrait {
        fn move_tokens(
            ref self: ContractState,
            sender: ContractAddress,
            recipient: ContractAddress,
            debit: u256,
            credit: u256,
        ) {
            let from = self.balances.entry(sender).read();
            assert(from >= debit, 'TestToken: balance too low');
            self.balances.entry(sender).write(from - debit);
            self.balances.entry(recipient).write(self.balances.entry(recipient).read() + credit);
        }

        fn run(
            ref self: ContractState, sender: ContractAddress, recipient: ContractAddress, amount: u256,
        ) -> bool {
            assert(!self.broken.read(), 'TestToken: broken');
            let blocked = self.blocked.read();
            assert(
                recipient != blocked || blocked == 0.try_into().unwrap(), 'TestToken: blocked',
            );
            let mode = self.mode.read();
            if mode == attack::RETURN_FALSE {
                return false;
            }
            if mode == attack::LIE {
                return true;
            }
            if mode == attack::FEE_ON_RECIPIENT {
                self.move_tokens(sender, recipient, amount, amount - 1);
                return true;
            }
            if mode == attack::OVERCHARGE_SENDER {
                self.move_tokens(sender, recipient, amount + 1, amount);
                return true;
            }
            if mode == attack::INFLATE {
                self.move_tokens(sender, recipient, amount, amount * 2);
                return true;
            }
            if mode == attack::REENTER_PAYLOAD {
                let mut calldata: Array<felt252> = array![];
                for i in 0..self.payload_len.read() {
                    calldata.append(self.payload.at(i).read());
                }
                call_contract_syscall(
                    self.vault.read(), self.payload_selector.read(), calldata.span(),
                )
                    .unwrap_syscall();
            } else if mode == attack::OBSERVE {
                let vault = IQuantumVaultV2Dispatcher { contract_address: self.vault.read() };
                let vault_id = self.vault_id.read();
                let this = starknet::get_contract_address();
                let info = vault.get_vault(vault_id);
                self.seen_next_leaf.write(info.next_leaf);
                self.seen_nonce.write(info.nonce);
                self.seen_vault_balance.write(vault.balance_of(vault_id, this));
                let token = vault.get_token_info(this);
                self.seen_total_deposited.write(token.total_deposited);
                self.seen_fees_accrued.write(token.fees_accrued);
            }
            self.move_tokens(sender, recipient, amount, amount);
            true
        }
    }

    #[abi(embed_v0)]
    impl TestTokenImpl of super::ITestToken<ContractState> {
        fn set_attack(ref self: ContractState, mode: u8, vault: ContractAddress, vault_id: felt252) {
            self.mode.write(mode);
            self.vault.write(vault);
            self.vault_id.write(vault_id);
        }

        fn set_payload(ref self: ContractState, selector: felt252, calldata: Span<felt252>) {
            self.payload_selector.write(selector);
            // The vector only grows. `payload_len` says how much of it counts.
            let stored = self.payload.len();
            let mut i: u64 = 0;
            for item in calldata {
                if i < stored {
                    self.payload.at(i).write(*item);
                } else {
                    self.payload.push(*item);
                }
                i += 1;
            }
            self.payload_len.write(i);
        }

        fn mint(ref self: ContractState, to: ContractAddress, amount: u256) {
            self.balances.entry(to).write(self.balances.entry(to).read() + amount);
            self.supply.write(self.supply.read() + amount);
        }

        fn set_balance(ref self: ContractState, account: ContractAddress, amount: u256) {
            self.balances.entry(account).write(amount);
        }

        fn set_supply(ref self: ContractState, supply: u256) {
            self.supply.write(supply);
        }

        fn set_rate(ref self: ContractState, rate: u256) {
            self.rate.write(rate);
        }

        fn set_rate_mode(ref self: ContractState, mode: u8) {
            self.rate_mode.write(mode);
        }

        fn set_broken(ref self: ContractState, broken: bool) {
            self.broken.write(broken);
        }

        fn set_blocked(ref self: ContractState, account: ContractAddress) {
            self.blocked.write(account);
        }

        fn observed(self: @ContractState) -> Observed {
            Observed {
                next_leaf: self.seen_next_leaf.read(),
                nonce: self.seen_nonce.read(),
                vault_balance: self.seen_vault_balance.read(),
                total_deposited: self.seen_total_deposited.read(),
                fees_accrued: self.seen_fees_accrued.read(),
            }
        }

        fn rate_calls(self: @ContractState) -> u64 {
            self.rate_calls.read()
        }

        fn transfer(ref self: ContractState, recipient: ContractAddress, amount: u256) -> bool {
            self.run(get_caller_address(), recipient, amount)
        }

        fn transfer_from(
            ref self: ContractState,
            sender: ContractAddress,
            recipient: ContractAddress,
            amount: u256,
        ) -> bool {
            self.run(sender, recipient, amount)
        }

        fn balance_of(self: @ContractState, account: ContractAddress) -> u256 {
            assert(!self.broken.read(), 'TestToken: broken');
            self.balances.entry(account).read()
        }

        fn total_supply(self: @ContractState) -> u256 {
            assert(!self.broken.read(), 'TestToken: broken');
            self.supply.read()
        }

        fn convert_to_assets(ref self: ContractState, shares: u256) -> u256 {
            self.rate_calls.write(self.rate_calls.read() + 1);
            let mode = self.rate_mode.read();
            assert(mode != rate_mode::REVERT, 'TestToken: rate reverts');
            if mode == rate_mode::BURN_GAS {
                // Never ends. Whoever calls this runs out of gas.
                let mut i: u256 = 0;
                loop {
                    i += 1;
                    if i == 0 {
                        break;
                    }
                }
            }
            shares * self.rate.read() / ONE
        }
    }
}

#[starknet::interface]
pub trait IMockV1<TState> {
    /// Makes `get_vault(vault_id)` report a vault with this nonce.
    fn set_vault(ref self: TState, vault_id: felt252, exists: bool, nonce: u64);
    fn get_vault(self: @TState, vault_id: felt252) -> VaultInfo;
}

/// Stands in for the v1 vault where a test needs it to say something the real
/// one cannot be made to say, or to say nothing at all.
#[starknet::contract]
pub mod MockV1 {
    use starknet::storage::{Map, StoragePathEntry, StoragePointerReadAccess, StoragePointerWriteAccess};
    use winternitz_vault_v2::interfaces::VaultInfo;

    #[storage]
    struct Storage {
        exists: Map<felt252, bool>,
        nonce: Map<felt252, u64>,
    }

    #[abi(embed_v0)]
    impl MockV1Impl of super::IMockV1<ContractState> {
        fn set_vault(ref self: ContractState, vault_id: felt252, exists: bool, nonce: u64) {
            self.exists.entry(vault_id).write(exists);
            self.nonce.entry(vault_id).write(nonce);
        }

        fn get_vault(self: @ContractState, vault_id: felt252) -> VaultInfo {
            let exists = self.exists.entry(vault_id).read();
            VaultInfo {
                exists,
                pub_seed: 0,
                root: 0,
                h: if exists {
                    2
                } else {
                    0
                },
                next_leaf: 0,
                nonce: self.nonce.entry(vault_id).read(),
                leaves_left: 0,
                withdrawals_left: 0,
            }
        }
    }
}
