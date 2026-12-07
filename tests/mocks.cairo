//! Test-only contracts. They live under `tests/`, so they are never part of
//! the deployed classes.

use starknet::ContractAddress;

#[starknet::interface]
pub trait IMintable<TState> {
    fn mint(ref self: TState, to: ContractAddress, amount: u256);
}

/// Plain ERC20 with open minting, built on a standard ERC20 component.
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

/// Attack modes of `EvilToken`.
pub mod attack {
    /// Behave like a plain token.
    pub const NONE: u8 = 0;
    /// Call `deposit(vault_id, this, 1)` from inside the transfer.
    pub const REENTER_DEPOSIT: u8 = 1;
    /// Call `withdraw` with an empty signature from inside the transfer.
    pub const REENTER_WITHDRAW: u8 = 2;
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

/// What `EvilToken` saw inside its last transfer in `OBSERVE` mode.
#[derive(Drop, Copy, Serde, PartialEq, Debug)]
pub struct Observed {
    pub next_leaf: u32,
    pub nonce: u64,
    pub vault_balance: u256,
    pub total_deposited: u256,
}

#[starknet::interface]
pub trait IEvilToken<TState> {
    /// Sets the attack mode (see `attack`) and the vault to aim at.
    fn set_attack(ref self: TState, mode: u8, vault: ContractAddress, vault_id: felt252);
    /// The call that `REENTER_PAYLOAD` makes on the vault.
    fn set_payload(ref self: TState, selector: felt252, calldata: Span<felt252>);
    fn mint(ref self: TState, to: ContractAddress, amount: u256);
    fn observed(self: @TState) -> Observed;
    fn transfer(ref self: TState, recipient: ContractAddress, amount: u256) -> bool;
    fn transfer_from(
        ref self: TState, sender: ContractAddress, recipient: ContractAddress, amount: u256,
    ) -> bool;
    fn balance_of(self: @TState, account: ContractAddress) -> u256;
}

/// A hostile token. It keeps real balances (no allowances, anyone can move
/// anyone's tokens) and its transfer functions misbehave as told.
#[starknet::contract]
pub mod EvilToken {
    use starknet::storage::{
        Map, MutableVecTrait, StoragePathEntry, StoragePointerReadAccess,
        StoragePointerWriteAccess, Vec,
    };
    use starknet::syscalls::call_contract_syscall;
    use starknet::{ContractAddress, SyscallResultTrait, get_caller_address};
    use winternitz::interfaces::{IQuantumVaultDispatcher, IQuantumVaultDispatcherTrait};
    use super::{Observed, attack};

    #[storage]
    struct Storage {
        mode: u8,
        vault: ContractAddress,
        vault_id: felt252,
        balances: Map<ContractAddress, u256>,
        payload_selector: felt252,
        payload: Vec<felt252>,
        payload_len: u64,
        seen_next_leaf: u32,
        seen_nonce: u64,
        seen_vault_balance: u256,
        seen_total_deposited: u256,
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
            assert(from >= debit, 'EvilToken: balance too low');
            self.balances.entry(sender).write(from - debit);
            self.balances.entry(recipient).write(self.balances.entry(recipient).read() + credit);
        }

        fn run(
            ref self: ContractState, sender: ContractAddress, recipient: ContractAddress, amount: u256,
        ) -> bool {
            let mode = self.mode.read();
            let vault = IQuantumVaultDispatcher { contract_address: self.vault.read() };
            let vault_id = self.vault_id.read();
            let this = starknet::get_contract_address();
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
            if mode == attack::REENTER_DEPOSIT {
                vault.deposit(vault_id, this, 1);
            } else if mode == attack::REENTER_WITHDRAW {
                vault.withdraw(vault_id, this, this, 1, 0, [].span());
            } else if mode == attack::REENTER_PAYLOAD {
                let mut calldata: Array<felt252> = array![];
                for i in 0..self.payload_len.read() {
                    calldata.append(self.payload.at(i).read());
                }
                call_contract_syscall(
                    vault.contract_address, self.payload_selector.read(), calldata.span(),
                )
                    .unwrap_syscall();
            } else if mode == attack::OBSERVE {
                let info = vault.get_vault(vault_id);
                self.seen_next_leaf.write(info.next_leaf);
                self.seen_nonce.write(info.nonce);
                self.seen_vault_balance.write(vault.balance_of(vault_id, this));
                self.seen_total_deposited.write(vault.get_token_info(this).total_deposited);
            }
            self.move_tokens(sender, recipient, amount, amount);
            true
        }
    }

    #[abi(embed_v0)]
    impl EvilTokenImpl of super::IEvilToken<ContractState> {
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
        }

        fn observed(self: @ContractState) -> Observed {
            Observed {
                next_leaf: self.seen_next_leaf.read(),
                nonce: self.seen_nonce.read(),
                vault_balance: self.seen_vault_balance.read(),
                total_deposited: self.seen_total_deposited.read(),
            }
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
            self.balances.entry(account).read()
        }
    }
}

#[starknet::interface]
pub trait IWotsHarness<TState> {
    fn verify(
        self: @TState, pub_seed: felt252, root: felt252, h: u32, msg: felt252, sig: Span<felt252>,
    ) -> bool;
    /// Same calldata as `verify`, does nothing. Benchmark baseline.
    fn noop(
        self: @TState, pub_seed: felt252, root: felt252, h: u32, msg: felt252, sig: Span<felt252>,
    ) -> bool;
    fn check_ecdsa(self: @TState, hash: felt252, public_key: felt252, r: felt252, s: felt252) -> bool;
}

/// Exposes the pure library so the benchmark can meter a bare `wots::verify`.
#[starknet::contract]
pub mod WotsHarness {
    use winternitz::wots;

    #[storage]
    struct Storage {}

    #[abi(embed_v0)]
    impl WotsHarnessImpl of super::IWotsHarness<ContractState> {
        fn verify(
            self: @ContractState,
            pub_seed: felt252,
            root: felt252,
            h: u32,
            msg: felt252,
            sig: Span<felt252>,
        ) -> bool {
            wots::verify(pub_seed, root, h, msg, sig)
        }

        fn noop(
            self: @ContractState,
            pub_seed: felt252,
            root: felt252,
            h: u32,
            msg: felt252,
            sig: Span<felt252>,
        ) -> bool {
            true
        }

        fn check_ecdsa(
            self: @ContractState, hash: felt252, public_key: felt252, r: felt252, s: felt252,
        ) -> bool {
            core::ecdsa::check_ecdsa_signature(hash, public_key, r, s)
        }
    }
}
