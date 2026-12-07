//! Gas benchmark inputs. See BENCHMARK.md for how the numbers are produced.
//!
//! Every measured operation has a twin `*_base` test that performs the same
//! setup and stops right before the measured call (or calls a no-op with the
//! same calldata). `scripts/benchmark.py` runs both and subtracts.
//!
//! The signatures for h = 4, 8, 12, 16 are pre-signed by the Rust crate for
//! fixed addresses, so the contracts are deployed at those addresses.

use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_caller_address,
    start_cheat_chain_id_global, start_cheat_signature, start_cheat_transaction_hash,
    start_cheat_transaction_version,
};
use starknet::ContractAddress;
use starknet::account::Call;
use winternitz::interfaces::{
    IQuantumVaultDispatcher, IQuantumVaultDispatcherTrait, IWinternitzAccountDispatcher,
    IWinternitzAccountDispatcherTrait, Mode, TokenConfig,
};
use crate::mocks::{IWotsHarnessDispatcher, IWotsHarnessDispatcherTrait};
use crate::utils::{ALICE, CHAIN_ID, OWNER, RELAYER, addr, balance, fund_and_deposit, vault_calldata};
use crate::vectors::bench;
use crate::vectors::bench::BenchVector;

// ---- bare wots::verify, through a harness contract ----

fn harness() -> IWotsHarnessDispatcher {
    let (address, _) = declare("WotsHarness").unwrap().contract_class().deploy(@array![]).unwrap();
    IWotsHarnessDispatcher { contract_address: address }
}

fn run_verify(v: BenchVector, measure: bool) {
    let h = harness();
    let ok = if measure {
        h.verify(v.pub_seed, v.root, v.h, v.msg, v.sig)
    } else {
        h.noop(v.pub_seed, v.root, v.h, v.msg, v.sig)
    };
    assert!(ok);
}

#[test]
fn bench_verify_h4() {
    run_verify(bench::bench_h4(), true);
}
#[test]
fn bench_verify_h4_base() {
    run_verify(bench::bench_h4(), false);
}
#[test]
fn bench_verify_h8() {
    run_verify(bench::bench_h8(), true);
}
#[test]
fn bench_verify_h8_base() {
    run_verify(bench::bench_h8(), false);
}
#[test]
fn bench_verify_h12() {
    run_verify(bench::bench_h12(), true);
}
#[test]
fn bench_verify_h12_base() {
    run_verify(bench::bench_h12(), false);
}
#[test]
fn bench_verify_h16() {
    run_verify(bench::bench_h16(), true);
}
#[test]
fn bench_verify_h16_base() {
    run_verify(bench::bench_h16(), false);
}

// ---- QuantumVault::withdraw ----

fn run_withdraw(v: BenchVector, measure: bool) {
    start_cheat_chain_id_global(CHAIN_ID);
    let token_class = declare("MockERC20").unwrap().contract_class();
    let (token, _) = token_class.deploy_at(@array![], addr('bench_token')).unwrap();
    let class = declare("QuantumVault").unwrap().contract_class();
    let calldata = vault_calldata(
        OWNER(), array![TokenConfig { token, vault_cap: 1_000_000, global_cap: 1_000_000 }],
    );
    let (address, _) = class.deploy_at(@calldata, addr('bench_vault')).unwrap();
    let vault = IQuantumVaultDispatcher { contract_address: address };
    let vault_id = vault.open_vault(v.pub_seed, v.root, v.h);
    assert_eq!(vault_id, v.key_id);
    fund_and_deposit(vault, token, vault_id, ALICE(), 10_000);
    start_cheat_caller_address(address, RELAYER());
    if measure {
        vault
            .withdraw(
                vault_id, token, addr('bench_recipient'), 1000, bench::BENCH_EXPIRY, v.withdraw_sig,
            );
    }
    // The same check runs in both variants, so it cancels out.
    let expected: u256 = if measure {
        1000
    } else {
        0
    };
    assert_eq!(balance(token, addr('bench_recipient')), expected);
}

#[test]
fn bench_withdraw_h4() {
    run_withdraw(bench::bench_h4(), true);
}
#[test]
fn bench_withdraw_h4_base() {
    run_withdraw(bench::bench_h4(), false);
}
#[test]
fn bench_withdraw_h8() {
    run_withdraw(bench::bench_h8(), true);
}
#[test]
fn bench_withdraw_h8_base() {
    run_withdraw(bench::bench_h8(), false);
}
#[test]
fn bench_withdraw_h12() {
    run_withdraw(bench::bench_h12(), true);
}
#[test]
fn bench_withdraw_h12_base() {
    run_withdraw(bench::bench_h12(), false);
}
#[test]
fn bench_withdraw_h16() {
    run_withdraw(bench::bench_h16(), true);
}
#[test]
fn bench_withdraw_h16_base() {
    run_withdraw(bench::bench_h16(), false);
}

// ---- WinternitzAccount::__validate__ ----

fn one_call() -> Array<Call> {
    array![
        Call {
            to: addr('bench_token'),
            selector: selector!("transfer"),
            calldata: [addr('bench_recipient').into(), 1000, 0].span(),
        },
    ]
}

fn deploy_bench_account(v: Option<BenchVector>, mode: Mode) -> ContractAddress {
    start_cheat_chain_id_global(CHAIN_ID);
    let class = declare("WinternitzAccount").unwrap().contract_class();
    let mut calldata = array![bench::BENCH_EC_PUBLIC_KEY];
    match v {
        Some(v) => {
            calldata.append(v.pub_seed);
            calldata.append(v.root);
            calldata.append(v.h.into());
        },
        None => {
            calldata.append(0);
            calldata.append(0);
            calldata.append(0);
        },
    }
    mode.serialize(ref calldata);
    let (address, _) = class.deploy_at(@calldata, addr('bench_account')).unwrap();
    address
}

fn run_validate_dual(v: BenchVector, measure: bool) {
    let a = deploy_bench_account(Some(v), Mode::Dual);
    let mut sig = array![bench::BENCH_EC_R, bench::BENCH_EC_S];
    for x in v.account_sig {
        sig.append(*x);
    }
    start_cheat_caller_address(a, addr(0));
    start_cheat_transaction_version(a, 3);
    start_cheat_transaction_hash(a, 'bench_tx_hash');
    start_cheat_signature(a, sig.span());
    let acc = IWinternitzAccountDispatcher { contract_address: a };
    if measure {
        assert_eq!(acc.__validate__(one_call()), starknet::VALIDATED);
    }
    // The same check runs in both variants, so it cancels out. The benchmark
    // signature uses leaf 1.
    let expected: u32 = if measure {
        2
    } else {
        0
    };
    start_cheat_caller_address(a, addr('anyone'));
    assert_eq!(acc.get_pq_key().next_leaf, expected);
}

#[test]
fn bench_validate_dual_h4() {
    run_validate_dual(bench::bench_h4(), true);
}
#[test]
fn bench_validate_dual_h4_base() {
    run_validate_dual(bench::bench_h4(), false);
}
#[test]
fn bench_validate_dual_h8() {
    run_validate_dual(bench::bench_h8(), true);
}
#[test]
fn bench_validate_dual_h8_base() {
    run_validate_dual(bench::bench_h8(), false);
}
#[test]
fn bench_validate_dual_h12() {
    run_validate_dual(bench::bench_h12(), true);
}
#[test]
fn bench_validate_dual_h12_base() {
    run_validate_dual(bench::bench_h12(), false);
}
#[test]
fn bench_validate_dual_h16() {
    run_validate_dual(bench::bench_h16(), true);
}
#[test]
fn bench_validate_dual_h16_base() {
    run_validate_dual(bench::bench_h16(), false);
}

// ---- ECDSA baselines ----

fn run_validate_ec(measure: bool) {
    let a = deploy_bench_account(None, Mode::EcOnly);
    start_cheat_caller_address(a, addr(0));
    start_cheat_transaction_version(a, 3);
    start_cheat_transaction_hash(a, 'bench_tx_hash');
    start_cheat_signature(a, [bench::BENCH_EC_R, bench::BENCH_EC_S].span());
    if measure {
        let acc = IWinternitzAccountDispatcher { contract_address: a };
        assert_eq!(acc.__validate__(one_call()), starknet::VALIDATED);
    }
}

/// `__validate__` of the same account class in EcOnly mode: one
/// `check_ecdsa_signature` and nothing else.
#[test]
fn bench_validate_ecdsa() {
    run_validate_ec(true);
}
#[test]
fn bench_validate_ecdsa_base() {
    run_validate_ec(false);
}

fn run_bare_ecdsa(measure: bool) {
    let h = harness();
    let ok = if measure {
        h
            .check_ecdsa(
                'bench_tx_hash', bench::BENCH_EC_PUBLIC_KEY, bench::BENCH_EC_R, bench::BENCH_EC_S,
            )
    } else {
        h.noop(0, 0, 0, 0, [].span())
    };
    assert!(ok);
}

/// A bare `check_ecdsa_signature` library call.
#[test]
fn bench_ecdsa() {
    run_bare_ecdsa(true);
}
#[test]
fn bench_ecdsa_base() {
    run_bare_ecdsa(false);
}

// ---- cost of the call itself ----

/// One call to a no-op entry point with empty arguments. The difference to
/// `bench_empty_call_base` is what a test pays for making a call at all: the
/// `call_contract` syscall plus an empty entry point.
#[test]
fn bench_empty_call() {
    assert!(harness().noop(0, 0, 0, 0, [].span()));
}
#[test]
fn bench_empty_call_base() {
    harness();
}
