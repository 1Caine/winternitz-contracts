//! Gas of a withdrawal, v1 against v2 (hard requirement 11), on the mainnet
//! fork with the real STRK and xSTRK contracts.
//!
//! Every measured call has a twin `*_base` test that does the same setup and
//! stops right before the withdrawal. The difference of the two `l2_gas`
//! figures that `snforge test gas_` prints is the cost of the call itself.
//! `scripts/gas_report.py` runs them and subtracts.
//!
//! The trees have height 6, like the first vault on mainnet, so the
//! signatures have the same length (72 felts).

use openzeppelin_interfaces::token::erc20::{IERC20Dispatcher, IERC20DispatcherTrait};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_block_timestamp_global,
    start_cheat_caller_address, stop_cheat_caller_address,
};
use starknet::{ContractAddress, get_block_timestamp};
use winternitz::interfaces::{
    IQuantumVaultDispatcher as IV1Dispatcher, IQuantumVaultDispatcherTrait as IV1DispatcherTrait,
    TokenConfig as V1TokenConfig,
};
use winternitz_vault_v2::interfaces::{IQuantumVaultV2Dispatcher, IQuantumVaultV2DispatcherTrait};
use crate::mocks::{IMintableDispatcher, IMintableDispatcherTrait};
use crate::signer;
use crate::signer::SparseTree;
use crate::test_fork_mainnet::{
    MAINNET_CHAIN_ID, VALIDATOR_REGISTRY, deploy_vault, deposit, give_strk, mint_xstrk, strk, xstrk,
};
use crate::utils::{ALICE, BOB, CAROL, DAY, EXPIRY, ONE, OWNER, RELAYER, addr, deploy_mock_token, zero};

/// A height 6 tree of which only leaf 0 is known. Enough to sign once.
fn tree() -> SparseTree {
    signer::sparse_tree('gas sk seed', 'gas pub seed', 6, 0)
}

fn v1_withdraw(measure: bool) {
    let class = declare("QuantumVault").unwrap().contract_class();
    let mut calldata = array![];
    OWNER().serialize(ref calldata);
    array![V1TokenConfig { token: strk(), vault_cap: 1000 * ONE, global_cap: 1000 * ONE }]
        .serialize(ref calldata);
    let (address, _) = class.deploy(@calldata).unwrap();
    let vault = IV1Dispatcher { contract_address: address };
    let t = tree();
    let id = vault.open_vault(t.pub_seed, t.root, t.h);
    give_strk(ALICE(), 100 * ONE);
    start_cheat_caller_address(strk(), ALICE());
    IERC20Dispatcher { contract_address: strk() }.approve(address, 100 * ONE);
    stop_cheat_caller_address(strk());
    start_cheat_caller_address(address, ALICE());
    vault.deposit(id, strk(), 100 * ONE);
    stop_cheat_caller_address(address);
    let msg = winternitz::hashes::vault_withdraw_hash(
        MAINNET_CHAIN_ID, address, id, strk(), BOB(), 40 * ONE, 0, EXPIRY,
    );
    let sig = signer::sign_sparse(@t, msg);
    start_cheat_caller_address(address, RELAYER());
    if measure {
        vault.withdraw(id, strk(), BOB(), 40 * ONE, EXPIRY, sig.span());
    }
    stop_cheat_caller_address(address);
}

/// What a v2 withdrawal is measured with.
#[derive(Drop, Copy, PartialEq)]
enum Case {
    /// STRK, nobody named as staker.
    Strk,
    /// STRK, when the fee ledger of the token already holds something, as it
    /// does on a live contract between two sweeps.
    StrkWarm,
    /// STRK, with a staker whose position gives the tier 1 discount.
    StrkDiscount,
    /// xSTRK right after the deposit: no gain, no yield fee.
    Xstrk,
    /// xSTRK after its rate rose: the yield fee is charged.
    XstrkGain,
}

fn v2_withdraw(case: Case, measure: bool) {
    let vault: IQuantumVaultV2Dispatcher = deploy_vault();
    let v = vault.contract_address;
    let t = tree();
    let id = vault.open_vault(t.pub_seed, t.root, t.h);
    let start = get_block_timestamp();
    let mut staker = zero();
    let (token, amount): (ContractAddress, u256) = if case == Case::Strk
        || case == Case::StrkWarm
        || case == Case::StrkDiscount {
        give_strk(ALICE(), 100 * ONE);
        deposit(vault, id, ALICE(), strk(), 100 * ONE);
        (strk(), 40 * ONE)
    } else {
        let shares = mint_xstrk(ALICE(), 100 * ONE);
        deposit(vault, id, ALICE(), xstrk(), shares);
        (xstrk(), shares / 2)
    };
    if case == Case::StrkDiscount {
        // A stake token with a supply of one million, 100 of it staked: tier 1.
        let wots = deploy_mock_token();
        IMintableDispatcher { contract_address: wots }.mint(CAROL(), 1_000_000 * ONE);
        start_cheat_caller_address(v, OWNER());
        vault.set_wots_token(wots);
        stop_cheat_caller_address(v);
        start_cheat_caller_address(wots, CAROL());
        IERC20Dispatcher { contract_address: wots }.approve(v, 100 * ONE);
        stop_cheat_caller_address(wots);
        start_cheat_caller_address(v, CAROL());
        vault.stake(id, 100 * ONE);
        stop_cheat_caller_address(v);
        start_cheat_block_timestamp_global(start + 7 * DAY);
        assert_eq!(vault.get_stake(id, CAROL()).discount_bps, 5000);
        staker = CAROL();
    }
    if case == Case::StrkWarm {
        snforge_std::store(
            v,
            snforge_std::map_entry_address(selector!("fees_accrued"), [strk().into()].span()),
            [1].span(),
        );
    }
    if case == Case::XstrkGain {
        give_strk(addr(VALIDATOR_REGISTRY), 1_000_000 * ONE);
        start_cheat_block_timestamp_global(start + 11 * DAY);
        vault.poke_rate(xstrk());
    }
    let quote = vault.quote_withdraw(id, token, amount, staker);
    assert!(quote.fee_withdraw != 0);
    assert!((quote.fee_yield != 0) == (case == Case::XstrkGain));
    let msg = winternitz_vault_v2::hashes::vault_withdraw_hash(
        MAINNET_CHAIN_ID, v, id, token, BOB(), amount, quote.received, 0, EXPIRY,
    );
    let sig = signer::sign_sparse(@t, msg);
    start_cheat_caller_address(v, RELAYER());
    if measure {
        vault.withdraw(id, token, BOB(), amount, quote.received, EXPIRY, staker, sig.span());
    }
    stop_cheat_caller_address(v);
}

#[test]
#[fork("MAINNET")]
fn gas_v1_withdraw_strk() {
    v1_withdraw(true);
}
#[test]
#[fork("MAINNET")]
fn gas_v1_withdraw_strk_base() {
    v1_withdraw(false);
}
#[test]
#[fork("MAINNET")]
fn gas_v2_withdraw_strk() {
    v2_withdraw(Case::Strk, true);
}
#[test]
#[fork("MAINNET")]
fn gas_v2_withdraw_strk_base() {
    v2_withdraw(Case::Strk, false);
}
#[test]
#[fork("MAINNET")]
fn gas_v2_withdraw_strk_warm() {
    v2_withdraw(Case::StrkWarm, true);
}
#[test]
#[fork("MAINNET")]
fn gas_v2_withdraw_strk_warm_base() {
    v2_withdraw(Case::StrkWarm, false);
}
#[test]
#[fork("MAINNET")]
fn gas_v2_withdraw_strk_discount() {
    v2_withdraw(Case::StrkDiscount, true);
}
#[test]
#[fork("MAINNET")]
fn gas_v2_withdraw_strk_discount_base() {
    v2_withdraw(Case::StrkDiscount, false);
}
#[test]
#[fork("MAINNET")]
fn gas_v2_withdraw_xstrk() {
    v2_withdraw(Case::Xstrk, true);
}
#[test]
#[fork("MAINNET")]
fn gas_v2_withdraw_xstrk_base() {
    v2_withdraw(Case::Xstrk, false);
}
#[test]
#[fork("MAINNET")]
fn gas_v2_withdraw_xstrk_gain() {
    v2_withdraw(Case::XstrkGain, true);
}
#[test]
#[fork("MAINNET")]
fn gas_v2_withdraw_xstrk_gain_base() {
    v2_withdraw(Case::XstrkGain, false);
}
