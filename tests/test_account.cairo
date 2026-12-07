//! WinternitzAccount tests. The protocol is imitated with cheat codes: caller
//! address zero, transaction version 3, a transaction hash and a signature.

use snforge_std::signature::stark_curve::{StarkCurveKeyPairImpl, StarkCurveSignerImpl};
use snforge_std::signature::{KeyPair, KeyPairTrait, SignerTrait};
use snforge_std::{
    CheatSpan, ContractClassTrait, DeclareResultTrait, EventSpyAssertionsTrait,
    cheat_caller_address, declare, spy_events,
    start_cheat_block_timestamp_global, start_cheat_caller_address, start_cheat_chain_id,
    start_cheat_chain_id_global, start_cheat_signature, start_cheat_transaction_hash,
    start_cheat_transaction_version, stop_cheat_caller_address,
};
use starknet::account::Call;
use starknet::{ContractAddress, VALIDATED};
use winternitz::account::WinternitzAccount;
use winternitz::hashes;
use winternitz::interfaces::{
    IWinternitzAccountDispatcher, IWinternitzAccountDispatcherTrait,
    IWinternitzAccountSafeDispatcher, IWinternitzAccountSafeDispatcherTrait, Mode,
};
use crate::mocks::{IMintableDispatcher, IMintableDispatcherTrait};
use crate::signer;
use crate::signer::Tree;
use crate::utils::{
    ALICE, BOB, CHAIN_ID, OTHER_CHAIN_ID, addr, balance, deploy_mock_token, expect_err, tree_a,
    tree_b, tree_c, tree_h4,
};
use crate::vectors::basic;

const TX_V3: felt252 = 3;
const TX_V3_QUERY: felt252 = 0x100000000000000000000000000000003;
const SEVEN_DAYS: u64 = 604800;

fn GUARDIAN() -> ContractAddress {
    addr('guardian')
}

fn ec_key() -> KeyPair<felt252, felt252> {
    KeyPairTrait::<felt252, felt252>::from_secret_key('ec secret one')
}

fn other_ec_key() -> KeyPair<felt252, felt252> {
    KeyPairTrait::<felt252, felt252>::from_secret_key('ec secret two')
}

fn account_calldata(ec_public_key: felt252, tree: Option<@Tree>, mode: Mode) -> Array<felt252> {
    let mut calldata = array![ec_public_key];
    match tree {
        Some(tree) => {
            calldata.append(*tree.pub_seed);
            calldata.append(*tree.root);
            calldata.append((*tree.h).into());
        },
        None => {
            calldata.append(0);
            calldata.append(0);
            calldata.append(0);
        },
    }
    mode.serialize(ref calldata);
    calldata
}

fn deploy(ec_public_key: felt252, tree: Option<@Tree>, mode: Mode) -> ContractAddress {
    start_cheat_chain_id_global(CHAIN_ID);
    let class = declare("WinternitzAccount").unwrap().contract_class();
    let (address, _) = class.deploy(@account_calldata(ec_public_key, tree, mode)).unwrap();
    address
}

fn account(address: ContractAddress) -> IWinternitzAccountDispatcher {
    IWinternitzAccountDispatcher { contract_address: address }
}

fn safe(address: ContractAddress) -> IWinternitzAccountSafeDispatcher {
    IWinternitzAccountSafeDispatcher { contract_address: address }
}

fn ec_sig(key: KeyPair<felt252, felt252>, hash: felt252) -> Array<felt252> {
    let (r, s) = key.sign(hash).unwrap();
    array![r, s]
}

/// PQ part over the account transaction hash for the test chain.
fn pq_sig(tree: @Tree, leaf: u32, address: ContractAddress, tx_hash: felt252) -> Array<felt252> {
    signer::sign(tree, leaf, hashes::account_tx_hash(CHAIN_ID, address, tx_hash))
}

fn dual_sig(
    key: KeyPair<felt252, felt252>,
    tree: @Tree,
    leaf: u32,
    address: ContractAddress,
    tx_hash: felt252,
) -> Array<felt252> {
    let mut out = ec_sig(key, tx_hash);
    for x in pq_sig(tree, leaf, address, tx_hash) {
        out.append(x);
    }
    out
}

fn as_protocol(address: ContractAddress, version: felt252, tx_hash: felt252, sig: Span<felt252>) {
    start_cheat_caller_address(address, addr(0));
    start_cheat_transaction_version(address, version);
    start_cheat_transaction_hash(address, tx_hash);
    start_cheat_signature(address, sig);
}

#[feature("safe_dispatcher")]
fn validate_v(
    address: ContractAddress,
    calls: Array<Call>,
    tx_hash: felt252,
    sig: Span<felt252>,
    version: felt252,
) -> Result<felt252, Array<felt252>> {
    as_protocol(address, version, tx_hash, sig);
    let result = safe(address).__validate__(calls);
    stop_cheat_caller_address(address);
    result
}

fn validate(
    address: ContractAddress, calls: Array<Call>, tx_hash: felt252, sig: Span<felt252>,
) -> Result<felt252, Array<felt252>> {
    validate_v(address, calls, tx_hash, sig, TX_V3)
}

#[feature("safe_dispatcher")]
fn execute(address: ContractAddress, calls: Array<Call>) -> Result<Array<Span<felt252>>, Array<felt252>> {
    // Only the outer call comes from the protocol. Calls the account makes to
    // itself during execution must see the account as caller.
    cheat_caller_address(address, addr(0), CheatSpan::TargetCalls(1));
    start_cheat_transaction_version(address, TX_V3);
    safe(address).__execute__(calls)
}

fn ok(result: Result<felt252, Array<felt252>>) {
    match result {
        Ok(value) => assert_eq!(value, VALIDATED),
        Err(data) => panic!("validation failed: {:?}", data),
    }
}

fn plain_call() -> Array<Call> {
    array![Call { to: addr('somewhere'), selector: selector!("do_something"), calldata: [].span() }]
}

fn self_call(address: ContractAddress, selector: felt252, calldata: Span<felt252>) -> Array<Call> {
    array![Call { to: address, selector, calldata }]
}

fn rotate_call(address: ContractAddress, tree: @Tree) -> Array<Call> {
    self_call(
        address,
        selector!("rotate_pq_root"),
        array![*tree.pub_seed, *tree.root, (*tree.h).into()].span(),
    )
}

fn set_mode_call(address: ContractAddress, mode: Mode) -> Array<Call> {
    let mut calldata = array![];
    mode.serialize(ref calldata);
    self_call(address, selector!("set_mode"), calldata.span())
}

// ---------------------------------------------------------------------------
// construction
// ---------------------------------------------------------------------------

#[test]
fn constructor_stores_keys_and_mode() {
    let key = ec_key();
    let tree = tree_a();
    let mut spy = spy_events();
    let a = deploy(key.public_key, Some(@tree), Mode::Dual);
    let acc = account(a);
    assert_eq!(acc.get_mode(), Mode::Dual);
    assert_eq!(acc.get_ec_public_key(), key.public_key);
    let pq = acc.get_pq_key();
    assert_eq!(pq.pub_seed, tree.pub_seed);
    assert_eq!(pq.root, tree.root);
    assert_eq!(pq.h, 2);
    assert_eq!(pq.next_leaf, 0);
    assert_eq!(pq.leaves_left, 4);
    assert!(!acc.is_low());
    assert_eq!(acc.get_guardian(), addr(0));
    assert_eq!(acc.get_pending_recovery().ready_at, 0);
    assert_eq!(acc.get_recovery_delay(), SEVEN_DAYS);
    spy
        .assert_emitted(
            @array![
                (
                    a,
                    WinternitzAccount::Event::AccountCreated(
                        WinternitzAccount::AccountCreated {
                            ec_public_key: key.public_key,
                            pq_pub_seed: tree.pub_seed,
                            pq_root: tree.root,
                            pq_h: 2,
                            mode: Mode::Dual,
                        },
                    ),
                ),
            ],
        );
}

#[test]
fn constructor_rejects_modes_without_their_keys() {
    let key = ec_key();
    let tree = tree_a();
    let class = declare("WinternitzAccount").unwrap().contract_class();
    // Dual and PqOnly need a PQ key
    expect_err(
        class.deploy(@account_calldata(key.public_key, None, Mode::Dual)), 'Account: no PQ key',
    );
    expect_err(
        class.deploy(@account_calldata(key.public_key, None, Mode::PqOnly)), 'Account: no PQ key',
    );
    // EcOnly and Dual need an EC key
    expect_err(class.deploy(@account_calldata(0, Some(@tree), Mode::Dual)), 'Account: no EC key');
    expect_err(class.deploy(@account_calldata(0, None, Mode::EcOnly)), 'Account: no EC key');
    // bad height, half empty PQ key
    expect_err(
        class.deploy(@array![key.public_key, 1, 2, 1, 1]), 'Account: h out of range',
    );
    expect_err(class.deploy(@array![key.public_key, 1, 2, 21, 1]), 'Account: h out of range');
    expect_err(class.deploy(@array![key.public_key, 1, 0, 2, 0]), 'Account: no PQ key');
    // PqOnly without an EC key is allowed
    class.deploy(@account_calldata(0, Some(@tree), Mode::PqOnly)).unwrap();
}

#[test]
fn supports_src5_and_src6() {
    let a = deploy(ec_key().public_key, None, Mode::EcOnly);
    let acc = account(a);
    assert!(acc.supports_interface(0x3f918d17e5ee77373b56385708f855659a07f75997f365cf87748628532a055));
    assert!(acc.supports_interface(0x2ceccef7f994940b3962a6c67e0ba4fcd37df7d131417c604f91e03caecc1cd));
    assert!(!acc.supports_interface(0x1234));
}

// ---------------------------------------------------------------------------
// __validate__ per mode
// ---------------------------------------------------------------------------

#[test]
fn ec_only_validates_with_ec_signature() {
    let key = ec_key();
    let a = deploy(key.public_key, None, Mode::EcOnly);
    ok(validate(a, plain_call(), 'tx 1', ec_sig(key, 'tx 1').span()));
    // wrong signer
    expect_err(
        validate(a, plain_call(), 'tx 1', ec_sig(other_ec_key(), 'tx 1').span()),
        'Account: invalid EC signature',
    );
    // signature over another hash
    expect_err(
        validate(a, plain_call(), 'tx 2', ec_sig(key, 'tx 1').span()),
        'Account: invalid EC signature',
    );
    // wrong lengths
    expect_err(validate(a, plain_call(), 'tx 1', [].span()), 'Account: bad signature length');
    expect_err(validate(a, plain_call(), 'tx 1', [1].span()), 'Account: bad signature length');
    expect_err(validate(a, plain_call(), 'tx 1', [1, 2, 3].span()), 'Account: bad signature length');
}

#[test]
fn dual_needs_both_signatures() {
    let key = ec_key();
    let tree = tree_a();
    let a = deploy(key.public_key, Some(@tree), Mode::Dual);
    let acc = account(a);
    let tx = 'tx 1';
    let good = dual_sig(key, @tree, 0, a, tx);
    assert_eq!(good.len(), 2 + 66 + 2);
    assert_eq!(acc.get_tx_message_hash(tx), hashes::account_tx_hash(CHAIN_ID, a, tx));

    // EC alone
    expect_err(
        validate(a, plain_call(), tx, ec_sig(key, tx).span()), 'Account: bad signature length',
    );
    // PQ alone
    expect_err(
        validate(a, plain_call(), tx, pq_sig(@tree, 0, a, tx).span()),
        'Account: invalid EC signature',
    );
    // good PQ, EC from another key
    let mut wrong_ec = ec_sig(other_ec_key(), tx);
    for x in pq_sig(@tree, 0, a, tx) {
        wrong_ec.append(x);
    }
    expect_err(validate(a, plain_call(), tx, wrong_ec.span()), 'Account: invalid EC signature');
    // good EC, PQ from another tree
    let stranger = tree_b();
    let mut wrong_pq = ec_sig(key, tx);
    for x in pq_sig(@stranger, 0, a, tx) {
        wrong_pq.append(x);
    }
    expect_err(validate(a, plain_call(), tx, wrong_pq.span()), 'Account: invalid PQ signature');
    // good EC, PQ over the raw tx hash instead of the section 9 hash
    let mut raw = ec_sig(key, tx);
    for x in signer::sign(@tree, 0, tx) {
        raw.append(x);
    }
    expect_err(validate(a, plain_call(), tx, raw.span()), 'Account: invalid PQ signature');
    // good signature, other transaction
    expect_err(validate(a, plain_call(), 'tx 2', good.span()), 'Account: invalid EC signature');
    // truncated and padded
    expect_err(
        validate(a, plain_call(), tx, good.span().slice(0, 69)), 'Account: bad signature length',
    );
    assert_eq!(acc.get_pq_key().next_leaf, 0);

    // the real thing
    let mut spy = spy_events();
    ok(validate(a, plain_call(), tx, good.span()));
    assert_eq!(acc.get_pq_key().next_leaf, 1);
    assert_eq!(acc.get_pq_key().leaves_left, 3);
    spy
        .assert_emitted(
            @array![
                (
                    a,
                    WinternitzAccount::Event::PqLeafUsed(
                        WinternitzAccount::PqLeafUsed { leaf: 0, next_leaf: 1 },
                    ),
                ),
            ],
        );
}

#[test]
fn pq_only_needs_only_the_pq_signature() {
    let tree = tree_a();
    let a = deploy(0, Some(@tree), Mode::PqOnly);
    let tx = 'tx 1';
    // an EC style signature is not accepted
    expect_err(
        validate(a, plain_call(), tx, ec_sig(ec_key(), tx).span()), 'Account: bad signature length',
    );
    // the dual layout is not accepted either
    expect_err(
        validate(a, plain_call(), tx, dual_sig(ec_key(), @tree, 0, a, tx).span()),
        'Account: bad signature length',
    );
    ok(validate(a, plain_call(), tx, pq_sig(@tree, 0, a, tx).span()));
    assert_eq!(account(a).get_pq_key().next_leaf, 1);
}

#[test]
fn pq_signature_is_bound_to_chain_and_account() {
    let key = ec_key();
    let tree = tree_a();
    let a = deploy(0, Some(@tree), Mode::PqOnly);
    let b = deploy(0, Some(@tree), Mode::PqOnly);
    let _ = key;
    let tx = 'tx 1';
    let for_a = pq_sig(@tree, 0, a, tx);
    // same tree, same tx hash, other account
    expect_err(validate(b, plain_call(), tx, for_a.span()), 'Account: invalid PQ signature');
    // other chain
    start_cheat_chain_id(a, OTHER_CHAIN_ID);
    expect_err(validate(a, plain_call(), tx, for_a.span()), 'Account: invalid PQ signature');
    start_cheat_chain_id(a, CHAIN_ID);
    ok(validate(a, plain_call(), tx, for_a.span()));
}

#[test]
fn leaf_is_consumed_in_validate_and_cannot_be_reused() {
    let key = ec_key();
    let tree = tree_a();
    let a = deploy(key.public_key, Some(@tree), Mode::Dual);
    let acc = account(a);
    // skip ahead to leaf 1
    ok(validate(a, plain_call(), 'tx 1', dual_sig(key, @tree, 1, a, 'tx 1').span()));
    assert_eq!(acc.get_pq_key().next_leaf, 2);
    // leaf 1 again for another transaction
    expect_err(
        validate(a, plain_call(), 'tx 2', dual_sig(key, @tree, 1, a, 'tx 2').span()),
        'Account: leaf already used',
    );
    // the skipped leaf 0 is gone as well
    expect_err(
        validate(a, plain_call(), 'tx 2', dual_sig(key, @tree, 0, a, 'tx 2').span()),
        'Account: leaf already used',
    );
    // leaf 2 works
    ok(validate(a, plain_call(), 'tx 2', dual_sig(key, @tree, 2, a, 'tx 2').span()));
    assert_eq!(acc.get_pq_key().next_leaf, 3);
    // out of range leaf
    let bad = signer::tamper(dual_sig(key, @tree, 2, a, 'tx 3').span(), 2, 2);
    expect_err(validate(a, plain_call(), 'tx 3', bad.span()), 'Account: leaf out of range');
}

#[test]
fn validate_rejects_wrong_caller_and_version() {
    let key = ec_key();
    let a = deploy(key.public_key, None, Mode::EcOnly);
    let sig = ec_sig(key, 'tx 1');
    // v1 and v0 transactions
    expect_err(
        validate_v(a, plain_call(), 'tx 1', sig.span(), 1), 'Account: invalid tx version',
    );
    expect_err(
        validate_v(a, plain_call(), 'tx 1', sig.span(), 0), 'Account: invalid tx version',
    );
    expect_err(
        validate_v(a, plain_call(), 'tx 1', sig.span(), 0x100000000000000000000000000000001),
        'Account: invalid tx version',
    );
    ok(validate_v(a, plain_call(), 'tx 1', sig.span(), TX_V3_QUERY));
}

#[test]
#[feature("safe_dispatcher")]
fn protocol_entry_points_reject_contract_callers() {
    let key = ec_key();
    let a = deploy(key.public_key, None, Mode::EcOnly);
    start_cheat_transaction_version(a, TX_V3);
    start_cheat_transaction_hash(a, 'tx 1');
    start_cheat_signature(a, ec_sig(key, 'tx 1').span());
    start_cheat_caller_address(a, ALICE());
    expect_err(safe(a).__validate__(plain_call()), 'Account: invalid caller');
    expect_err(safe(a).__execute__(plain_call()), 'Account: invalid caller');
    expect_err(safe(a).__validate_declare__('class'), 'Account: invalid caller');
    expect_err(
        safe(a).__validate_deploy__('class', 'salt', key.public_key, 0, 0, 0, Mode::EcOnly),
        'Account: invalid caller',
    );
    // the account calling itself is not the protocol either
    start_cheat_caller_address(a, a);
    expect_err(safe(a).__execute__(plain_call()), 'Account: invalid caller');
}

#[test]
#[feature("safe_dispatcher")]
fn execute_rejects_old_transaction_versions() {
    let a = deploy(ec_key().public_key, None, Mode::EcOnly);
    start_cheat_caller_address(a, addr(0));
    start_cheat_transaction_version(a, 1);
    expect_err(safe(a).__execute__(plain_call()), 'Account: invalid tx version');
    start_cheat_transaction_version(a, 0);
    expect_err(safe(a).__execute__(plain_call()), 'Account: invalid tx version');
}

#[test]
fn query_version_tolerates_a_dummy_pq_part_only() {
    let key = ec_key();
    let tree = tree_a();
    let a = deploy(key.public_key, Some(@tree), Mode::Dual);
    let tx = 'estimate';
    // [r, s] valid, PQ part: the next leaf index followed by zeros
    let mut dummy = ec_sig(key, tx);
    dummy.append(0);
    for _ in 0..67_u32 {
        dummy.append(0);
    }
    // a real transaction with that signature is refused
    expect_err(validate(a, plain_call(), tx, dummy.span()), 'Account: invalid PQ signature');
    // the query version accepts it, so fees can be estimated without a leaf
    ok(validate_v(a, plain_call(), tx, dummy.span(), TX_V3_QUERY));
    // the EC part and the shape are still checked for queries
    let mut bad_ec = array![1, 2];
    for _ in 0..68_u32 {
        bad_ec.append(0);
    }
    expect_err(
        validate_v(a, plain_call(), tx, bad_ec.span(), TX_V3_QUERY),
        'Account: invalid EC signature',
    );
    expect_err(
        validate_v(a, plain_call(), tx, dummy.span().slice(0, 60), TX_V3_QUERY),
        'Account: bad signature length',
    );
}

// ---------------------------------------------------------------------------
// __execute__
// ---------------------------------------------------------------------------

#[test]
fn execute_runs_calls_and_returns_results() {
    let key = ec_key();
    let a = deploy(key.public_key, None, Mode::EcOnly);
    let token = deploy_mock_token();
    IMintableDispatcher { contract_address: token }.mint(a, 1000);
    let mut transfer = array![];
    BOB().serialize(ref transfer);
    300_u256.serialize(ref transfer);
    let mut balance_of = array![];
    BOB().serialize(ref balance_of);
    let calls = array![
        Call { to: token, selector: selector!("transfer"), calldata: transfer.span() },
        Call { to: token, selector: selector!("balance_of"), calldata: balance_of.span() },
    ];
    let results = execute(a, calls).unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(*results.at(0), [1].span());
    assert_eq!(*results.at(1), [300, 0].span());
    assert_eq!(balance(token, BOB()), 300);
    assert_eq!(balance(token, a), 700);
}

// ---------------------------------------------------------------------------
// privileged calls
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn key_management_is_only_callable_by_the_account() {
    let key = ec_key();
    let tree = tree_a();
    let a = deploy(key.public_key, Some(@tree), Mode::Dual);
    for caller in array![ALICE(), GUARDIAN(), addr(0)] {
        start_cheat_caller_address(a, caller);
        expect_err(safe(a).rotate_pq_root(1, 2, 2), 'Account: only self');
        expect_err(safe(a).set_mode(Mode::EcOnly), 'Account: only self');
        expect_err(safe(a).set_ec_public_key(1), 'Account: only self');
        expect_err(safe(a).set_guardian(ALICE()), 'Account: only self');
        expect_err(safe(a).cancel_recovery(), 'Account: only self');
    }
}

#[test]
fn ec_only_escalates_to_both_keys_for_privileged_calls() {
    let key = ec_key();
    let tree = tree_a();
    let new_tree = tree_b();
    // EcOnly, but a PQ key is set.
    let a = deploy(key.public_key, Some(@tree), Mode::EcOnly);
    let acc = account(a);

    // ordinary calls: EC is enough, no leaf is used
    ok(validate(a, plain_call(), 'tx 1', ec_sig(key, 'tx 1').span()));
    assert_eq!(acc.get_pq_key().next_leaf, 0);

    // every privileged selector, alone or hidden in a multicall, needs both
    let mut hidden = plain_call();
    hidden.append(*set_mode_call(a, Mode::Dual).at(0));
    hidden.append(*plain_call().at(0));
    let privileged: Array<Array<Call>> = array![
        rotate_call(a, @new_tree), set_mode_call(a, Mode::Dual), set_mode_call(a, Mode::EcOnly),
        self_call(a, selector!("set_ec_public_key"), [5].span()),
        self_call(a, selector!("set_guardian"), [6].span()), hidden,
    ];
    for calls in privileged {
        expect_err(
            validate(a, calls, 'tx 2', ec_sig(key, 'tx 2').span()), 'Account: bad signature length',
        );
    }
    assert_eq!(acc.get_pq_key().next_leaf, 0);

    // the same selector on another contract is not privileged
    let elsewhere = array![
        Call { to: ALICE(), selector: selector!("set_mode"), calldata: [1].span() },
    ];
    ok(validate(a, elsewhere, 'tx 2', ec_sig(key, 'tx 2').span()));

    // with both signatures the privileged call validates, and uses a leaf
    ok(
        validate(
            a, set_mode_call(a, Mode::Dual), 'tx 3', dual_sig(key, @tree, 0, a, 'tx 3').span(),
        ),
    );
    assert_eq!(acc.get_pq_key().next_leaf, 1);
    // a wrong PQ part does not pass
    let mut forged = ec_sig(key, 'tx 4');
    for x in pq_sig(@new_tree, 1, a, 'tx 4') {
        forged.append(x);
    }
    expect_err(
        validate(a, rotate_call(a, @new_tree), 'tx 4', forged.span()),
        'Account: invalid PQ signature',
    );
}

#[test]
fn ec_only_without_pq_key_can_install_the_first_tree() {
    let key = ec_key();
    let tree = tree_a();
    let a = deploy(key.public_key, None, Mode::EcOnly);
    let acc = account(a);
    // no PQ key yet: there is nothing to prove against, EC is enough
    ok(validate(a, rotate_call(a, @tree), 'tx 1', ec_sig(key, 'tx 1').span()));
    execute(a, rotate_call(a, @tree)).unwrap();
    assert_eq!(acc.get_pq_key().root, tree.root);
    // but the mode cannot be raised without a PQ key
    let b = deploy(key.public_key, None, Mode::EcOnly);
    ok(validate(b, set_mode_call(b, Mode::Dual), 'tx 1', ec_sig(key, 'tx 1').span()));
    expect_err(execute(b, set_mode_call(b, Mode::Dual)), 'Account: no PQ key');
    expect_err(execute(b, set_mode_call(b, Mode::PqOnly)), 'Account: no PQ key');

    // now that a tree is set, going to Dual needs both, which proves the tree works
    expect_err(
        validate(a, set_mode_call(a, Mode::Dual), 'tx 2', ec_sig(key, 'tx 2').span()),
        'Account: bad signature length',
    );
    ok(
        validate(
            a, set_mode_call(a, Mode::Dual), 'tx 2', dual_sig(key, @tree, 0, a, 'tx 2').span(),
        ),
    );
    execute(a, set_mode_call(a, Mode::Dual)).unwrap();
    assert_eq!(acc.get_mode(), Mode::Dual);
}

#[test]
fn mode_changes_follow_the_rules() {
    let key = ec_key();
    let tree = tree_a();
    let a = deploy(key.public_key, Some(@tree), Mode::Dual);
    let acc = account(a);

    // Dual -> EcOnly: EC alone and PQ alone are both refused
    let weaken = set_mode_call(a, Mode::EcOnly);
    expect_err(
        validate(a, set_mode_call(a, Mode::EcOnly), 't1', ec_sig(key, 't1').span()),
        'Account: bad signature length',
    );
    expect_err(
        validate(a, set_mode_call(a, Mode::EcOnly), 't1', pq_sig(@tree, 0, a, 't1').span()),
        'Account: invalid EC signature',
    );
    // Dual -> PqOnly with both
    ok(
        validate(
            a, set_mode_call(a, Mode::PqOnly), 't1', dual_sig(key, @tree, 0, a, 't1').span(),
        ),
    );
    let mut spy = spy_events();
    execute(a, set_mode_call(a, Mode::PqOnly)).unwrap();
    assert_eq!(acc.get_mode(), Mode::PqOnly);
    spy
        .assert_emitted(
            @array![
                (
                    a,
                    WinternitzAccount::Event::ModeChanged(
                        WinternitzAccount::ModeChanged {
                            old_mode: Mode::Dual, new_mode: Mode::PqOnly,
                        },
                    ),
                ),
            ],
        );

    // PqOnly -> anything: the EC key alone can do nothing
    expect_err(
        validate(a, set_mode_call(a, Mode::EcOnly), 't2', ec_sig(key, 't2').span()),
        'Account: bad signature length',
    );
    // PQ alone is enough
    ok(validate(a, weaken, 't2', pq_sig(@tree, 1, a, 't2').span()));
    execute(a, set_mode_call(a, Mode::EcOnly)).unwrap();
    assert_eq!(acc.get_mode(), Mode::EcOnly);
}

#[test]
fn set_ec_public_key_replaces_the_key() {
    let key = ec_key();
    let new_key = other_ec_key();
    let tree = tree_a();
    let a = deploy(key.public_key, Some(@tree), Mode::Dual);
    let acc = account(a);
    let calls = self_call(a, selector!("set_ec_public_key"), [new_key.public_key].span());
    ok(validate(a, calls, 't1', dual_sig(key, @tree, 0, a, 't1').span()));
    let mut spy = spy_events();
    execute(a, self_call(a, selector!("set_ec_public_key"), [new_key.public_key].span())).unwrap();
    assert_eq!(acc.get_ec_public_key(), new_key.public_key);
    spy
        .assert_emitted(
            @array![
                (
                    a,
                    WinternitzAccount::Event::EcPublicKeyChanged(
                        WinternitzAccount::EcPublicKeyChanged {
                            old_public_key: key.public_key, new_public_key: new_key.public_key,
                        },
                    ),
                ),
            ],
        );
    // old EC key is out, new one is in
    expect_err(
        validate(a, plain_call(), 't2', dual_sig(key, @tree, 1, a, 't2').span()),
        'Account: invalid EC signature',
    );
    ok(validate(a, plain_call(), 't2', dual_sig(new_key, @tree, 1, a, 't2').span()));
    // a mode that needs the EC key cannot have it removed
    expect_err(
        execute(a, self_call(a, selector!("set_ec_public_key"), [0].span())), 'Account: no EC key',
    );
}

// ---------------------------------------------------------------------------
// rotation and the last leaf
// ---------------------------------------------------------------------------

#[test]
fn rotate_pq_root_installs_new_tree() {
    let key = ec_key();
    let tree = tree_a();
    let new_tree = tree_b();
    let a = deploy(key.public_key, Some(@tree), Mode::Dual);
    let acc = account(a);
    ok(validate(a, plain_call(), 't0', dual_sig(key, @tree, 0, a, 't0').span()));
    ok(validate(a, rotate_call(a, @new_tree), 't1', dual_sig(key, @tree, 1, a, 't1').span()));
    let mut spy = spy_events();
    execute(a, rotate_call(a, @new_tree)).unwrap();
    let pq = acc.get_pq_key();
    assert_eq!(pq.pub_seed, new_tree.pub_seed);
    assert_eq!(pq.root, new_tree.root);
    assert_eq!(pq.next_leaf, 0);
    spy
        .assert_emitted(
            @array![
                (
                    a,
                    WinternitzAccount::Event::PqRootRotated(
                        WinternitzAccount::PqRootRotated {
                            old_root: tree.root,
                            new_pub_seed: new_tree.pub_seed,
                            new_root: new_tree.root,
                            new_h: 2,
                        },
                    ),
                ),
            ],
        );
    // old tree is out, new tree is in
    expect_err(
        validate(a, plain_call(), 't2', dual_sig(key, @tree, 2, a, 't2').span()),
        'Account: invalid PQ signature',
    );
    ok(validate(a, plain_call(), 't2', dual_sig(key, @new_tree, 0, a, 't2').span()));

    // a used tree can never come back: not the current one, not an old one
    expect_err(execute(a, rotate_call(a, @new_tree)), 'Account: tree already used');
    expect_err(execute(a, rotate_call(a, @tree)), 'Account: tree already used');
    expect_err(
        execute(a, self_call(a, selector!("rotate_pq_root"), [1, 2, 1].span())),
        'Account: h out of range',
    );
    expect_err(
        execute(a, self_call(a, selector!("rotate_pq_root"), [1, 0, 2].span())),
        'Account: root is zero',
    );
}

#[test]
fn last_leaf_only_signs_a_rotation_and_is_not_burned_by_it() {
    let tree = tree_a();
    let new_tree = tree_b();
    let a = deploy(0, Some(@tree), Mode::PqOnly);
    let acc = account(a);
    // use leaves 0, 1, 2
    for leaf in 0..3_u32 {
        let tx: felt252 = leaf.into() + 100;
        ok(validate(a, plain_call(), tx, pq_sig(@tree, leaf, a, tx).span()));
    }
    assert_eq!(acc.get_pq_key().next_leaf, 3);
    assert_eq!(acc.get_pq_key().leaves_left, 1);

    // the last leaf does not sign ordinary calls
    expect_err(
        validate(a, plain_call(), 't', pq_sig(@tree, 3, a, 't').span()),
        'Account: last leaf rotates only',
    );
    // nor a rotation bundled with something else
    let mut bundled = rotate_call(a, @new_tree);
    bundled.append(*plain_call().at(0));
    expect_err(
        validate(a, bundled, 't', pq_sig(@tree, 3, a, 't').span()),
        'Account: last leaf rotates only',
    );
    // nor a rotation that would be refused when executed
    expect_err(
        validate(a, rotate_call(a, @tree), 't', pq_sig(@tree, 3, a, 't').span()),
        'Account: last leaf rotates only',
    );
    expect_err(
        validate(
            a,
            self_call(a, selector!("rotate_pq_root"), [1, 2, 99].span()),
            't',
            pq_sig(@tree, 3, a, 't').span(),
        ),
        'Account: last leaf rotates only',
    );
    // nor another privileged call
    expect_err(
        validate(a, set_mode_call(a, Mode::PqOnly), 't', pq_sig(@tree, 3, a, 't').span()),
        'Account: last leaf rotates only',
    );
    // nor a declare
    as_protocol(a, TX_V3, 't', pq_sig(@tree, 3, a, 't').span());
    expect_declare_fails(a, 'Account: last leaf rotates only');

    // a single valid rotation is accepted
    ok(validate(a, rotate_call(a, @new_tree), 't', pq_sig(@tree, 3, a, 't').span()));
    // The counter did not move. If the execution phase failed now, the same
    // leaf could still sign another rotation, so the account is never stuck.
    assert_eq!(acc.get_pq_key().next_leaf, 3);
    ok(validate(a, rotate_call(a, @new_tree), 't again', pq_sig(@tree, 3, a, 't again').span()));

    execute(a, rotate_call(a, @new_tree)).unwrap();
    assert_eq!(acc.get_pq_key().root, new_tree.root);
    assert_eq!(acc.get_pq_key().next_leaf, 0);
    assert_eq!(acc.get_pq_key().leaves_left, 4);
    ok(validate(a, plain_call(), 'u', pq_sig(@new_tree, 0, a, 'u').span()));
}

#[feature("safe_dispatcher")]
fn expect_declare_fails(a: ContractAddress, reason: felt252) {
    expect_err(safe(a).__validate_declare__('class hash'), reason);
}

#[test]
fn key_tree_low_event_at_90_percent() {
    let tree = tree_h4();
    let a = deploy(0, Some(@tree), Mode::PqOnly);
    let acc = account(a);
    let mut spy = spy_events();
    ok(validate(a, plain_call(), 't1', pq_sig(@tree, 13, a, 't1').span()));
    assert_eq!(acc.get_pq_key().next_leaf, 14);
    assert!(!acc.is_low());
    spy
        .assert_not_emitted(
            @array![
                (
                    a,
                    WinternitzAccount::Event::KeyTreeLow(
                        WinternitzAccount::KeyTreeLow { next_leaf: 14, leaves_left: 2 },
                    ),
                ),
            ],
        );
    ok(validate(a, plain_call(), 't2', pq_sig(@tree, 14, a, 't2').span()));
    assert!(acc.is_low());
    spy
        .assert_emitted(
            @array![
                (
                    a,
                    WinternitzAccount::Event::KeyTreeLow(
                        WinternitzAccount::KeyTreeLow { next_leaf: 15, leaves_left: 1 },
                    ),
                ),
            ],
        );
}

// ---------------------------------------------------------------------------
// declare and deploy validation
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn validate_declare_follows_the_mode() {
    let key = ec_key();
    let tree = tree_a();
    let a = deploy(key.public_key, Some(@tree), Mode::Dual);
    as_protocol(a, TX_V3, 'declare tx', ec_sig(key, 'declare tx').span());
    expect_err(safe(a).__validate_declare__('class hash'), 'Account: bad signature length');
    as_protocol(a, TX_V3, 'declare tx', dual_sig(key, @tree, 0, a, 'declare tx').span());
    assert_eq!(safe(a).__validate_declare__('class hash').unwrap(), VALIDATED);
    assert_eq!(account(a).get_pq_key().next_leaf, 1);
}

#[test]
#[feature("safe_dispatcher")]
fn validate_deploy_needs_a_signature_for_the_constructor_mode() {
    let key = ec_key();
    let tree = tree_a();
    // Dual: the deploy transaction carries both signatures
    let a = deploy(key.public_key, Some(@tree), Mode::Dual);
    let tx = 'deploy tx';
    as_protocol(a, TX_V3, tx, ec_sig(key, tx).span());
    expect_err(
        safe(a).__validate_deploy__('class', 'salt', key.public_key, tree.pub_seed, tree.root, 2, Mode::Dual),
        'Account: bad signature length',
    );
    as_protocol(a, TX_V3, tx, dual_sig(key, @tree, 0, a, tx).span());
    assert_eq!(
        safe(a)
            .__validate_deploy__(
                'class', 'salt', key.public_key, tree.pub_seed, tree.root, 2, Mode::Dual,
            )
            .unwrap(),
        VALIDATED,
    );
    assert_eq!(account(a).get_pq_key().next_leaf, 1);

    // EcOnly: [r, s]
    let b = deploy(key.public_key, None, Mode::EcOnly);
    as_protocol(b, TX_V3, tx, ec_sig(key, tx).span());
    assert_eq!(
        safe(b).__validate_deploy__('class', 'salt', key.public_key, 0, 0, 0, Mode::EcOnly).unwrap(),
        VALIDATED,
    );
    as_protocol(b, TX_V3, tx, ec_sig(other_ec_key(), tx).span());
    expect_err(
        safe(b).__validate_deploy__('class', 'salt', key.public_key, 0, 0, 0, Mode::EcOnly),
        'Account: invalid EC signature',
    );

    // PqOnly: the PQ signature alone
    let c = deploy(0, Some(@tree), Mode::PqOnly);
    as_protocol(c, TX_V3, tx, pq_sig(@tree, 0, c, tx).span());
    assert_eq!(
        safe(c)
            .__validate_deploy__('class', 'salt', 0, tree.pub_seed, tree.root, 2, Mode::PqOnly)
            .unwrap(),
        VALIDATED,
    );
}

// ---------------------------------------------------------------------------
// is_valid_signature
// ---------------------------------------------------------------------------

fn offchain_pq(tree: @Tree, leaf: u32, a: ContractAddress, hash: felt252) -> Array<felt252> {
    signer::sign(tree, leaf, hashes::account_msg_hash(CHAIN_ID, a, hash))
}

#[test]
fn is_valid_signature_follows_the_mode_and_uses_no_leaf() {
    let key = ec_key();
    let tree = tree_a();
    let hash = 'some typed data hash';

    // EcOnly
    let a = deploy(key.public_key, Some(@tree), Mode::EcOnly);
    assert_eq!(account(a).is_valid_signature(hash, ec_sig(key, hash)), VALIDATED);
    assert_eq!(account(a).is_valid_signature(hash, ec_sig(other_ec_key(), hash)), 0);
    assert_eq!(account(a).is_valid_signature('other', ec_sig(key, hash)), 0);
    assert_eq!(account(a).is_valid_signature(hash, array![]), 0);
    assert_eq!(account(a).is_valid_signature(hash, array![1]), 0);

    // Dual
    let b = deploy(key.public_key, Some(@tree), Mode::Dual);
    let acc = account(b);
    assert_eq!(
        acc.get_offchain_message_hash(hash), hashes::account_msg_hash(CHAIN_ID, b, hash),
    );
    let mut good = ec_sig(key, hash);
    for x in offchain_pq(@tree, 0, b, hash) {
        good.append(x);
    }
    assert_eq!(acc.is_valid_signature(hash, good.clone()), VALIDATED);
    // a view: nothing was consumed, it stays valid
    assert_eq!(acc.get_pq_key().next_leaf, 0);
    assert_eq!(acc.is_valid_signature(hash, good.clone()), VALIDATED);
    assert_eq!(acc.is_valid_signature('other', good.clone()), 0);
    assert_eq!(acc.is_valid_signature(hash, ec_sig(key, hash)), 0);
    assert_eq!(acc.is_valid_signature(hash, offchain_pq(@tree, 0, b, hash)), 0);
    assert_eq!(acc.is_valid_signature(hash, signer::tamper(good.span(), 40, 1)), 0);
    assert_eq!(acc.is_valid_signature(hash, array![]), 0);
    // A transaction signature over the same hash is not a message signature:
    // the two domains are separate.
    assert_eq!(acc.is_valid_signature(hash, dual_sig(key, @tree, 0, b, hash)), 0);
    // and the other way around
    expect_err(validate(b, plain_call(), hash, good.span()), 'Account: invalid PQ signature');

    // PqOnly
    let c = deploy(0, Some(@tree), Mode::PqOnly);
    assert_eq!(account(c).is_valid_signature(hash, offchain_pq(@tree, 1, c, hash)), VALIDATED);
    assert_eq!(account(c).is_valid_signature(hash, offchain_pq(@tree, 1, b, hash)), 0);
    assert_eq!(account(c).is_valid_signature(hash, ec_sig(key, hash)), 0);
}

// ---------------------------------------------------------------------------
// guardian recovery
// ---------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn guardian_recovery_full_flow() {
    let key = ec_key();
    let new_key = other_ec_key();
    let tree = tree_a();
    let new_tree = tree_b();
    let a = deploy(key.public_key, Some(@tree), Mode::Dual);
    let acc = account(a);
    start_cheat_block_timestamp_global(1_000_000);

    // without a guardian nobody can propose
    start_cheat_caller_address(a, GUARDIAN());
    expect_err(
        safe(a).propose_recovery(new_key.public_key, new_tree.pub_seed, new_tree.root, 2),
        'Account: caller not guardian',
    );
    start_cheat_caller_address(a, addr(0));
    expect_err(
        safe(a).propose_recovery(new_key.public_key, new_tree.pub_seed, new_tree.root, 2),
        'Account: caller not guardian',
    );

    // the account sets a guardian (privileged: both signatures)
    let set = self_call(a, selector!("set_guardian"), [GUARDIAN().into()].span());
    ok(validate(a, set, 't1', dual_sig(key, @tree, 0, a, 't1').span()));
    let mut spy = spy_events();
    execute(a, self_call(a, selector!("set_guardian"), [GUARDIAN().into()].span())).unwrap();
    assert_eq!(acc.get_guardian(), GUARDIAN());
    spy
        .assert_emitted(
            @array![
                (
                    a,
                    WinternitzAccount::Event::GuardianChanged(
                        WinternitzAccount::GuardianChanged {
                            old_guardian: addr(0), new_guardian: GUARDIAN(),
                        },
                    ),
                ),
            ],
        );

    // a stranger cannot propose or execute
    start_cheat_caller_address(a, ALICE());
    expect_err(
        safe(a).propose_recovery(new_key.public_key, new_tree.pub_seed, new_tree.root, 2),
        'Account: caller not guardian',
    );
    expect_err(safe(a).execute_recovery(), 'Account: caller not guardian');

    // the guardian proposes
    start_cheat_caller_address(a, GUARDIAN());
    expect_err(safe(a).execute_recovery(), 'Account: no pending recovery');
    // keys that do not fit the mode, or a tree that was already used
    expect_err(safe(a).propose_recovery(0, new_tree.pub_seed, new_tree.root, 2), 'Account: no EC key');
    expect_err(safe(a).propose_recovery(new_key.public_key, 0, 0, 0), 'Account: no PQ key');
    expect_err(safe(a).propose_recovery(new_key.public_key, 1, 2, 30), 'Account: h out of range');
    expect_err(
        safe(a).propose_recovery(new_key.public_key, tree.pub_seed, tree.root, 2),
        'Account: tree already used',
    );
    acc.propose_recovery(new_key.public_key, new_tree.pub_seed, new_tree.root, 2);
    let pending = acc.get_pending_recovery();
    assert_eq!(pending.new_ec_public_key, new_key.public_key);
    assert_eq!(pending.new_pq_root, new_tree.root);
    assert_eq!(pending.ready_at, 1_000_000 + SEVEN_DAYS);
    spy
        .assert_emitted(
            @array![
                (
                    a,
                    WinternitzAccount::Event::RecoveryProposed(
                        WinternitzAccount::RecoveryProposed {
                            guardian: GUARDIAN(),
                            new_ec_public_key: new_key.public_key,
                            new_pq_pub_seed: new_tree.pub_seed,
                            new_pq_root: new_tree.root,
                            new_pq_h: 2,
                            ready_at: 1_000_000 + SEVEN_DAYS,
                        },
                    ),
                ),
            ],
        );

    // too early, right up to the last second
    expect_err(safe(a).execute_recovery(), 'Account: recovery timelocked');
    start_cheat_block_timestamp_global(1_000_000 + SEVEN_DAYS - 1);
    expect_err(safe(a).execute_recovery(), 'Account: recovery timelocked');
    // the owner keeps full control meanwhile
    ok(validate(a, plain_call(), 't2', dual_sig(key, @tree, 1, a, 't2').span()));

    // after the timelock
    start_cheat_block_timestamp_global(1_000_000 + SEVEN_DAYS);
    start_cheat_caller_address(a, ALICE());
    expect_err(safe(a).execute_recovery(), 'Account: caller not guardian');
    start_cheat_caller_address(a, GUARDIAN());
    acc.execute_recovery();
    stop_cheat_caller_address(a);
    assert_eq!(acc.get_ec_public_key(), new_key.public_key);
    assert_eq!(acc.get_pq_key().root, new_tree.root);
    assert_eq!(acc.get_pq_key().next_leaf, 0);
    assert_eq!(acc.get_mode(), Mode::Dual);
    assert_eq!(acc.get_pending_recovery().ready_at, 0);
    spy
        .assert_emitted(
            @array![
                (
                    a,
                    WinternitzAccount::Event::RecoveryExecuted(
                        WinternitzAccount::RecoveryExecuted {
                            guardian: GUARDIAN(),
                            new_ec_public_key: new_key.public_key,
                            new_pq_pub_seed: new_tree.pub_seed,
                            new_pq_root: new_tree.root,
                            new_pq_h: 2,
                        },
                    ),
                ),
            ],
        );
    // old keys are out, new keys are in
    expect_err(
        validate(a, plain_call(), 't3', dual_sig(key, @tree, 2, a, 't3').span()),
        'Account: invalid EC signature',
    );
    ok(validate(a, plain_call(), 't3', dual_sig(new_key, @new_tree, 0, a, 't3').span()));
    // it cannot be executed twice
    start_cheat_caller_address(a, GUARDIAN());
    expect_err(safe(a).execute_recovery(), 'Account: no pending recovery');
}

#[test]
#[feature("safe_dispatcher")]
fn owner_can_cancel_recovery_at_any_time() {
    let key = ec_key();
    let tree = tree_a();
    let new_tree = tree_b();
    let a = deploy(key.public_key, Some(@tree), Mode::Dual);
    let acc = account(a);
    start_cheat_block_timestamp_global(500);
    execute(a, self_call(a, selector!("set_guardian"), [GUARDIAN().into()].span())).unwrap();
    // nothing to cancel yet
    expect_err(
        execute(a, self_call(a, selector!("cancel_recovery"), [].span())),
        'Account: no pending recovery',
    );

    start_cheat_caller_address(a, GUARDIAN());
    acc.propose_recovery(other_ec_key().public_key, new_tree.pub_seed, new_tree.root, 2);
    // the guardian cannot cancel, only the account
    expect_err(safe(a).cancel_recovery(), 'Account: only self');

    // cancel is an ordinary self-call: validated by the mode's normal rule
    let cancel = self_call(a, selector!("cancel_recovery"), [].span());
    ok(validate(a, cancel, 't1', dual_sig(key, @tree, 0, a, 't1').span()));
    // even after the timelock has passed, as long as it was not executed
    start_cheat_block_timestamp_global(500 + SEVEN_DAYS + 10);
    let mut spy = spy_events();
    execute(a, self_call(a, selector!("cancel_recovery"), [].span())).unwrap();
    assert_eq!(acc.get_pending_recovery().ready_at, 0);
    spy
        .assert_emitted(
            @array![
                (
                    a,
                    WinternitzAccount::Event::RecoveryCancelled(
                        WinternitzAccount::RecoveryCancelled {},
                    ),
                ),
            ],
        );
    start_cheat_caller_address(a, GUARDIAN());
    expect_err(safe(a).execute_recovery(), 'Account: no pending recovery');
    assert_eq!(acc.get_ec_public_key(), key.public_key);

    // a new proposal starts a new full timelock
    acc.propose_recovery(other_ec_key().public_key, new_tree.pub_seed, new_tree.root, 2);
    assert_eq!(acc.get_pending_recovery().ready_at, 500 + SEVEN_DAYS + 10 + SEVEN_DAYS);
    expect_err(safe(a).execute_recovery(), 'Account: recovery timelocked');

    // changing or removing the guardian drops the pending recovery
    execute(a, self_call(a, selector!("set_guardian"), [0].span())).unwrap();
    assert_eq!(acc.get_pending_recovery().ready_at, 0);
    assert_eq!(acc.get_guardian(), addr(0));
    start_cheat_block_timestamp_global(500 + 10 * SEVEN_DAYS);
    start_cheat_caller_address(a, GUARDIAN());
    expect_err(safe(a).execute_recovery(), 'Account: caller not guardian');
    // the account cannot name itself guardian
    expect_err(
        execute(a, self_call(a, selector!("set_guardian"), [a.into()].span())),
        'Account: bad guardian',
    );
}

#[test]
#[feature("safe_dispatcher")]
fn guardian_can_do_nothing_else() {
    let key = ec_key();
    let tree = tree_a();
    let a = deploy(key.public_key, Some(@tree), Mode::Dual);
    let token = deploy_mock_token();
    IMintableDispatcher { contract_address: token }.mint(a, 1000);
    execute(a, self_call(a, selector!("set_guardian"), [GUARDIAN().into()].span())).unwrap();

    start_cheat_caller_address(a, GUARDIAN());
    start_cheat_transaction_version(a, TX_V3);
    expect_err(safe(a).__execute__(plain_call()), 'Account: invalid caller');
    expect_err(safe(a).rotate_pq_root(1, 2, 2), 'Account: only self');
    expect_err(safe(a).set_mode(Mode::EcOnly), 'Account: only self');
    expect_err(safe(a).set_ec_public_key(1), 'Account: only self');
    expect_err(safe(a).set_guardian(ALICE()), 'Account: only self');
    expect_err(safe(a).cancel_recovery(), 'Account: only self');
    assert_eq!(balance(token, a), 1000);
    assert_eq!(account(a).get_ec_public_key(), key.public_key);
}

#[test]
#[feature("safe_dispatcher")]
fn recovery_is_rechecked_when_executed() {
    // EcOnly account without a PQ key. The guardian proposes EC only keys,
    // then the owner installs a tree and moves to Dual. The stale proposal
    // must not leave a Dual account without a PQ key.
    let key = ec_key();
    let tree = tree_a();
    let a = deploy(key.public_key, None, Mode::EcOnly);
    let acc = account(a);
    start_cheat_block_timestamp_global(100);
    execute(a, self_call(a, selector!("set_guardian"), [GUARDIAN().into()].span())).unwrap();
    start_cheat_caller_address(a, GUARDIAN());
    acc.propose_recovery(other_ec_key().public_key, 0, 0, 0);
    execute(a, rotate_call(a, @tree)).unwrap();
    execute(a, set_mode_call(a, Mode::Dual)).unwrap();
    start_cheat_block_timestamp_global(100 + SEVEN_DAYS);
    start_cheat_caller_address(a, GUARDIAN());
    expect_err(safe(a).execute_recovery(), 'Account: no PQ key');
    assert_eq!(acc.get_ec_public_key(), key.public_key);
    // the guardian can propose again with keys that fit
    let c = tree_c();
    acc.propose_recovery(other_ec_key().public_key, c.pub_seed, c.root, 2);
    start_cheat_block_timestamp_global(100 + 2 * SEVEN_DAYS);
    acc.execute_recovery();
    assert_eq!(acc.get_pq_key().root, c.root);
}

// ---------------------------------------------------------------------------
// a used public seed never comes back (sub-tree rotation)
// ---------------------------------------------------------------------------
//
// Every one-time key of a tree is tied to its public seed. Many trees share
// those keys: each inner node is the root of a shorter tree over the same
// leaves, and a taller tree can contain a used one. The reuse guard is keyed
// by the public seed, so none of them can be installed with the counter at 0.

fn first_leaves(nodes: @Array<felt252>, count: u32) -> Array<felt252> {
    let mut out: Array<felt252> = array![];
    for i in 0..count {
        out.append(*nodes.at(i));
    }
    out
}

/// The left half of an h = 4 tree as its own h = 2 tree: same seed, same
/// one-time keys for leaves 0 to 3, another root and another key id.
fn left_half(big: @Tree) -> Tree {
    let half = signer::tree_from_leaves(
        *big.sk_seed, *big.pub_seed, 2, first_leaves(big.nodes, 4).span(),
    );
    // Level 0 holds nodes 0..15, level 1 nodes 16..23, level 2 nodes 24..27.
    assert(half.root == *big.nodes.at(24), 'not the inner node');
    assert(half.root != *big.root, 'same root');
    half
}

#[test]
#[feature("safe_dispatcher")]
fn rotation_into_a_subtree_of_the_current_tree_is_refused() {
    let big = tree_h4();
    let half = left_half(@big);
    let a = deploy(0, Some(@big), Mode::PqOnly);
    let acc = account(a);
    // Leaves 0 and 1 sign.
    ok(validate(a, plain_call(), 't0', pq_sig(@big, 0, a, 't0').span()));
    ok(validate(a, plain_call(), 't1', pq_sig(@big, 1, a, 't1').span()));

    // Same seed, smaller height: the counter would go back to 0 over keys
    // that have signed. Refused when executed.
    expect_err(execute(a, rotate_call(a, @half)), 'Account: tree already used');
    // The other half and a single pair of leaves are refused the same way.
    expect_err(
        execute(
            a,
            self_call(
                a, selector!("rotate_pq_root"), [big.pub_seed, *big.nodes.at(25), 2].span(),
            ),
        ),
        'Account: tree already used',
    );
    // A correctly signed rotation into the half changes nothing either: the
    // signature is valid, the call it authorises is refused.
    ok(validate(a, rotate_call(a, @half), 't2', pq_sig(@big, 2, a, 't2').span()));
    expect_err(execute(a, rotate_call(a, @half)), 'Account: tree already used');

    let pq = acc.get_pq_key();
    assert_eq!(pq.root, big.root);
    assert_eq!(pq.pub_seed, big.pub_seed);
    assert_eq!(pq.h, 4);
    assert_eq!(pq.next_leaf, 3);
    // A leaf that signed stays spent.
    expect_err(
        validate(a, plain_call(), 't3', pq_sig(@big, 0, a, 't3').span()),
        'Account: leaf already used',
    );
}

#[test]
#[feature("safe_dispatcher")]
fn rotation_into_the_same_seed_with_another_root_is_refused() {
    let tree = tree_a();
    let a = deploy(0, Some(@tree), Mode::PqOnly);
    let acc = account(a);
    ok(validate(a, plain_call(), 't0', pq_sig(@tree, 0, a, 't0').span()));

    // Same seed and height, other secret keys, so another root.
    let other = signer::keygen('other sk seed', tree.pub_seed, 2);
    assert(other.root != tree.root, 'same root');
    expect_err(execute(a, rotate_call(a, @other)), 'Account: tree already used');

    // A taller tree that contains the current one as its left half.
    let mut leaves = first_leaves(@tree.nodes, 4);
    for leaf in 4..8_u32 {
        leaves.append(signer::leaf_public_key('other sk seed', tree.pub_seed, leaf));
    }
    let tall = signer::tree_from_leaves(tree.sk_seed, tree.pub_seed, 3, leaves.span());
    expect_err(execute(a, rotate_call(a, @tall)), 'Account: tree already used');

    // Any root at all under the used seed.
    expect_err(
        execute(a, self_call(a, selector!("rotate_pq_root"), [tree.pub_seed, 12345, 2].span())),
        'Account: tree already used',
    );
    expect_err(
        execute(a, self_call(a, selector!("rotate_pq_root"), [tree.pub_seed, 12345, 20].span())),
        'Account: tree already used',
    );

    let pq = acc.get_pq_key();
    assert_eq!(pq.root, tree.root);
    assert_eq!(pq.next_leaf, 1);
}

#[test]
#[feature("safe_dispatcher")]
fn rotating_back_to_any_earlier_seed_is_refused() {
    let first = tree_a();
    let second = tree_b();
    let third = tree_c();
    let a = deploy(0, Some(@first), Mode::PqOnly);
    let acc = account(a);
    execute(a, rotate_call(a, @second)).unwrap();
    execute(a, rotate_call(a, @third)).unwrap();
    assert_eq!(acc.get_pq_key().root, third.root);

    // The exact earlier trees, the current one, and other trees over their seeds.
    expect_err(execute(a, rotate_call(a, @first)), 'Account: tree already used');
    expect_err(execute(a, rotate_call(a, @second)), 'Account: tree already used');
    expect_err(execute(a, rotate_call(a, @third)), 'Account: tree already used');
    let seeds: Array<felt252> = array![first.pub_seed, second.pub_seed, third.pub_seed];
    for seed in seeds {
        let forged = signer::keygen('attacker sk seed', seed, 2);
        expect_err(execute(a, rotate_call(a, @forged)), 'Account: tree already used');
        expect_err(
            execute(a, self_call(a, selector!("rotate_pq_root"), [seed, 777, 3].span())),
            'Account: tree already used',
        );
    }
    assert_eq!(acc.get_pq_key().root, third.root);
    assert_eq!(acc.get_pq_key().next_leaf, 0);
}

#[test]
#[feature("safe_dispatcher")]
fn a_fresh_seed_rotates_and_the_leaf_counter_restarts_at_zero() {
    let big = tree_h4();
    let fresh = tree_b();
    let a = deploy(0, Some(@big), Mode::PqOnly);
    let acc = account(a);
    for leaf in 0..3_u32 {
        let tx: felt252 = leaf.into() + 100;
        ok(validate(a, plain_call(), tx, pq_sig(@big, leaf, a, tx).span()));
    }
    assert_eq!(acc.get_pq_key().next_leaf, 3);

    ok(validate(a, rotate_call(a, @fresh), 'r', pq_sig(@big, 3, a, 'r').span()));
    execute(a, rotate_call(a, @fresh)).unwrap();
    let pq = acc.get_pq_key();
    assert_eq!(pq.pub_seed, fresh.pub_seed);
    assert_eq!(pq.root, fresh.root);
    assert_eq!(pq.h, 2);
    assert_eq!(pq.next_leaf, 0);
    assert_eq!(pq.leaves_left, 4);

    // The new tree signs from leaf 0, once per leaf.
    ok(validate(a, plain_call(), 'n0', pq_sig(@fresh, 0, a, 'n0').span()));
    expect_err(
        validate(a, plain_call(), 'n1', pq_sig(@fresh, 0, a, 'n1').span()),
        'Account: leaf already used',
    );
    assert_eq!(acc.get_pq_key().next_leaf, 1);
    // The old tree is out, and its seed can never be installed again, in any shape.
    expect_err(
        validate(a, plain_call(), 'o', pq_sig(@big, 4, a, 'o').span()),
        'Account: bad signature length',
    );
    expect_err(execute(a, rotate_call(a, @big)), 'Account: tree already used');
    expect_err(execute(a, rotate_call(a, @left_half(@big))), 'Account: tree already used');
}

#[test]
#[feature("safe_dispatcher")]
fn the_last_leaf_does_not_sign_a_rotation_into_a_used_seed() {
    // The last leaf is accepted only for a rotation that will succeed. A
    // rotation into the left half of the current tree will not.
    let big = tree_h4();
    let half = left_half(@big);
    let a = deploy(0, Some(@big), Mode::PqOnly);
    expect_err(
        validate(a, rotate_call(a, @half), 't', pq_sig(@big, 15, a, 't').span()),
        'Account: last leaf rotates only',
    );
    let other = signer::keygen('other sk seed', big.pub_seed, 2);
    expect_err(
        validate(a, rotate_call(a, @other), 't', pq_sig(@big, 15, a, 't').span()),
        'Account: last leaf rotates only',
    );
    assert_eq!(account(a).get_pq_key().next_leaf, 0);
    // With a fresh seed the last leaf does sign the rotation.
    let fresh = tree_b();
    ok(validate(a, rotate_call(a, @fresh), 't', pq_sig(@big, 15, a, 't').span()));
}

#[test]
#[feature("safe_dispatcher")]
fn recovery_cannot_install_a_tree_with_a_used_seed() {
    let key = ec_key();
    let new_key = other_ec_key();
    let big = tree_h4();
    let half = left_half(@big);
    let a = deploy(key.public_key, Some(@big), Mode::Dual);
    let acc = account(a);
    start_cheat_block_timestamp_global(1_000);
    execute(a, self_call(a, selector!("set_guardian"), [GUARDIAN().into()].span())).unwrap();

    // Proposal time: a subtree of the current tree, another root under the
    // same seed, and the current tree itself are all refused.
    start_cheat_caller_address(a, GUARDIAN());
    expect_err(
        safe(a).propose_recovery(new_key.public_key, half.pub_seed, half.root, 2),
        'Account: tree already used',
    );
    expect_err(
        safe(a).propose_recovery(new_key.public_key, big.pub_seed, 4242, 3),
        'Account: tree already used',
    );
    expect_err(
        safe(a).propose_recovery(new_key.public_key, big.pub_seed, big.root, 4),
        'Account: tree already used',
    );
    assert_eq!(acc.get_pending_recovery().ready_at, 0);

    // Execution time: the guardian proposes a fresh tree, then the owner
    // rotates into another tree over the same seed before the timelock ends.
    let c = tree_c();
    acc.propose_recovery(new_key.public_key, c.pub_seed, c.root, 2);
    let owner_tree = signer::keygen('owner sk seed', c.pub_seed, 2);
    assert(owner_tree.root != c.root, 'same root');
    execute(a, rotate_call(a, @owner_tree)).unwrap();
    ok(validate(a, plain_call(), 'u', dual_sig(key, @owner_tree, 0, a, 'u').span()));
    start_cheat_block_timestamp_global(1_000 + SEVEN_DAYS);
    start_cheat_caller_address(a, GUARDIAN());
    expect_err(safe(a).execute_recovery(), 'Account: tree already used');
    // Nothing was installed: keys and counter are the owner's.
    assert_eq!(acc.get_ec_public_key(), key.public_key);
    assert_eq!(acc.get_pq_key().root, owner_tree.root);
    assert_eq!(acc.get_pq_key().next_leaf, 1);

    // A recovery with a seed the account has never seen goes through, the
    // counter restarts, and every earlier seed stays refused afterwards.
    let b = tree_b();
    acc.propose_recovery(new_key.public_key, b.pub_seed, b.root, 2);
    start_cheat_block_timestamp_global(1_000 + 2 * SEVEN_DAYS);
    acc.execute_recovery();
    assert_eq!(acc.get_pq_key().root, b.root);
    assert_eq!(acc.get_pq_key().next_leaf, 0);
    expect_err(
        safe(a).propose_recovery(new_key.public_key, big.pub_seed, half.root, 2),
        'Account: tree already used',
    );
    expect_err(
        safe(a).propose_recovery(new_key.public_key, c.pub_seed, c.root, 2),
        'Account: tree already used',
    );
    expect_err(
        safe(a).propose_recovery(new_key.public_key, b.pub_seed, 99, 2),
        'Account: tree already used',
    );
    stop_cheat_caller_address(a);
    expect_err(execute(a, rotate_call(a, @half)), 'Account: tree already used');
    expect_err(execute(a, rotate_call(a, @big)), 'Account: tree already used');
}

// ---------------------------------------------------------------------------
// fuzz and vector cross check
// ---------------------------------------------------------------------------

#[test]
#[fuzzer(runs: 48)]
fn fuzz_dual_validate_round_trip(tx_hash: felt252, leaf_seed: u8) {
    let key = ec_key();
    let tree = tree_a();
    let a = deploy(key.public_key, Some(@tree), Mode::Dual);
    let leaf: u32 = (leaf_seed % 3).into();
    ok(validate(a, plain_call(), tx_hash, dual_sig(key, @tree, leaf, a, tx_hash).span()));
    assert_eq!(account(a).get_pq_key().next_leaf, leaf + 1);
}

#[test]
#[fuzzer(runs: 48)]
fn fuzz_tampered_dual_signature_fails(tx_hash: felt252, index_seed: u16, delta: felt252) {
    let key = ec_key();
    let tree = tree_a();
    let a = deploy(key.public_key, Some(@tree), Mode::Dual);
    let sig = dual_sig(key, @tree, 0, a, tx_hash);
    let index: u32 = (index_seed % 70).into();
    let delta = if delta == 0 {
        1
    } else {
        delta
    };
    let bad = signer::tamper(sig.span(), index, delta);
    assert!(validate(a, plain_call(), tx_hash, bad.span()).is_err());
    assert_eq!(account(a).get_pq_key().next_leaf, 0);
}

#[test]
#[fuzzer(runs: 48)]
fn fuzz_wrong_signer_fails(tx_hash: felt252, secret: felt252) {
    let key = ec_key();
    let tree = tree_a();
    let a = deploy(key.public_key, Some(@tree), Mode::Dual);
    if secret != 0 && secret != key.secret_key {
        let stranger = KeyPairTrait::<felt252, felt252>::from_secret_key(secret);
        if stranger.public_key != key.public_key {
            let sig = dual_sig(stranger, @tree, 0, a, tx_hash);
            assert!(validate(a, plain_call(), tx_hash, sig.span()).is_err());
        }
    }
}

#[test]
fn account_hash_views_match_rust_vectors() {
    start_cheat_chain_id_global(CHAIN_ID);
    let class = declare("WinternitzAccount").unwrap().contract_class();
    let (a, _) = class
        .deploy_at(@account_calldata(ec_key().public_key, None, Mode::EcOnly), addr('account_address'))
        .unwrap();
    assert_eq!(account(a).get_tx_message_hash('tx_hash'), basic::ACCOUNT_TX_HASH);
    assert_eq!(account(a).get_offchain_message_hash('message_hash'), basic::ACCOUNT_MSG_HASH);
}
