//! Invariants under random action sequences (hardening list, item 9).
//!
//! `fuzz_invariants_hold_over_random_action_sequences` gets one random seed
//! per fuzzer run and expands it into a sequence of actions over three vaults
//! and two tokens: open, deposit, withdraw, rotate, pause, unpause, cap
//! changes, time passing. Valid and invalid variants are mixed on purpose
//! (too much, spent leaf, last leaf, leaf out of range, expired, reused tree).
//!
//! The test keeps its own model of what the vault should hold. For every
//! action it decides from the model alone whether the call must succeed and
//! with which error it must fail, then compares. After every action:
//!
//! (a) per token, the sum of all vault balances equals `total_deposited` and
//!     equals the token balance of the contract,
//! (b) no withdrawal paid more than the vault held (every balance equals the
//!     model, and a withdrawal above the balance always reverts),
//! (c) no leaf was accepted twice (the leaf counter equals the model, and a
//!     replay of every accepted signature reverts).

use core::dict::Felt252Dict;
use core::poseidon::poseidon_hash_span;
use openzeppelin_interfaces::token::erc20::{IERC20Dispatcher, IERC20DispatcherTrait};
use snforge_std::{
    start_cheat_block_timestamp_global, start_cheat_caller_address, stop_cheat_caller_address,
};
use starknet::ContractAddress;
use winternitz::interfaces::{IQuantumVaultDispatcherTrait, IQuantumVaultSafeDispatcherTrait};
use winternitz::wots;
use crate::mocks::{IMintableDispatcher, IMintableDispatcherTrait};
use crate::signer;
use crate::signer::Tree;
use crate::utils::{
    ALICE, BOB, CHAIN_ID, EXPIRY, OWNER, RELAYER, Setup, balance, expect_err, fund_and_deposit,
    open, setup, sign_rotate, sign_rotate_full, sign_withdraw, sign_withdraw_full, tree_a, tree_b,
    tree_h4,
};

const SLOTS: u32 = 3;
const TOKENS: u32 = 2;
/// Actions per fuzzer run.
const STEPS: u32 = 16;
/// Every tree in these sequences has height 2: leaves 0, 1, 2 withdraw, leaf 3 rotates.
const LAST_LEAF: u32 = 3;

// ---------------------------------------------------------------------------
// deterministic randomness from the fuzzer's seed
// ---------------------------------------------------------------------------

#[derive(Drop)]
struct Rng {
    state: felt252,
}

#[generate_trait]
impl RngImpl of RngTrait {
    fn next(ref self: Rng) -> u64 {
        self.state = poseidon_hash_span([self.state, 'next'].span());
        let wide: u256 = self.state.into();
        (wide.low % 0x10000000000000000).try_into().unwrap()
    }

    /// Uniform in `0..n`.
    fn below(ref self: Rng, n: u64) -> u64 {
        self.next() % n
    }
}

// ---------------------------------------------------------------------------
// the model
// ---------------------------------------------------------------------------

#[derive(Destruct)]
struct Model {
    opened: Felt252Dict<bool>,
    /// slot -> index of its current tree in the pool
    tree: Felt252Dict<u32>,
    next_leaf: Felt252Dict<u32>,
    nonce: Felt252Dict<u64>,
    /// slot * TOKENS + token -> balance
    bal: Felt252Dict<u128>,
    /// token -> sum over all slots
    total: Felt252Dict<u128>,
    vault_cap: Felt252Dict<u128>,
    global_cap: Felt252Dict<u128>,
    /// slot * 1000 + tree index -> this vault has used this tree
    used: Felt252Dict<bool>,
    /// token -> everything paid out to Bob
    paid: Felt252Dict<u128>,
    paused: bool,
    now: u64,
    /// counters of accepted calls, so a run can report what it exercised
    deposits: u32,
    withdrawals: u32,
    rotations: u32,
    /// counter of calls that were refused, as the model said they must be
    refused: u32,
}

/// What one sequence did.
#[derive(Drop, Copy)]
struct Stats {
    deposits: u32,
    withdrawals: u32,
    rotations: u32,
    refused: u32,
}

fn key(slot: u32, token: u32) -> felt252 {
    (slot * TOKENS + token).into()
}

fn used_key(slot: u32, tree_index: u32) -> felt252 {
    (slot * 1000 + tree_index).into()
}

/// Tree `index` of the pool. Index 0 is the Rust vector tree, the others are
/// generated in Cairo from fixed seeds.
fn make_tree(index: u32) -> Tree {
    if index == 0 {
        return tree_a();
    }
    let sk = poseidon_hash_span(['invariant tree', index.into()].span());
    signer::keygen(sk, poseidon_hash_span(['WOTS_PUB_V1', sk].span()), 2)
}

#[derive(Drop, Copy)]
struct World {
    s: Setup,
    v: ContractAddress,
}

fn token_of(w: World, token: u32) -> ContractAddress {
    if token == 0 {
        w.s.token
    } else {
        w.s.token2
    }
}

// ---------------------------------------------------------------------------
// invariants
// ---------------------------------------------------------------------------

fn check(ref m: Model, w: World, ids: Span<felt252>, pool: @Array<Tree>) {
    for token in 0..TOKENS {
        let t = token_of(w, token);
        let mut sum: u256 = 0;
        for slot in 0..SLOTS {
            let on_chain = w.s.vault.balance_of(*ids.at(slot), t);
            // (b) a vault never holds anything but what the model says
            assert_eq!(on_chain, m.bal.get(key(slot, token)).into());
            sum += on_chain;
        }
        // (a) sum of vault balances == total_deposited == token balance of the contract
        let total: u256 = m.total.get(token.into()).into();
        assert_eq!(sum, total);
        assert_eq!(w.s.vault.get_token_info(t).total_deposited, total);
        assert_eq!(balance(t, w.v), total);
        // every unit that left went to the signed recipient
        assert_eq!(balance(t, BOB()), m.paid.get(token.into()).into());
        assert_eq!(balance(t, RELAYER()), 0);
        assert_eq!(balance(t, OWNER()), 0);
    }
    for slot in 0..SLOTS {
        let info = w.s.vault.get_vault(*ids.at(slot));
        assert_eq!(info.exists, m.opened.get(slot.into()));
        if info.exists {
            // (c) the leaf counter is exactly the model's and never passes the last leaf
            assert_eq!(info.next_leaf, m.next_leaf.get(slot.into()));
            assert!(info.next_leaf <= LAST_LEAF);
            assert_eq!(info.nonce, m.nonce.get(slot.into()));
            assert_eq!(info.root, *pool.at(m.tree.get(slot.into())).root);
        }
    }
    assert_eq!(w.s.vault.is_paused(), m.paused);
}

// ---------------------------------------------------------------------------
// actions
// ---------------------------------------------------------------------------

/// A slot for a withdrawal. Most of the time one that can actually pay (open,
/// a withdraw leaf left, some balance in `token`), so that the sequences are
/// not dominated by refusals. Otherwise any slot.
fn pick_withdraw_slot(ref m: Model, ref rng: Rng, token: u32) -> u32 {
    let start: u32 = rng.below(SLOTS.into()).try_into().unwrap();
    if rng.below(10) < 8 {
        for k in 0..SLOTS {
            let slot = (start + k) % SLOTS;
            if m.opened.get(slot.into())
                && m.next_leaf.get(slot.into()) < LAST_LEAF
                && m.bal.get(key(slot, token)) > 0 {
                return slot;
            }
        }
    }
    start
}

/// A slot for a rotation. Most of the time an open one, with a preference
/// for vaults that have run out of withdraw leaves.
fn pick_rotate_slot(ref m: Model, ref rng: Rng) -> u32 {
    let start: u32 = rng.below(SLOTS.into()).try_into().unwrap();
    if rng.below(10) < 8 {
        for k in 0..SLOTS {
            let slot = (start + k) % SLOTS;
            if m.opened.get(slot.into()) && m.next_leaf.get(slot.into()) == LAST_LEAF {
                return slot;
            }
        }
        for k in 0..SLOTS {
            let slot = (start + k) % SLOTS;
            if m.opened.get(slot.into()) {
                return slot;
            }
        }
    }
    start
}

#[feature("safe_dispatcher")]
fn act_open(ref m: Model, ref rng: Rng, w: World, pool: @Array<Tree>) {
    let slot: u32 = rng.below(SLOTS.into()).try_into().unwrap();
    let tree = pool.at(slot);
    let result = w.s.safe.open_vault(*tree.pub_seed, *tree.root, *tree.h);
    if m.paused {
        expect_err(result, 'Vault: paused');
    } else if m.opened.get(slot.into()) {
        expect_err(result, 'Vault: already exists');
    } else {
        result.unwrap();
        m.opened.insert(slot.into(), true);
        m.tree.insert(slot.into(), slot);
        m.used.insert(used_key(slot, slot), true);
    }
}

#[feature("safe_dispatcher")]
fn act_deposit(ref m: Model, ref rng: Rng, w: World, ids: Span<felt252>) {
    // mostly an open vault, sometimes any slot (an unknown vault is refused)
    let mut slot: u32 = rng.below(SLOTS.into()).try_into().unwrap();
    if rng.below(10) < 8 && !m.opened.get(slot.into()) {
        slot = rng.below(2).try_into().unwrap();
    }
    let token: u32 = rng.below(TOKENS.into()).try_into().unwrap();
    let amount: u128 = rng.below(600).into() + 1;
    let t = token_of(w, token);
    IMintableDispatcher { contract_address: t }.mint(ALICE(), amount.into());
    start_cheat_caller_address(t, ALICE());
    IERC20Dispatcher { contract_address: t }.approve(w.v, amount.into());
    stop_cheat_caller_address(t);

    start_cheat_caller_address(w.v, ALICE());
    let result = w.s.safe.deposit(*ids.at(slot), t, amount.into());
    stop_cheat_caller_address(w.v);

    let bal = m.bal.get(key(slot, token));
    let total = m.total.get(token.into());
    if m.paused {
        expect_err(result, 'Vault: paused');
    } else if !m.opened.get(slot.into()) {
        expect_err(result, 'Vault: unknown vault');
    } else if bal + amount > m.vault_cap.get(token.into()) {
        expect_err(result, 'Vault: vault cap exceeded');
    } else if total + amount > m.global_cap.get(token.into()) {
        expect_err(result, 'Vault: global cap exceeded');
    } else {
        result.unwrap();
        m.bal.insert(key(slot, token), bal + amount);
        m.total.insert(token.into(), total + amount);
        m.deposits += 1;
        return;
    }
    m.refused += 1;
}

#[feature("safe_dispatcher")]
fn act_withdraw(ref m: Model, ref rng: Rng, w: World, ids: Span<felt252>, pool: @Array<Tree>) {
    let token: u32 = rng.below(TOKENS.into()).try_into().unwrap();
    let slot = pick_withdraw_slot(ref m, ref rng, token);
    let t = token_of(w, token);
    let vault_id = *ids.at(slot);
    let opened = m.opened.get(slot.into());
    let tree = pool.at(if opened {
        m.tree.get(slot.into())
    } else {
        slot
    });
    let bal = m.bal.get(key(slot, token));
    let next_leaf = m.next_leaf.get(slot.into());
    let nonce = m.nonce.get(slot.into());

    // amount: mostly inside the balance, sometimes above it, sometimes zero
    let amount_kind = rng.below(20);
    let amount: u128 = if amount_kind == 19 {
        0
    } else if amount_kind >= 16 {
        bal + 1 + rng.below(1000).into()
    } else if amount_kind >= 14 || bal == 0 {
        if bal == 0 {
            1
        } else {
            bal
        }
    } else {
        rng.below(bal.try_into().unwrap()).into() + 1
    };

    // leaf: mostly the next one, sometimes spent, last, skipped or out of range
    let leaf_kind = rng.below(20);
    let mut out_of_range = false;
    let leaf: u32 = if leaf_kind == 19 {
        out_of_range = true;
        0
    } else if leaf_kind == 18 {
        LAST_LEAF
    } else if leaf_kind >= 16 && next_leaf > 0 {
        rng.below(next_leaf.into()).try_into().unwrap()
    } else if leaf_kind == 15 && next_leaf + 1 <= LAST_LEAF {
        next_leaf + 1
    } else {
        next_leaf
    };

    // expiry: mostly far away, sometimes already passed
    let expired = rng.below(20) == 0;
    let expiry = if expired {
        m.now - 1
    } else {
        EXPIRY
    };

    let mut sig = sign_withdraw_full(
        tree, leaf, CHAIN_ID, w.v, vault_id, t, BOB(), amount.into(), nonce, expiry,
    );
    if out_of_range {
        // a leaf index of 2^h, with an otherwise well formed signature
        sig = signer::replace(sig.span(), 0, 4);
    }
    start_cheat_caller_address(w.v, RELAYER());
    let result = w.s.safe.withdraw(vault_id, t, BOB(), amount.into(), expiry, sig.span());

    // The contract's checks, in its order.
    if !opened {
        expect_err(result, 'Vault: unknown vault');
    } else if amount == 0 {
        expect_err(result, 'Vault: amount is zero');
    } else if expired {
        expect_err(result, 'Vault: signature expired');
    } else if amount > bal {
        // (b) a withdrawal above the vault balance never goes through
        expect_err(result, 'Vault: insufficient balance');
    } else if out_of_range {
        expect_err(result, 'Vault: leaf out of range');
    } else if leaf < next_leaf {
        // (c) a spent leaf never signs again
        expect_err(result, 'Vault: leaf already used');
    } else if leaf == LAST_LEAF {
        expect_err(result, 'Vault: last leaf rotates only');
    } else {
        result.unwrap();
        m.bal.insert(key(slot, token), bal - amount);
        m.total.insert(token.into(), m.total.get(token.into()) - amount);
        m.paid.insert(token.into(), m.paid.get(token.into()) + amount);
        m.next_leaf.insert(slot.into(), leaf + 1);
        m.nonce.insert(slot.into(), nonce + 1);
        m.withdrawals += 1;
        // (c) the signature that was just accepted is dead
        let replay = w.s.safe.withdraw(vault_id, t, BOB(), amount.into(), expiry, sig.span());
        if amount > bal - amount {
            expect_err(replay, 'Vault: insufficient balance');
        } else {
            expect_err(replay, 'Vault: leaf already used');
        }
        stop_cheat_caller_address(w.v);
        return;
    }
    m.refused += 1;
    stop_cheat_caller_address(w.v);
}

#[feature("safe_dispatcher")]
fn act_rotate(ref m: Model, ref rng: Rng, w: World, ids: Span<felt252>, ref pool: Array<Tree>) {
    let slot = pick_rotate_slot(ref m, ref rng);
    let vault_id = *ids.at(slot);
    let opened = m.opened.get(slot.into());
    let current_index = if opened {
        m.tree.get(slot.into())
    } else {
        slot
    };
    let next_leaf = m.next_leaf.get(slot.into());
    let nonce = m.nonce.get(slot.into());

    // the tree to install: mostly new, sometimes one this vault already used,
    // sometimes the first tree of another vault
    let tree_kind = rng.below(20);
    let new_index: u32 = if tree_kind == 19 {
        current_index
    } else if tree_kind == 18 {
        slot
    } else if tree_kind == 17 {
        (slot + 1) % SLOTS
    } else {
        let index = pool.len();
        pool.append(make_tree(index));
        index
    };

    let leaf_kind = rng.below(20);
    let mut out_of_range = false;
    let leaf: u32 = if leaf_kind == 19 {
        out_of_range = true;
        0
    } else if leaf_kind >= 16 {
        LAST_LEAF
    } else if leaf_kind >= 14 && next_leaf > 0 {
        rng.below(next_leaf.into()).try_into().unwrap()
    } else {
        next_leaf
    };
    let expired = rng.below(20) == 0;
    let expiry = if expired {
        m.now - 1
    } else {
        EXPIRY
    };

    let current = pool.at(current_index);
    let new_tree = pool.at(new_index);
    let mut sig = sign_rotate_full(
        current, leaf, CHAIN_ID, w.v, vault_id, new_tree, nonce, expiry,
    );
    if out_of_range {
        sig = signer::replace(sig.span(), 0, 4);
    }
    start_cheat_caller_address(w.v, RELAYER());
    let result = w
        .s
        .safe
        .rotate_root(vault_id, *new_tree.pub_seed, *new_tree.root, *new_tree.h, expiry, sig.span());

    if !opened {
        expect_err(result, 'Vault: unknown vault');
    } else if expired {
        expect_err(result, 'Vault: signature expired');
    } else if m.used.get(used_key(slot, new_index)) {
        expect_err(result, 'Vault: tree already used');
    } else if out_of_range {
        expect_err(result, 'Vault: leaf out of range');
    } else if leaf < next_leaf {
        // (c) a spent leaf cannot rotate either
        expect_err(result, 'Vault: leaf already used');
    } else {
        result.unwrap();
        m.tree.insert(slot.into(), new_index);
        m.used.insert(used_key(slot, new_index), true);
        m.next_leaf.insert(slot.into(), 0);
        m.nonce.insert(slot.into(), nonce + 1);
        m.rotations += 1;
        // the rotation signature is dead, and so is the old tree
        expect_err(
            w
                .s
                .safe
                .rotate_root(
                    vault_id, *new_tree.pub_seed, *new_tree.root, *new_tree.h, expiry, sig.span(),
                ),
            'Vault: tree already used',
        );
        let stale = sign_rotate_full(
            current, 0, CHAIN_ID, w.v, vault_id, new_tree, nonce + 1, EXPIRY,
        );
        // The target of this stale attempt is a tree the vault never used, so
        // it gets as far as the signature check.
        expect_err(
            w.s.safe.rotate_root(vault_id, 0x1234, nonce.into() + 0x5678, 2, EXPIRY, stale.span()),
            'Vault: invalid signature',
        );
        stop_cheat_caller_address(w.v);
        return;
    }
    m.refused += 1;
    stop_cheat_caller_address(w.v);
}

#[feature("safe_dispatcher")]
fn act_admin(ref m: Model, ref rng: Rng, w: World) {
    let kind = rng.below(10);
    if m.paused && kind < 7 || !m.paused && kind < 3 {
        // the owner flips the pause switch (a pause does not last long, so
        // that deposits get their share of the sequence)
        start_cheat_caller_address(w.v, OWNER());
        if m.paused {
            w.s.vault.unpause();
        } else {
            w.s.vault.pause();
        }
        m.paused = !m.paused;
    } else if kind < 8 {
        // the owner moves the caps: half of the time generous, half of the
        // time tight and possibly below what is already deposited
        let token: u32 = rng.below(TOKENS.into()).try_into().unwrap();
        let tight = rng.below(2) == 0;
        let vault_cap: u128 = if tight {
            rng.below(1500).into()
        } else {
            5_000 + rng.below(1_000_000).into()
        };
        let global_cap: u128 = if tight {
            rng.below(3500).into()
        } else {
            20_000 + rng.below(3_000_000).into()
        };
        start_cheat_caller_address(w.v, OWNER());
        w.s.vault.set_caps(token_of(w, token), vault_cap.into(), global_cap.into());
        m.vault_cap.insert(token.into(), vault_cap);
        m.global_cap.insert(token.into(), global_cap);
    } else {
        // someone else tries the same
        start_cheat_caller_address(w.v, ALICE());
        expect_err(w.s.safe.pause(), 'Vault: caller is not owner');
        expect_err(w.s.safe.unpause(), 'Vault: caller is not owner');
        expect_err(w.s.safe.set_caps(w.s.token, 0, 0), 'Vault: caller is not owner');
    }
    stop_cheat_caller_address(w.v);
}

// ---------------------------------------------------------------------------
// the sequence test
// ---------------------------------------------------------------------------

#[test]
#[fuzzer(runs: 40, seed: 4663)]
fn fuzz_invariants_hold_over_random_action_sequences(seed: felt252) {
    run_sequence(seed, STEPS);
}

#[test]
fn invariant_sequences_reach_every_kind_of_action() {
    // The same generator on fixed seeds, with longer sequences. This pins
    // down that the sequences do reach the interesting calls: deposits,
    // withdrawals and rotations are accepted in numbers, and many calls are
    // refused for the reason the model predicted.
    let mut total = Stats { deposits: 0, withdrawals: 0, rotations: 0, refused: 0 };
    for seed in array!['seed one', 'seed two', 'seed three', 'seed four'] {
        let stats = run_sequence(seed, 24);
        total.deposits += stats.deposits;
        total.withdrawals += stats.withdrawals;
        total.rotations += stats.rotations;
        total.refused += stats.refused;
    }
    // Measured on these four seeds: 15 deposits, 10 withdrawals, 15 rotations
    // and 34 refused calls in 96 actions. The floors sit a little below that.
    assert!(total.deposits >= 10, "too few deposits: {}", total.deposits);
    assert!(total.withdrawals >= 8, "too few withdrawals: {}", total.withdrawals);
    assert!(total.rotations >= 8, "too few rotations: {}", total.rotations);
    assert!(total.refused >= 20, "too few refused calls: {}", total.refused);
}

/// Runs one seeded sequence of `steps` actions, checking the invariants after
/// each one and once more at the end.
#[feature("safe_dispatcher")]
fn run_sequence(seed: felt252, steps: u32) -> Stats {
    let s = setup();
    let w = World { s, v: s.vault.contract_address };
    let mut rng = Rng { state: seed };
    let mut pool: Array<Tree> = array![make_tree(0), make_tree(1), make_tree(2)];
    let ids: Array<felt252> = array![
        wots::key_id(*pool.at(0).pub_seed, *pool.at(0).root, 2),
        wots::key_id(*pool.at(1).pub_seed, *pool.at(1).root, 2),
        wots::key_id(*pool.at(2).pub_seed, *pool.at(2).root, 2),
    ];
    let mut m = Model {
        opened: Default::default(),
        tree: Default::default(),
        next_leaf: Default::default(),
        nonce: Default::default(),
        bal: Default::default(),
        total: Default::default(),
        vault_cap: Default::default(),
        global_cap: Default::default(),
        used: Default::default(),
        paid: Default::default(),
        paused: false,
        now: 1_000_000,
        deposits: 0,
        withdrawals: 0,
        rotations: 0,
        refused: 0,
    };
    for token in 0..TOKENS {
        m.vault_cap.insert(token.into(), 1_000_000);
        m.global_cap.insert(token.into(), 3_000_000);
    }
    start_cheat_block_timestamp_global(m.now);
    check(ref m, w, ids.span(), @pool);

    // Two vaults are there from the start, so every run has something to act
    // on. The third one is opened by the sequence, or stays unknown.
    for slot in 0..2_u32 {
        w.s.vault.open_vault(*pool.at(slot).pub_seed, *pool.at(slot).root, 2);
        m.opened.insert(slot.into(), true);
        m.tree.insert(slot.into(), slot);
        m.used.insert(used_key(slot, slot), true);
    }
    check(ref m, w, ids.span(), @pool);

    for _ in 0..steps {
        let pick = rng.below(100);
        if pick < 6 {
            act_open(ref m, ref rng, w, @pool);
        } else if pick < 36 {
            act_deposit(ref m, ref rng, w, ids.span());
        } else if pick < 72 {
            act_withdraw(ref m, ref rng, w, ids.span(), @pool);
        } else if pick < 88 {
            act_rotate(ref m, ref rng, w, ids.span(), ref pool);
        } else if pick < 96 {
            act_admin(ref m, ref rng, w);
        } else {
            m.now += rng.below(100_000) + 1;
            start_cheat_block_timestamp_global(m.now);
        }
        check(ref m, w, ids.span(), @pool);
    }

    // Closing checks on every open vault, whatever state the sequence left.
    start_cheat_caller_address(w.v, RELAYER());
    for slot in 0..SLOTS {
        if m.opened.get(slot.into()) {
            let vault_id = *ids.at(slot);
            let tree = pool.at(m.tree.get(slot.into()));
            let next_leaf = m.next_leaf.get(slot.into());
            let nonce = m.nonce.get(slot.into());
            for token in 0..TOKENS {
                let t = token_of(w, token);
                let bal = m.bal.get(key(slot, token));
                // (b) one unit more than the vault holds, correctly signed
                let leaf = if next_leaf < LAST_LEAF {
                    next_leaf
                } else {
                    0
                };
                let too_much = sign_withdraw_full(
                    tree, leaf, CHAIN_ID, w.v, vault_id, t, BOB(), (bal + 1).into(), nonce, EXPIRY,
                );
                expect_err(
                    w.s.safe.withdraw(vault_id, t, BOB(), (bal + 1).into(), EXPIRY, too_much.span()),
                    'Vault: insufficient balance',
                );
            }
            // (c) every spent leaf, with a fresh and correct rotation message
            for leaf in 0..next_leaf {
                let again = signer::sign(
                    tree,
                    leaf,
                    winternitz::hashes::vault_rotate_hash(
                        CHAIN_ID, w.v, vault_id, 0x1111, 0x2222, 2, nonce, EXPIRY,
                    ),
                );
                expect_err(
                    w.s.safe.rotate_root(vault_id, 0x1111, 0x2222, 2, EXPIRY, again.span()),
                    'Vault: leaf already used',
                );
            }
        }
    }
    stop_cheat_caller_address(w.v);
    check(ref m, w, ids.span(), @pool);
    Stats {
        deposits: m.deposits,
        withdrawals: m.withdrawals,
        rotations: m.rotations,
        refused: m.refused,
    }
}

// ---------------------------------------------------------------------------
// the three properties on their own, with wide random inputs
// ---------------------------------------------------------------------------

#[test]
#[fuzzer(runs: 64, seed: 4663)]
#[feature("safe_dispatcher")]
fn fuzz_withdrawal_never_exceeds_the_vault_balance(mine: u64, theirs: u64, take: u128) {
    // Two vaults in the same token. Whatever is asked from the first one, it
    // pays at most what it holds and the second vault is never touched.
    let s = setup();
    let v = s.vault.contract_address;
    let max: u256 = 0xffffffffffffffffffffffffffffffff;
    start_cheat_caller_address(v, OWNER());
    s.vault.set_caps(s.token, max, max);
    stop_cheat_caller_address(v);
    let tree = tree_a();
    let other = tree_b();
    let id = open(s.vault, @tree);
    let other_id = open(s.vault, @other);
    let mine: u256 = mine.into() + 1;
    let theirs: u256 = theirs.into() + 1;
    fund_and_deposit(s.vault, s.token, id, ALICE(), mine);
    fund_and_deposit(s.vault, s.token, other_id, ALICE(), theirs);

    let take: u256 = take.into();
    let sig = sign_withdraw(@tree, 0, v, id, s.token, BOB(), take, 0);
    let result = s.safe.withdraw(id, s.token, BOB(), take, EXPIRY, sig.span());
    if take == 0 {
        expect_err(result, 'Vault: amount is zero');
    } else if take > mine {
        expect_err(result, 'Vault: insufficient balance');
    } else {
        result.unwrap();
    }
    let paid = balance(s.token, BOB());
    assert!(paid <= mine);
    assert_eq!(s.vault.balance_of(id, s.token), mine - paid);
    assert_eq!(s.vault.balance_of(other_id, s.token), theirs);
    assert_eq!(balance(s.token, v), mine - paid + theirs);
    assert_eq!(s.vault.get_token_info(s.token).total_deposited, mine - paid + theirs);
}

#[test]
#[fuzzer(runs: 64, seed: 4663)]
#[feature("safe_dispatcher")]
fn fuzz_a_leaf_is_never_accepted_twice(first: u8, second: u8, second_rotates: bool) {
    // h = 4. Spend leaf `first`, then present leaf `second` with a fresh and
    // correctly signed message. It is accepted only if it is above `first`.
    let s = setup();
    let v = s.vault.contract_address;
    let tree = tree_h4();
    let id = open(s.vault, @tree);
    fund_and_deposit(s.vault, s.token, id, ALICE(), 1000);
    let first: u32 = (first % 15).into();
    let second: u32 = (second % 16).into();

    let sig = sign_withdraw(@tree, first, v, id, s.token, BOB(), 10, 0);
    s.vault.withdraw(id, s.token, BOB(), 10, EXPIRY, sig.span());
    assert_eq!(s.vault.get_vault(id).next_leaf, first + 1);

    if second_rotates {
        let target = tree_b();
        let rot = sign_rotate(@tree, second, v, id, @target, 1);
        let result = s
            .safe
            .rotate_root(id, target.pub_seed, target.root, target.h, EXPIRY, rot.span());
        if second <= first {
            expect_err(result, 'Vault: leaf already used');
            assert_eq!(s.vault.get_vault(id).root, tree.root);
        } else {
            result.unwrap();
            assert_eq!(s.vault.get_vault(id).root, target.root);
        }
    } else {
        let again = sign_withdraw(@tree, second, v, id, s.token, BOB(), 10, 1);
        let result = s.safe.withdraw(id, s.token, BOB(), 10, EXPIRY, again.span());
        if second <= first {
            expect_err(result, 'Vault: leaf already used');
            assert_eq!(balance(s.token, BOB()), 10);
        } else if second == 15 {
            expect_err(result, 'Vault: last leaf rotates only');
            assert_eq!(balance(s.token, BOB()), 10);
        } else {
            result.unwrap();
            assert_eq!(balance(s.token, BOB()), 20);
            assert_eq!(s.vault.get_vault(id).next_leaf, second + 1);
        }
    }
}
