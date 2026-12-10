# Winternitz emergency exit

`emergency-exit.html` is one self-contained file. Open it in a browser, on any computer, with or
without internet. It takes the 24 words of a Winternitz vault and builds a signed withdrawal that
any Starknet account can send to the vault contract. Nobody needs the Winternitz website, its
servers or its team to get funds out of a vault.

The file works with both vault contracts, Vault v1 and Vault v2.

## Why this works

The vault contract obeys one thing only: a signature from the vault's key tree, which comes from the
24 words. `withdraw` can be called by any address. The signature fixes the token, the amount, the
recipient, the vault's counter and an expiry time, so whoever carries it to the chain pays the
network fee and can change nothing.

## Use it

1. Download `emergency-exit.html` and check its hash (see below).
2. Open the file. Choose the network and the vault contract. The mainnet addresses of Vault v1 and
   Vault v2 are filled in (see "Vault v1 and Vault v2").
3. Type the 24 words. The page shows the vault ids the phrase can open, for both contracts. These
   are public values.
4. Give the page the vault's state, four public values the signature depends on:
   - with internet, press "Read the vault" and it asks a Starknet node of your choice, or
   - without, look up `get_vault` for your vault id on any other device (the page prints the exact
     command and the explorer address) and paste the answer.
5. Enter the token, the amount and the address that should receive the funds. On Vault v2 also
   settle the least amount to receive (see "The Vault v2 fee"). Then sign.
6. Send the signed withdrawal with any of the ways the page offers: a browser wallet, one JSON call
   for a wallet or a script, a ready `sncast` or `starkli` command, or field by field in a block
   explorer's write tab.

For the highest care, do steps 2 to 5 on a computer that is offline, and carry only the signed
withdrawal (public data) to a device that is online.

## Vault v1 and Vault v2

The two contracts are kept apart in three ways, and the page follows all three.

- Key paths. A vault's key trees come from the 24 words and an account number. Vault v1 uses
  account 0 and Vault v2 uses account 0x80000002, so the same words give different key trees, and
  different vault ids, for the two contracts. The page lists the ids of both paths under their
  names. It signs a Vault v2 message only with a tree of the Vault v2 path and a Vault v1 message
  only with a tree of the Vault v1 path, and it checks this again right before every signature.
- Messages. Vault v2 signs `WOTS_VAULT_WITHDRAW_V3`, which also fixes the least amount to receive.
  Vault v1 signs `WOTS_VAULT_WITHDRAW_V2`. Each contract refuses the other's signature.
- The contract's own word. With internet, the page asks the contract which one it is: Vault v2
  answers `v1_vault` and Vault v1 does not. The page then switches to the right key path by itself,
  whatever was chosen. Without internet, the choice made in step 1 decides.

The file carries the mainnet address of Vault v2,
`0x02b701cec782f06d56042582c48d3dcd95ff380f1bb2f2db26ca07099e17cb94` (`VAULT_V2_MAINNET` in `src/app.js`,
also in `../deployments/mainnet.json`). A copy of the file built before Vault v2 was deployed leaves
that field empty: type the address there, or download the current file.

On mainnet, Vault v2 holds xSTRK next to STRK, ETH and USDC.

## The Vault v2 fee

Vault v1 pays out the full amount. Vault v2 keeps a fee from every withdrawal, and for xSTRK a
share of the yield earned in the vault, so less than the amount arrives. The signature therefore
names a least amount to receive, and the contract refuses the whole withdrawal if the recipient
would get less. A fee that changes after you sign cannot cost you more than you accepted.

- With internet, press "Read the fee". The page asks the contract (`quote_withdraw`), shows the fee
  and what arrives, and fills in the least amount. Pressing "Sign the withdrawal" with the field
  empty does the same and signs nothing until you press it again.
- Without, the page prints the `quote_withdraw` command for the token and amount you entered. Run
  it on any other device and paste the answer, or type the least amount you accept yourself.

For STRK, ETH and USDC the least amount is exactly what the contract quotes. For xSTRK it sits
0.05% of the amount under the quote, because anyone may refresh the rate the yield fee is counted
from before your withdrawal lands, which can move that fee by a hair. A least amount the fee does
not leave makes the contract refuse the withdrawal, and nothing moves.

The emergency exit never claims a staking discount (the staker value it sends is 0), so the full
fee applies. The Winternitz site and the self-hosted app apply a discount where one is due.

## One-time keys

Every key of a vault's tree may sign one message only. The page starts at the next key the chain has
not seen, refuses keys below it, refuses the last key of the tree (the contract keeps it for
rotation) and refuses to sign a second, different withdrawal with a key it has already used in the
same browser. The chain cannot know about a withdrawal that was signed elsewhere and never arrived.
If you have one of those, raise the key number by one for each. Skipping keys is always allowed.

If only the last key is left, rotate the vault to a new key tree first, with the self-hosted app in
`../app`.

## What the page can and cannot reach

The file carries a content security policy that allows exactly its own script and style, loads
nothing from anywhere, and lets the page talk only to the Starknet node address typed into it. It
sends a request only when "Read the vault" or "Read the fee" is pressed, or when a withdrawal is
signed while a node is in use, and what it sends is public: the vault id, the contract address
and the token, amount and recipient of the withdrawal. The page counts the requests it has made and
shows the number at the top. The words are never stored and never sent.

## Check the file

    sha256sum emergency-exit.html
    cat SHA256SUMS

Both must show the same value. To rebuild the file from source and compare:

    cd emergency-exit
    node build.mjs --check

The build needs Node 20 or newer and no packages. It packs `src/` (the page, its style and its
logic), `assets/` (the Lexend typeface and the Winternitz symbol) and the signer from
`../signer/pkg` into the one file. The signer inside is the same WebAssembly module the site serves,
and the page shows its SHA-256 at the top: it must be the first line of `../signer/pkg/SHA256SUMS`.
`../signer/README.md` explains how to rebuild that module from the Rust source.

## Typeface

Lexend, Copyright 2018 The Lexend Project Authors, under the SIL Open Font License 1.1
(`assets/OFL.txt`).

## License

MIT, see `../LICENSE`.
