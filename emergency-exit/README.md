# Winternitz emergency exit

`emergency-exit.html` is one self-contained file. Open it in a browser, on any computer, with or
without internet. It takes the 24 words of a Winternitz vault and builds a signed withdrawal that
any Starknet account can send to the vault contract. Nobody needs the Winternitz website, its
servers or its team to get funds out of a vault.

## Why this works

The vault contract obeys one thing only: a signature from the vault's key tree, which comes from the
24 words. `withdraw` can be called by any address. The signature fixes the token, the amount, the
recipient, the vault's counter and an expiry time, so whoever carries it to the chain pays the
network fee and can change nothing.

## Use it

1. Download `emergency-exit.html` and check its hash (see below).
2. Open the file. Choose the network. The mainnet vault contract is filled in.
3. Type the 24 words. The page shows the vault ids the phrase can open. These are public values.
4. Give the page the vault's state, four public values the signature depends on:
   - with internet, press "Read the vault" and it asks a Starknet node of your choice, or
   - without, look up `get_vault` for your vault id on any other device (the page prints the exact
     command and the explorer address) and paste the answer.
5. Enter the token, the amount and the address that should receive the funds, then sign.
6. Send the signed withdrawal with any of the ways the page offers: a browser wallet, one JSON call
   for a wallet or a script, a ready `sncast` or `starkli` command, or field by field in a block
   explorer's write tab.

For the highest care, do steps 2 to 5 on a computer that is offline, and carry only the signed
withdrawal (public data) to a device that is online.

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
sends a request only when "Read the vault" is pressed, and what it sends is the vault id and the
contract address. The page counts the requests it has made and shows the number at the top. The
words are never stored and never sent.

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
