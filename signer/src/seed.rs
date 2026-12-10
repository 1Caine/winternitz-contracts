//! Spec section 8: seed derivation from a BIP39 mnemonic.

use bip39::{Language, Mnemonic};
use starknet_crypto::Felt;
use zeroize::Zeroize;

use crate::hash::{hn, short_string};
use crate::Error;

/// Order of the Stark curve, `n`.
pub const EC_ORDER_HEX: &str = "0x800000000000010ffffffffffffffffb781126dcae7b2321e66a241adc64d2f";

/// The keys of one `(account, tree)` position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedKeys {
    /// Secret seed of the key tree.
    pub sk_seed: Felt,
    /// Public seed of the key tree.
    pub pub_seed: Felt,
    /// Stark curve private key of the account, in `1..n`.
    pub ec_priv: Felt,
}

/// A fresh 24 word English mnemonic from 256 bits of system randomness.
pub fn generate_mnemonic() -> Result<String, Error> {
    let mut entropy = [0u8; 32];
    getrandom::getrandom(&mut entropy).map_err(|_| Error::Random)?;
    let m = Mnemonic::from_entropy_in(Language::English, &entropy).map_err(|_| Error::Random)?;
    entropy.zeroize();
    Ok(m.to_string())
}

/// True when `phrase` is a valid 24 word English BIP39 mnemonic.
pub fn validate_mnemonic(phrase: &str) -> bool {
    parse(phrase).is_ok()
}

fn parse(phrase: &str) -> Result<Mnemonic, Error> {
    // The English word list is ASCII, so NFKD normalization is the identity
    // on every valid phrase and anything else fails the word lookup.
    let m = Mnemonic::parse_in_normalized(Language::English, phrase.trim())
        .map_err(|_| Error::BadMnemonic)?;
    if m.word_count() != 24 {
        return Err(Error::BadMnemonic);
    }
    Ok(m)
}

/// `master = Hn('WOTS_SEED_V1', c0, c1, c2)` where `c0, c1, c2` are the BIP39
/// seed bytes `[0..31]`, `[31..62]`, `[62..64]` as big endian felts.
pub fn master_from_mnemonic(phrase: &str) -> Result<Felt, Error> {
    let m = parse(phrase)?;
    // BIP39 seed with the empty passphrase.
    let mut seed = m.to_seed_normalized("");
    let master = master_from_seed(&seed);
    seed.zeroize();
    Ok(master)
}

/// Same as [`master_from_mnemonic`], starting from the 64 byte BIP39 seed.
pub fn master_from_seed(seed: &[u8; 64]) -> Felt {
    let c0 = Felt::from_bytes_be_slice(&seed[0..31]);
    let c1 = Felt::from_bytes_be_slice(&seed[31..62]);
    let c2 = Felt::from_bytes_be_slice(&seed[62..64]);
    hn(&[short_string("WOTS_SEED_V1"), c0, c1, c2])
}

/// The `account` under which every key tree of a Quantum Vault **v1** vault is derived.
pub const VAULT_V1_ACCOUNT: u32 = 0;

/// The `account` under which every key tree of a Quantum Vault **v2** vault is derived
/// (docs/SPEC-V2.md section 3).
///
/// A one-time key that signs two different messages is broken, and a v1 message is never
/// equal to a v2 message. So the two contracts must never share a tree. Deriving the v2
/// trees under their own account gives the same 24 words two disjoint families of trees:
/// `sk_seed` hashes the account, so no `(VAULT_V1_ACCOUNT, tree)` equals any
/// `(VAULT_V2_ACCOUNT, tree)`. The high bit keeps the value clear of small account numbers.
pub const VAULT_V2_ACCOUNT: u32 = 0x8000_0002;

/// `sk_seed(account, tree) = Hn('WOTS_SK_V1', master, account, tree)`.
pub fn sk_seed(master: &Felt, account: u32, tree: u32) -> Felt {
    hn(&[short_string("WOTS_SK_V1"), *master, Felt::from(account), Felt::from(tree)])
}

/// `pub_seed = Hn('WOTS_PUB_V1', sk_seed)`.
pub fn pub_seed(sk_seed: &Felt) -> Felt {
    hn(&[short_string("WOTS_PUB_V1"), *sk_seed])
}

/// `ec_priv(account) = Hn('WOTS_EC_V1', master, account) mod n`.
///
/// If the result is 0 the hash is retried as
/// `Hn('WOTS_EC_V1', master, account, counter)` with `counter = 1, 2, ...`
/// until it is non zero. The first attempt carries no counter.
pub fn ec_priv(master: &Felt, account: u32) -> Felt {
    let n = Felt::from_hex(EC_ORDER_HEX).expect("constant");
    let tag = short_string("WOTS_EC_V1");
    let mut counter: u32 = 0;
    loop {
        let raw = if counter == 0 {
            hn(&[tag, *master, Felt::from(account)])
        } else {
            hn(&[tag, *master, Felt::from(account), Felt::from(counter)])
        };
        // p < 2n, so one conditional subtraction reduces mod n.
        let reduced = if raw >= n { raw - n } else { raw };
        if reduced != Felt::ZERO {
            return reduced;
        }
        counter += 1;
    }
}

/// All keys of `(account, tree)` from a mnemonic.
pub fn derive_keys(phrase: &str, account: u32, tree: u32) -> Result<DerivedKeys, Error> {
    let master = master_from_mnemonic(phrase)?;
    Ok(derive_keys_from_master(&master, account, tree))
}

/// All keys of `(account, tree)` from the master felt.
pub fn derive_keys_from_master(master: &Felt, account: u32, tree: u32) -> DerivedKeys {
    let sk = sk_seed(master, account, tree);
    DerivedKeys { sk_seed: sk, pub_seed: pub_seed(&sk), ec_priv: ec_priv(master, account) }
}
