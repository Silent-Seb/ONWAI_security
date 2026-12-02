//! ECIES for the SUCI (TS 33.501 Annex C.3), profiles A and B.
//!
//! Encryption on the UE side (C.3.2, on top of SEC 1 v2 §5.1.3):
//!
//! 1. an ephemeral key pair `(r, R)` is generated on the profile's curve;
//! 2. `Z` = the Diffie-Hellman primitive of `r` and the home network public key (X25519, or ECC-CDH of SEC 1 §3.3.2, whose
//!    result is the x coordinate; the cofactor of secp256r1 is 1);
//! 3. `K = X9.63-KDF(Z, SharedInfo1 = R)` of length `enckeylen + icblen + mackeylen` = 16 + 16 + 32 octets, parsed as
//!    `EK` (leftmost 16), `ICB` (next 16) and `MK` (rightmost 32);
//! 4. `ciphertext = AES-128-CTR(EK, ICB, scheme input)`, the counter being the low 32 bits of the block (NIST SP 800-38A
//!    B.1 with m = 32; the ICB is T1);
//! 5. `tag = HMAC-SHA-256(MK, ciphertext ‖ SharedInfo2)` with SharedInfo2 empty, the 8 most significant octets;
//! 6. the scheme output is `R ‖ ciphertext ‖ tag`: for profile A `R` is the 32-octet X25519 public key with no prefix, for
//!    profile B the 33-octet compressed point (`02`/`03` ‖ x).
//!
//! De-concealment (C.3.3) recomputes `Z` from the home network private key and `R`, checks the tag in constant time
//! **before** deciphering, then deciphers. [`Derived`] carries the intermediate keys because the C.4 test data lists them and
//! `onwai-sec suci --explain` prints them; its `Debug` output is redacted.

use aes::Aes128;
use ctr::{
    Ctr32BE,
    cipher::{KeyIvInit, StreamCipher},
};
use p256::elliptic_curve::sec1::ToSec1Point;
use sec_core::{
    kdf::hmac_sha256,
    rng::Rng,
    secret::{Key128, Key256},
    secret_newtype,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{Error, x963};

/// Length of the MAC tag in the scheme output (`maclen`, C.3.4.1/C.3.4.2): 8 octets.
pub const MAC_LEN: usize = 8;
/// `enckeylen`: AES-128 key, 16 octets.
pub const ENC_KEY_LEN: usize = 16;
/// `icblen`: initial counter block, 16 octets.
pub const ICB_LEN: usize = 16;
/// `mackeylen`: HMAC-SHA-256 key, 32 octets.
pub const MAC_KEY_LEN: usize = 32;

secret_newtype!(
    PrivateKey,
    32,
    "A private key of profile A (32 octets, clamped by X25519) or B (a scalar in 1..n-1): the home network key, or the UE's ephemeral key."
);
/// The home network private key held by the SIDF.
pub type HomeNetworkPrivateKey = PrivateKey;

/// The two standardised ECIES profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// Profile A: Curve25519 / X25519, no point compression (protection scheme identifier 1).
    A,
    /// Profile B: secp256r1, compressed ephemeral key (protection scheme identifier 2).
    B,
}

impl Profile {
    /// Length of the ephemeral public key in the scheme output: 32 (A) or 33 (B) octets (TS 33.501 C.1).
    pub const fn ephemeral_len(self) -> usize {
        match self {
            Self::A => 32,
            Self::B => 33,
        }
    }

    /// Octets the scheme output adds to the scheme input: public key plus MAC (C.1: 256 + 64 bits for A, 264 + 64 for B).
    pub const fn overhead(self) -> usize {
        self.ephemeral_len() + MAC_LEN
    }
}

/// The keys derived from the shared secret (C.3.2, C.4.3.1 "Eph. Shared Key", "Eph. Enc. Key", "ICB", "Eph. mac key").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Derived {
    /// The Diffie-Hellman shared secret Z (32 octets for both profiles).
    pub shared: Key256,
    /// `EK`, the AES-128 key.
    pub enc_key: Key128,
    /// `ICB`, the initial counter block.
    pub icb: Key128,
    /// `MK`, the HMAC-SHA-256 key.
    pub mac_key: Key256,
}

/// The result of the UE-side encryption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Encrypted {
    /// `R`: 32 octets (A) or 33 compressed octets (B).
    pub ephemeral_public: Vec<u8>,
    /// Same length as the scheme input.
    pub ciphertext: Vec<u8>,
    /// The 8-octet tag.
    pub mac: [u8; MAC_LEN],
    /// The intermediate keys.
    pub derived: Derived,
}

impl Encrypted {
    /// `R ‖ ciphertext ‖ tag`, the scheme output of profile A or B.
    pub fn scheme_output(&self) -> Vec<u8> {
        let mut v =
            Vec::with_capacity(self.ephemeral_public.len() + self.ciphertext.len() + MAC_LEN);
        v.extend_from_slice(&self.ephemeral_public);
        v.extend_from_slice(&self.ciphertext);
        v.extend_from_slice(&self.mac);
        v
    }
}

/// The three parts of an ECIES scheme output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Parts<'a> {
    /// `R`, the ephemeral public key.
    pub ephemeral_public: &'a [u8],
    /// The enciphered scheme input.
    pub ciphertext: &'a [u8],
    /// The 8-octet MAC tag.
    pub mac: &'a [u8],
}

/// Splits a scheme output into `R`, ciphertext and tag; fails if it is shorter than the fixed part of the profile.
pub fn split_output(profile: Profile, output: &[u8]) -> Result<Parts<'_>, Error> {
    if output.len() < profile.overhead() {
        return Err(Error::Malformed(
            "scheme output shorter than public key plus MAC",
        ));
    }
    let (r, rest) = output.split_at(profile.ephemeral_len());
    let (ct, tag) = rest.split_at(rest.len() - MAC_LEN);
    Ok(Parts {
        ephemeral_public: r,
        ciphertext: ct,
        mac: tag,
    })
}

enum Point {
    A(x25519_dalek::PublicKey),
    B(p256::PublicKey),
}

fn parse_public(profile: Profile, bytes: &[u8]) -> Result<Point, Error> {
    match profile {
        Profile::A => {
            let a = <[u8; 32]>::try_from(bytes)
                .map_err(|_| Error::InvalidPublicKey("profile A public key is 32 octets"))?;
            Ok(Point::A(x25519_dalek::PublicKey::from(a)))
        }
        Profile::B => p256::PublicKey::from_sec1_bytes(bytes)
            .map(Point::B)
            .map_err(|_| {
                Error::InvalidPublicKey(
                    "not a SEC 1 point of secp256r1 (33 octets compressed or 65 uncompressed)",
                )
            }),
    }
}

fn compressed(pk: &p256::PublicKey) -> Vec<u8> {
    pk.to_sec1_point(true).as_bytes().to_vec()
}

/// The public key belonging to `private`: 32 octets (A) or the 33-octet compressed point (B).
pub fn public_key(profile: Profile, private: &PrivateKey) -> Result<Vec<u8>, Error> {
    match profile {
        Profile::A => {
            let s = x25519_dalek::StaticSecret::from(*private.expose());
            Ok(x25519_dalek::PublicKey::from(&s).to_bytes().to_vec())
        }
        Profile::B => {
            let sk = p256::SecretKey::from_slice(private.expose())
                .map_err(|_| Error::InvalidPrivateKey)?;
            Ok(compressed(&sk.public_key()))
        }
    }
}

/// Draws a private key from `rng`. Profile B retries until the scalar is in 1..n-1 (probability of a retry about 2⁻³²).
pub fn generate_private_key(profile: Profile, rng: &mut impl Rng) -> PrivateKey {
    loop {
        let candidate = PrivateKey::new(rng.bytes::<32>());
        match profile {
            Profile::A => return candidate,
            Profile::B => {
                if p256::SecretKey::from_slice(candidate.expose()).is_ok() {
                    return candidate;
                }
            }
        }
    }
}

/// `Z` and the octet string of `R` used as SharedInfo1, given our private key and the peer's public key.
fn agree(profile: Profile, private: &PrivateKey, peer: &Point) -> Result<Key256, Error> {
    match (profile, peer) {
        (Profile::A, Point::A(pk)) => {
            let s = x25519_dalek::StaticSecret::from(*private.expose());
            let z = s.diffie_hellman(pk);
            // RFC 7748 §6.1: a low-order peer key gives an all-zero secret; accept no such exchange.
            if !z.was_contributory() {
                return Err(Error::InvalidPublicKey(
                    "low-order X25519 point (all-zero shared secret)",
                ));
            }
            Ok(Key256::new(z.to_bytes()))
        }
        (Profile::B, Point::B(pk)) => {
            let sk = p256::SecretKey::from_slice(private.expose())
                .map_err(|_| Error::InvalidPrivateKey)?;
            let z = p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
            let mut b = [0u8; 32];
            b.copy_from_slice(z.raw_secret_bytes());
            Ok(Key256::new(b))
        }
        _ => Err(Error::InvalidPublicKey("key does not match the profile")),
    }
}

/// Step 3: `K = X9.63-KDF(Z, R)` split into `EK ‖ ICB ‖ MK`.
fn derive(shared: Key256, ephemeral_public: &[u8]) -> Result<Derived, Error> {
    let k = x963::kdf(
        shared.expose(),
        ephemeral_public,
        ENC_KEY_LEN + ICB_LEN + MAC_KEY_LEN,
    )?;
    let (ek, rest) = k.split_at(ENC_KEY_LEN);
    let (icb, mk) = rest.split_at(ICB_LEN);
    Ok(Derived {
        shared,
        enc_key: Key128::from_slice(ek, "EK")?,
        icb: Key128::from_slice(icb, "ICB")?,
        mac_key: Key256::from_slice(mk, "MK")?,
    })
}

fn ctr(derived: &Derived, data: &mut [u8]) {
    let mut c =
        Ctr32BE::<Aes128>::new(derived.enc_key.expose().into(), derived.icb.expose().into());
    c.apply_keystream(data);
}

fn tag(derived: &Derived, ciphertext: &[u8]) -> [u8; MAC_LEN] {
    // SharedInfo2 is the empty string, so the MAC input is the ciphertext alone.
    let full = hmac_sha256(derived.mac_key.expose(), ciphertext);
    let mut t = [0u8; MAC_LEN];
    t.copy_from_slice(&full[..MAC_LEN]);
    t
}

/// UE side with a given ephemeral private key (C.3.2). `home_public` is the home network public key: 32 octets for profile A,
/// SEC 1 compressed (33) or uncompressed (65) for profile B.
pub fn encrypt(
    profile: Profile,
    home_public: &[u8],
    ephemeral_private: &PrivateKey,
    plaintext: &[u8],
) -> Result<Encrypted, Error> {
    let peer = parse_public(profile, home_public)?;
    let shared = agree(profile, ephemeral_private, &peer)?;
    let ephemeral_public = public_key(profile, ephemeral_private)?;
    let derived = derive(shared, &ephemeral_public)?;
    let mut ciphertext = plaintext.to_vec();
    ctr(&derived, &mut ciphertext);
    let mac = tag(&derived, &ciphertext);
    Ok(Encrypted {
        ephemeral_public,
        ciphertext,
        mac,
        derived,
    })
}

/// Home network side (C.3.3): verifies the tag, then deciphers. Returns the scheme input and the derived keys.
pub fn decrypt(
    profile: Profile,
    home_private: &PrivateKey,
    scheme_output: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, Derived), Error> {
    let Parts {
        ephemeral_public: r,
        ciphertext: ct,
        mac: received_tag,
    } = split_output(profile, scheme_output)?;
    if profile == Profile::B && !matches!(r[0], 0x02 | 0x03) {
        return Err(Error::InvalidPublicKey(
            "profile B ephemeral key must be compressed (02 or 03 prefix)",
        ));
    }
    let peer = parse_public(profile, r)?;
    let shared = agree(profile, home_private, &peer)?;
    let derived = derive(shared, r)?;
    let expected = tag(&derived, ct);
    if !bool::from(expected.ct_eq(received_tag)) {
        return Err(Error::MacMismatch);
    }
    let mut plain = Zeroizing::new(ct.to_vec());
    ctr(&derived, &mut plain);
    Ok((plain, derived))
}
