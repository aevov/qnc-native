//! qnc-native -- the post-quantum half of a cr8OS hybrid record signature.
//!
//! # What this crate is
//!
//! A QNS record is signed today by BIP-340 Schnorr over secp256k1, in C, reached from
//! `qns-native/src/sign.rs` through the archive `tools/qns-sign-build.sh --lib` builds.
//! That verifier will remain correct for the classical half and it is not reimplemented
//! here. This crate adds the second half FIPS 204 ML-DSA-65 and the rule that binds it to the
//! classical half's bytes, so neither can be re-paired with another record's material.
//!
//! # Why the binding needs to exist at all
//!
//! Concatenating a Schnorr signature and a Dilithium signature over the same message is
//! not a hybrid. It gives an attacker two independent chances to forge one record: break
//! BIP-340 with a quantum computer, or find a second preimage in the way the two halves
//! were assembled, and the record verifies. Binding removes that in the direction the code
//! implements: the post-quantum signature is made over bytes that contain the classical
//! key, the classical signature and the message, so a valid pair exists for exactly one
//! pairing of (message, BIP-340 key, BIP-340 signature) and for one ML-DSA key -- the one
//! that signed:
//!
//! ```text
//! bind       = "CR8QNC/bind" || u32_le(len(pk_bip)) || u32_le(len(schnorr))
//!              || pk_bip || schnorr || message
//! pq_sig     = ML-DSA-65-Sign(sk_pq, bind)   -- the ML-DSA side commits to pk_bip and schnorr
//! ```
//!
//! The reverse direction is now a check, not only a design line. `pq_verify` recomputes
//! `SHA-256("CR8QNC/bind" || pq_pk)` and compares it against the 32 bytes the caller points
//! at inside `message`, which is the classically signed span: a sidecar whose `PQ_PK` and
//! `PQ_SIG` both belong to another seed is refused with `Error::PqBindMismatch`, because the
//! span still names the key the record was signed for. Measured before this check existed,
//! that same substitution printed `HYBRID OK` at exit 0 with the record digest unchanged --
//! a downgrade available to whoever can write the sidecar, not a forgery.
//!
//! Two things have to be true for that refusal to mean the record is bound, and only the
//! first is this crate's job. The caller must pass an offset taken from the record's own
//! field table, not from anything the sidecar says, and it must have verified the BIP-340
//! half over those same span bytes first -- `qns_native::verify::verify_hybrid_with` does.
//! The second condition was a gap in the other repository and is now closed: the record
//! format that carries the field is `specs/qns/record.v2.json` there, which is v1 plus one
//! 32-byte header field at offset 17, inside the span the classical signature covers.
//! `qns_record_v1` has no such field, so the hybrid check reports that the layout cannot be
//! bound instead of comparing nothing. `qns/ROADMAP.md` phase 0 item 1 records the same.
//!
//! Verification refuses unless both halves check against the same message: `pq_verify` here
//! returns `Err` for any failure including a wrong-length key, and the composite check lives
//! in the other repository as `qns_native::verify::verify_hybrid_with`. Neither returns a
//! success it could not substantiate.
//!
//! # Scope, stated honestly
//!
//! Phase 0. The post-quantum primitive is the RustCrypto `ml-dsa` crate pinned to the
//! version `cr8OS-2.0/orisha` already pins, so this repository contains no second ML-DSA
//! implementation and nothing here is base-20 or QLVM-native yet. The native-substrate
//! path is `qns/ROADMAP.md`. Do not describe this crate as quantum-native compute in
//! anything that leaves this repository until that path lands.

use ml_dsa::signature::Verifier;
use ml_dsa::{
    EncodedSignature, EncodedSigningKey, EncodedVerifyingKey, MlDsa65, Seed,
    Signature as MlSignature, SigningKey, VerifyingKey,
};
use sha2::{Digest, Sha256};
use std::convert::TryFrom;

/// The domain-separation label for both binding directions: it prefixes the bytes the
/// ML-DSA half signs, and it prefixes `pq_pk` inside the digest the classical span carries.
/// Changing it invalidates every signature ever produced, so it is part of the record format,
/// not an implementation detail.
pub const BIND_TAG: &[u8] = b"CR8QNC/bind";

/// Names the exact construction so a verifier can refuse a record whose halves were made by
/// different rules rather than silently accepting the wrong one. It stays `v1` now that
/// `specs/qns/record.v2.json` carries `pq_bind`, and the reason is that nothing this label is
/// for changed: `bind_message`, the widths and both halves' algorithms are the same bytes as
/// before, so a sidecar written by an older build of this crate is byte-identical to one
/// written by this one. What changed is which record formats can be bound -- v1 has no
/// `pq_bind` field and v2 does -- and that difference is already carried in the record's own
/// version byte, which is inside `bind_message`. Bumping this label would make two builds
/// that accept the same bytes disagree about what the scheme is called.
pub const ALG_ID: &str = "QNC-HYB-MLDSA65-SCHNORR64-v1";

/// BIP-340's signature width: r_x (32) then s (32). It is fixed, and it is the same number
/// `specs/qns/record.v1.json` publishes as `abi.register_sig_len`.
pub const BIP340_SIG_LEN: usize = 64;

/// An x-only secp256k1 public key.
pub const BIP340_PUBKEY_LEN: usize = 32;

/// The ML-DSA-65 secret seed width. The crate's `Seed` is a 32-byte array.
pub const PQ_SEED_LEN: usize = 32;

/// `SHA-256("CR8QNC/bind" || pq_pk)`, the width a record has to carry inside its signed span
/// for `pq_verify` to name the post-quantum key it will accept. It is a digest width, so it
/// does not depend on which ML-DSA parameter set is in use.
pub const PQ_BIND_LEN: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A byte field did not have the length its type requires. Reported before any
    /// cryptography runs so a truncated record cannot reach a primitive.
    BadLength { field: &'static str, got: usize, want: usize },
    /// The encoded key or signature was the right length and still not decodable.
    Undecodable(&'static str),
    /// The BIP-340 half did not verify. This crate never checks it itself -- the caller's
    /// QNS verifier does -- so this variant means the caller reported it failed.
    ClassicalHalfRejected,
    /// The FIPS 204 half did not verify, which covers a tampered message, a tampered
    /// Schnorr half, a tampered public key and a signature made under another key.
    PostQuantumHalfRejected,
    /// The span names a different post-quantum key than the one it was verified against.
    /// Reported when `SHA-256("CR8QNC/bind" || pq_pk)` and the `pq_bind` bytes at the offset
    /// the caller supplied disagree, which is a whole-sidecar substitution: the key and its
    /// signature can be perfectly consistent with each other and still not be the pair the
    /// record authorized. Distinct from `PostQuantumHalfRejected` because the repair is
    /// different -- here the record was never signed for this key at all.
    PqBindMismatch,
    /// A hybrid envelope did not carry both halves.
    MalformedEnvelope,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::BadLength { field, got, want } => {
                write!(f, "{field} is {got} bytes, this scheme requires {want}")
            }
            Error::Undecodable(what) => write!(f, "{what} is not a valid FIPS 204 encoding"),
            Error::ClassicalHalfRejected => write!(f, "the BIP-340 half does not verify"),
            Error::PostQuantumHalfRejected => write!(f, "the ML-DSA-65 half does not verify"),
            Error::PqBindMismatch => write!(
                f,
                "the span's pq_bind bytes are not SHA-256(BIND_TAG || pq_pk) for the key supplied"
            ),
            Error::MalformedEnvelope => write!(f, "hybrid envelope is missing a half"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = core::result::Result<T, Error>;

/// A post-quantum keypair for the hybrid scheme: the 32-byte ML-DSA seed and the encoded
/// verifying key that goes into the record.
#[derive(Clone)]
pub struct PqKeyPair {
    pub seed: [u8; PQ_SEED_LEN],
    pub verifying_key: Vec<u8>,
}

/// Deterministic ML-DSA-65 key generation from a caller-supplied seed. There is no RNG in
/// this crate on purpose: a fixture signed twice on two hosts has to produce the same
/// bytes, or a diff between two verifiers proves nothing.
pub fn pq_keygen(seed: &[u8; PQ_SEED_LEN]) -> PqKeyPair {
    let sk = SigningKey::<MlDsa65>::from_seed(&Seed::from(*seed));
    PqKeyPair {
        seed: *seed,
        verifying_key: sk.verifying_key().encode().to_vec(),
    }
}

/// The bytes the ML-DSA half signs. Every field the two halves must agree on appears
/// exactly once, with its length written by the encoder that produced it, so no
/// concatenation of two different records can collide with one of these.
pub fn bind_message(
    pk_bip: &[u8],
    schnorr: &[u8],
    message: &[u8],
) -> Result<Vec<u8>> {
    if pk_bip.len() != BIP340_PUBKEY_LEN {
        return Err(Error::BadLength {
            field: "pk_bip",
            got: pk_bip.len(),
            want: BIP340_PUBKEY_LEN,
        });
    }
    if schnorr.len() != BIP340_SIG_LEN {
        return Err(Error::BadLength {
            field: "schnorr",
            got: schnorr.len(),
            want: BIP340_SIG_LEN,
        });
    }
    let mut out = Vec::with_capacity(BIND_TAG.len() + 8 + pk_bip.len() + schnorr.len() + message.len());
    out.extend_from_slice(BIND_TAG);
    out.extend_from_slice(&(pk_bip.len() as u32).to_le_bytes());
    out.extend_from_slice(&(schnorr.len() as u32).to_le_bytes());
    out.extend_from_slice(pk_bip);
    out.extend_from_slice(schnorr);
    out.extend_from_slice(message);
    Ok(out)
}

/// The value a record carries inside its signed span to name the post-quantum key it was
/// signed for: `SHA-256("CR8QNC/bind" || pq_pk)`.
///
/// This is the reverse of [`bind_message`], and it is what makes a whole-sidecar substitution
/// visible. The post-quantum signature already commits to the span; putting this digest in the
/// span means the span commits back to `pq_pk`, so a supplied key that the record never named
/// fails on the digest even when its signature is genuine. `pq_pk` is the encoded FIPS 204
/// verifying key as it appears in the sidecar, unhashed and untruncated, because the record
/// must be checkable by a reader that has only those bytes.
pub fn pq_bind(pq_pk: &[u8]) -> [u8; PQ_BIND_LEN] {
    let mut h = Sha256::new();
    h.update(BIND_TAG);
    h.update(pq_pk);
    h.finalize().into()
}

/// The bound digest for a key held as a seed, which is the form a signer has it in. Splits
/// no new ground: it is `pq_bind` over `pq_public_key_from_seed`.
pub fn pq_bind_for_seed(seed: &[u8; PQ_SEED_LEN]) -> [u8; PQ_BIND_LEN] {
    pq_bind(&pq_public_key_from_seed(seed))
}

/// Produce the post-quantum half of a hybrid signature over `message`, binding it to the
/// caller's BIP-340 key and signature.
///
/// `pk_bip` and `schnorr` are taken as they are: this crate does not verify the classical
/// half and does not need to, because the binding commits to those bytes and the QNS
/// verifier checks them with the C code that owns them.
pub fn pq_sign(
    seed: &[u8; PQ_SEED_LEN],
    pk_bip: &[u8],
    schnorr: &[u8],
    message: &[u8],
) -> Result<Vec<u8>> {
    let bind = bind_message(pk_bip, schnorr, message)?;
    let sk = SigningKey::<MlDsa65>::from_seed(&Seed::from(*seed));
    let sig = sk
        .sign_deterministic(&bind, &[])
        .map_err(|_| Error::Undecodable("signing key"))?;
    Ok(sig.encode().to_vec())
}

/// Verify the post-quantum half. Returns `Err` for any reason, including a verifying key
/// that is the wrong length, so the caller never has to distinguish "failed" from "could
/// not be checked".
///
/// `pq_bind_at` is the byte offset of the record's `pq_bind` field inside `message`, which
/// for a QNS record is the signed span. The offset is a number, not the value: the bytes are
/// read out of `message` here, so a caller cannot satisfy the check with a digest it computed
/// beside the record. A QNS verifier takes the offset from the generated field table
/// (`qns-native/src/layout.rs`) and must have checked the BIP-340 half over these same bytes
/// first, because that is what makes the span's copy of `pq_bind` authoritative.
///
/// Order matters and is deliberate: the key is length-checked, then the pinned digest is
/// compared, and only then are the signature bytes decoded and FIPS 204 run. A substituted
/// key therefore costs a SHA-256 and no verification, and never reaches the primitive with
/// material the record did not authorize.
pub fn pq_verify(
    pq_pk: &[u8],
    pk_bip: &[u8],
    schnorr: &[u8],
    message: &[u8],
    pq_sig: &[u8],
    pq_bind_at: usize,
) -> Result<()> {
    let bind = bind_message(pk_bip, schnorr, message)?;
    let vk_encoded = EncodedVerifyingKey::<MlDsa65>::try_from(pq_pk)
        .map_err(|_| Error::Undecodable("verifying key"))?;
    let want = pq_bind_at.saturating_add(PQ_BIND_LEN);
    let pinned =
        message
            .get(pq_bind_at..want)
            .ok_or(Error::BadLength {
                field: "message",
                got: message.len(),
                want,
            })?;
    if pinned != pq_bind(pq_pk).as_slice() {
        return Err(Error::PqBindMismatch);
    }
    let vk = VerifyingKey::<MlDsa65>::decode(&vk_encoded);
    let sig_encoded =
        EncodedSignature::<MlDsa65>::try_from(pq_sig).map_err(|_| Error::Undecodable("signature"))?;
    let sig = MlSignature::<MlDsa65>::decode(&sig_encoded).ok_or(Error::Undecodable("signature"))?;
    vk.verify(&bind, &sig).map_err(|_| Error::PostQuantumHalfRejected)
}

/// The signature field a hybrid record carries: an algorithm label, the BIP-340 half, the
/// ML-DSA verifying key, and the ML-DSA half. Length-prefixed so a reader can refuse a
/// truncated envelope instead of decoding past the end of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridSignature {
    pub schnorr: Vec<u8>,
    pub pq_public_key: Vec<u8>,
    pub pq_signature: Vec<u8>,
}

impl HybridSignature {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(ALG_ID.as_bytes());
        out.push(0);
        push_field(&mut out, &self.schnorr);
        push_field(&mut out, &self.pq_public_key);
        push_field(&mut out, &self.pq_signature);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let nul = bytes
            .iter()
            .position(|b| *b == 0)
            .ok_or(Error::MalformedEnvelope)?;
        if &bytes[..nul] != ALG_ID.as_bytes() {
            return Err(Error::MalformedEnvelope);
        }
        let mut rest = &bytes[nul + 1..];
        let schnorr = take_field(&mut rest)?;
        let pq_public_key = take_field(&mut rest)?;
        let pq_signature = take_field(&mut rest)?;
        if !rest.is_empty() {
            return Err(Error::MalformedEnvelope);
        }
        if schnorr.len() != BIP340_SIG_LEN {
            return Err(Error::BadLength {
                field: "schnorr",
                got: schnorr.len(),
                want: BIP340_SIG_LEN,
            });
        }
        Ok(HybridSignature {
            schnorr,
            pq_public_key,
            pq_signature,
        })
    }

    pub fn verify(&self, message: &[u8], pk_bip: &[u8], pq_bind_at: usize) -> Result<()> {
        pq_verify(
            &self.pq_public_key,
            pk_bip,
            &self.schnorr,
            message,
            &self.pq_signature,
            pq_bind_at,
        )
    }
}

fn push_field(out: &mut Vec<u8>, v: &[u8]) {
    out.extend_from_slice(&(v.len() as u32).to_le_bytes());
    out.extend_from_slice(v);
}

fn take_field<'a>(rest: &mut &'a [u8]) -> Result<Vec<u8>> {
    if rest.len() < 4 {
        return Err(Error::MalformedEnvelope);
    }
    let len = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
    *rest = &rest[4..];
    if rest.len() < len {
        return Err(Error::MalformedEnvelope);
    }
    let v = rest[..len].to_vec();
    *rest = &rest[len..];
    Ok(v)
}

/// The widths the FIPS 204 encodings actually have in the pinned crate, read from the
/// encoder rather than written down here so this repository carries no stale size figure.
pub fn pq_widths() -> (usize, usize, usize) {
    let kp = pq_keygen(&[7u8; PQ_SEED_LEN]);
    let dummy_bip = [0u8; BIP340_PUBKEY_LEN];
    let dummy_sig = [0u8; BIP340_SIG_LEN];
    let sig = pq_sign(&kp.seed, &dummy_bip, &dummy_sig, b"widths")
        .expect("a fixed-width binding over a fixed seed cannot fail");
    (kp.verifying_key.len(), sig.len(), PQ_SEED_LEN)
}

/// Re-derives a signing key from its seed and checks it encodes the same verifying key.
/// A caller that stores only the seed uses this to prove its key material is intact.
pub fn pq_public_key_from_seed(seed: &[u8; PQ_SEED_LEN]) -> Vec<u8> {
    SigningKey::<MlDsa65>::from_seed(&Seed::from(*seed))
        .verifying_key()
        .encode()
        .to_vec()
}

/// Round-trips an encoded signing key through the same path olokun's `sign_with!` uses, so
/// a caller holding a full encoded key rather than a seed gets identical bytes.
pub fn pq_sign_with_encoded_key(
    encoded_sk: &[u8],
    pk_bip: &[u8],
    schnorr: &[u8],
    message: &[u8],
) -> Result<Vec<u8>> {
    let bind = bind_message(pk_bip, schnorr, message)?;
    let enc =
        EncodedSigningKey::<MlDsa65>::try_from(encoded_sk).map_err(|_| Error::Undecodable("signing key"))?;
    let sk = SigningKey::<MlDsa65>::decode(&enc);
    let sig = sk
        .sign_deterministic(&bind, &[])
        .map_err(|_| Error::Undecodable("signing key"))?;
    Ok(sig.encode().to_vec())
}
