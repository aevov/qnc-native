//! The tests that give the binding rule its teeth: each one changes exactly one field and
//! requires a refusal. A hybrid that only proves "the good case passes" would also accept an
//! unbound concatenation, which is the construction this crate exists to replace.

use qnc_native::{
    pq_bind, pq_keygen, pq_public_key_from_seed, pq_sign, pq_sign_with_encoded_key, pq_verify,
    HybridSignature, ALG_ID, BIP340_PUBKEY_LEN, BIP340_SIG_LEN, PQ_BIND_LEN, PQ_SEED_LEN,
};

fn keys() -> ([u8; PQ_SEED_LEN], Vec<u8>) {
    let mut seed = [0u8; PQ_SEED_LEN];
    seed[0] = 0xA1;
    seed[31] = 0x7F;
    let kp = pq_keygen(&seed);
    (seed, kp.verifying_key)
}

fn other_keys() -> ([u8; PQ_SEED_LEN], Vec<u8>) {
    let mut seed = [0u8; PQ_SEED_LEN];
    seed[0] = 0xA2;
    let kp = pq_keygen(&seed);
    (seed, kp.verifying_key)
}

fn schnorr_bytes() -> Vec<u8> {
    (0..BIP340_SIG_LEN).map(|i| (i as u8) ^ 0x5A).collect()
}

fn pk_bip_bytes() -> Vec<u8> {
    (0..BIP340_PUBKEY_LEN).map(|i| (i as u8) ^ 0x33).collect()
}

/// A span shaped the way a QNS record's signed span will be once it carries `pq_bind`: the
/// record's own bytes, then the 32-byte digest of the post-quantum key the record authorizes.
/// The `usize` is the offset a verifier has to be given -- the tests pass a position, never
/// the digest, so they exercise the same route a real verifier takes.
fn span_for(record: &[u8], pq_pk: &[u8]) -> (Vec<u8>, usize) {
    let mut span = record.to_vec();
    let at = span.len();
    span.extend_from_slice(&pq_bind(pq_pk));
    (span, at)
}

#[test]
fn honest_pair_verifies() {
    let (seed, pq_pk) = keys();
    let schnorr = schnorr_bytes();
    let pk_bip = pk_bip_bytes();
    let (span, at) = span_for(b"a .q record naming one content hash", &pq_pk);
    let pq_sig = pq_sign(&seed, &pk_bip, &schnorr, &span).expect("sign");
    pq_verify(&pq_pk, &pk_bip, &schnorr, &span, &pq_sig, at)
        .expect("the honest case must verify");
}

#[test]
fn editing_the_message_refuses() {
    let (seed, pq_pk) = keys();
    let schnorr = schnorr_bytes();
    let pk_bip = pk_bip_bytes();
    let (signed, at) = span_for(b"record v1", &pq_pk);
    let pq_sig = pq_sign(&seed, &pk_bip, &schnorr, &signed).expect("sign");
    // Bound to the same key, so the digest check passes and it is the signature that refuses.
    let (edited, _) = span_for(b"record v2", &pq_pk);
    assert!(pq_verify(&pq_pk, &pk_bip, &schnorr, &edited, &pq_sig, at).is_err());
}

#[test]
fn swapping_in_another_classical_signature_refuses() {
    // This is the attack an unbound concatenation allows: keep a valid post-quantum
    // signature, pair it with a different BIP-340 half.
    let (seed, pq_pk) = keys();
    let pk_bip = pk_bip_bytes();
    let (span, at) = span_for(b"record", &pq_pk);
    let pq_sig = pq_sign(&seed, &pk_bip, &schnorr_bytes(), &span).expect("sign");
    let mut forged = schnorr_bytes();
    forged[0] ^= 1;
    assert!(pq_verify(&pq_pk, &pk_bip, &forged, &span, &pq_sig, at).is_err());
}

#[test]
fn swapping_in_another_classical_key_refuses() {
    let (seed, pq_pk) = keys();
    let schnorr = schnorr_bytes();
    let (span, at) = span_for(b"record", &pq_pk);
    let pq_sig = pq_sign(&seed, &pk_bip_bytes(), &schnorr, &span).expect("sign");
    let mut other_pk = pk_bip_bytes();
    other_pk[31] ^= 0x80;
    assert!(pq_verify(&pq_pk, &other_pk, &schnorr, &span, &pq_sig, at).is_err());
}

#[test]
fn a_signature_under_another_post_quantum_key_refuses() {
    let (seed, _) = keys();
    let (other_seed, other_pk) = other_keys();
    let schnorr = schnorr_bytes();
    let pk_bip = pk_bip_bytes();
    // A signature the other key genuinely made, over a span that names this record's key.
    let (span, at) = span_for(b"record", &pq_bind_key_of(&seed));
    let pq_sig = pq_sign(&other_seed, &pk_bip, &schnorr, &span).expect("sign");
    assert!(pq_verify(&other_pk, &pk_bip, &schnorr, &span, &pq_sig, at).is_err());
    let bound = pq_sign(&seed, &pk_bip, &schnorr, &span).expect("sign");
    assert!(pq_verify(&other_pk, &pk_bip, &schnorr, &span, &bound, at).is_err());
}

#[test]
fn a_wholly_substituted_post_quantum_pair_refuses() {
    // The downgrade this crate was missing, measured on station-a.bin before the check
    // existed: an attacker who can write the sidecar supplies a key the record never named
    // together with a signature that key really made, and both halves used to report fine.
    // The signature here is valid, the key is well-formed, and nothing about either half is
    // broken -- which is exactly why the refusal has to come from the span naming the key.
    let (seed, pq_pk) = keys();
    let (other_seed, other_pk) = other_keys();
    let schnorr = schnorr_bytes();
    let pk_bip = pk_bip_bytes();
    let (span, at) = span_for(b"record", &pq_pk);
    let substituted = pq_sign(&other_seed, &pk_bip, &schnorr, &span).expect("sign");
    let err = pq_verify(&other_pk, &pk_bip, &schnorr, &span, &substituted, at)
        .expect_err("a substituted pair must not verify");
    assert!(
        matches!(err, qnc_native::Error::PqBindMismatch),
        "expected the span to name the key, got {err}"
    );
    // Control for the row: the same substituted pair does verify against a span that names
    // that key, so the refusal above is the binding and not a broken fixture.
    let (their_span, their_at) = span_for(b"record", &other_pk);
    let theirs = pq_sign(&other_seed, &pk_bip, &schnorr, &their_span).expect("sign");
    pq_verify(&other_pk, &pk_bip, &schnorr, &their_span, &theirs, their_at)
        .expect("the substituted pair is valid for its own span");
}

#[test]
fn a_span_that_does_not_carry_the_bound_field_refuses() {
    // Two ways a caller can fail to supply the pin, and they report differently: a span short
    // enough that the offset runs off the end, and a span whose bytes at that offset are not
    // this key's digest.
    let (seed, pq_pk) = keys();
    let schnorr = schnorr_bytes();
    let pk_bip = pk_bip_bytes();
    let record = b"record";
    let pq_sig = pq_sign(
        &seed,
        &pk_bip,
        &schnorr,
        &span_for(record, &pq_pk).0,
    )
    .expect("sign");
    let (short_span, short_at) = (record.to_vec(), record.len());
    assert!(matches!(
        pq_verify(&pq_pk, &pk_bip, &schnorr, &short_span, &pq_sig, short_at),
        Err(qnc_native::Error::BadLength { .. })
    ));
    // Same length, wrong contents: 32 zero bytes where the record's digest should be.
    let mut blank = record.to_vec();
    blank.extend_from_slice(&[0u8; PQ_BIND_LEN]);
    assert!(matches!(
        pq_verify(&pq_pk, &pk_bip, &schnorr, &blank, &pq_sig, record.len()),
        Err(qnc_native::Error::PqBindMismatch)
    ));
}

#[test]
fn the_bound_field_names_exactly_one_key() {
    let (_, pq_pk) = keys();
    let (_, other_pk) = other_keys();
    let a = pq_bind(&pq_pk);
    assert_eq!(a.len(), PQ_BIND_LEN);
    assert_eq!(a, pq_bind(&pq_pk), "the digest is a function of the key, not of the call");
    assert_ne!(a, pq_bind(&other_pk), "two keys must not share a bound field");
    assert_ne!(a, pq_bind(&pq_pk[..PQ_BIND_LEN]), "a truncated key is a different key");
}

#[test]
fn wrong_widths_refuse_before_any_cryptography() {
    let (seed, pq_pk) = keys();
    let schnorr = schnorr_bytes();
    let pk_bip = pk_bip_bytes();
    let (span, at) = span_for(b"record", &pq_pk);
    let pq_sig = pq_sign(&seed, &pk_bip, &schnorr, &span).expect("sign");

    // short classical key
    assert!(pq_verify(&pq_pk, &pk_bip[..31], &schnorr, &span, &pq_sig, at).is_err());
    // short classical signature
    assert!(pq_verify(&pq_pk, &pk_bip, &schnorr[..63], &span, &pq_sig, at).is_err());
    // truncated post-quantum signature
    assert!(
        pq_verify(&pq_pk, &pk_bip, &schnorr, &span, &pq_sig[..pq_sig.len() - 1], at).is_err()
    );
    // truncated post-quantum key: refused as an undecodable key, before the digest is read
    let err = pq_verify(&pq_pk[..pq_pk.len() - 1], &pk_bip, &schnorr, &span, &pq_sig, at)
        .expect_err("a short key cannot be a verifying key");
    assert!(
        matches!(err, qnc_native::Error::Undecodable(_)),
        "the key must be rejected on width, not on binding: {err}"
    );
    // empty post-quantum signature -- the sentinel a careless caller might read as absent
    assert!(pq_verify(&pq_pk, &pk_bip, &schnorr, &span, &[], at).is_err());
}

#[test]
fn signing_is_deterministic_in_the_seed_and_message() {
    let (seed, pq_pk) = keys();
    let schnorr = schnorr_bytes();
    let pk_bip = pk_bip_bytes();
    let (span, _) = span_for(b"record", &pq_pk);
    let a = pq_sign(&seed, &pk_bip, &schnorr, &span).expect("sign a");
    let b = pq_sign(&seed, &pk_bip, &schnorr, &span).expect("sign b");
    assert_eq!(a, b, "two runs of one seed and one message must agree byte for byte");
}

#[test]
fn the_encoded_key_path_matches_the_seed_path() {
    // olokun signs from an encoded signing key; this crate signs from a seed. If those two
    // paths disagreed, the corpus would hold two ML-DSA implementations.
    let (seed, pq_pk) = keys();
    let encoded = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&ml_dsa::Seed::from(seed))
        .encode()
        .to_vec();
    let schnorr = schnorr_bytes();
    let pk_bip = pk_bip_bytes();
    let (span, _) = span_for(b"record", &pq_pk);
    let by_seed = pq_sign(&seed, &pk_bip, &schnorr, &span).expect("seed path");
    let by_key = pq_sign_with_encoded_key(&encoded, &pk_bip, &schnorr, &span).expect("key path");
    assert_eq!(by_seed, by_key);
    assert_eq!(pq_pk, pq_public_key_from_seed(&seed));
}

#[test]
fn envelope_round_trips_and_refuses_another_algorithm_label() {
    let (seed, pq_pk) = keys();
    let schnorr = schnorr_bytes();
    let pk_bip = pk_bip_bytes();
    let (span, at) = span_for(b"record", &pq_pk);
    let pq_sig = pq_sign(&seed, &pk_bip, &schnorr, &span).expect("sign");
    let env = HybridSignature {
        schnorr: schnorr.clone(),
        pq_public_key: pq_pk.clone(),
        pq_signature: pq_sig.clone(),
    };
    let bytes = env.encode();
    let back = HybridSignature::decode(&bytes).expect("decode");
    assert_eq!(back, env);
    back.verify(&span, &pk_bip, at).expect("envelope verify");

    let mut other_label = bytes.clone();
    other_label[0] ^= 1;
    assert!(HybridSignature::decode(&other_label).is_err());

    let mut truncated = bytes.clone();
    truncated.truncate(bytes.len() - 1);
    assert!(HybridSignature::decode(&truncated).is_err());

    let mut no_nul = bytes.clone();
    no_nul.truncate(ALG_ID.len());
    assert!(HybridSignature::decode(&no_nul).is_err());
}

#[test]
fn a_naive_concatenation_is_refused() {
    // The construction this crate replaces: sign the same bytes with both schemes and glue
    // the two signatures together. It verifies perfectly against a verifier that checks each
    // half on its own, and must be refused by one that binds them. If this row ever goes
    // green, the binding is decorative.
    let (seed, pq_pk) = keys();
    let schnorr = schnorr_bytes();
    let pk_bip = pk_bip_bytes();
    let (span, at) = span_for(b"record signed the lazy way", &pq_pk);

    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&ml_dsa::Seed::from(seed));
    let unbound = sk
        .sign_deterministic(&span, &[])
        .expect("sign")
        .encode()
        .to_vec();

    assert!(
        pq_verify(&pq_pk, &pk_bip, &schnorr, &span, &unbound, at).is_err(),
        "an ML-DSA signature over the bare message must not pass a bound verification"
    );

    // And the bound signature is a different string, so the two are not the same field
    // wearing different labels.
    let bound = pq_sign(&seed, &pk_bip, &schnorr, &span).expect("bound sign");
    assert_ne!(bound, unbound);
    assert!(pq_verify(&pq_pk, &pk_bip, &schnorr, &span, &bound, at).is_ok());
}

#[test]
fn reported_widths_are_the_widths_the_encoder_produces() {
    let (pk_len, sig_len, seed_len) = qnc_native::pq_widths();
    assert_eq!(seed_len, PQ_SEED_LEN);
    assert_eq!(PQ_BIND_LEN, 32, "the bound field is a SHA-256, whatever else changes");
    let (seed, pq_pk) = keys();
    assert_eq!(pq_pk.len(), pk_len, "pq_widths must agree with the key it just made");
    let schnorr = schnorr_bytes();
    let pk_bip = pk_bip_bytes();
    let pq_sig = pq_sign(&seed, &pk_bip, &schnorr, b"widths").expect("sign");
    assert_eq!(pq_sig.len(), sig_len);
    assert!(sig_len > 1024, "ML-DSA-65 is a kilobyte-scale signature, got {sig_len}");
}

#[test]
fn a_zero_seed_is_accepted_and_is_a_real_key() {
    // The scheme must not special-case the all-zero seed: a verifier that treats a zero
    // field as "absent" would skip the post-quantum half.
    let kp = pq_keygen(&[0u8; PQ_SEED_LEN]);
    let schnorr = schnorr_bytes();
    let pk_bip = pk_bip_bytes();
    let (span, at) = span_for(b"record", &kp.verifying_key);
    let pq_sig = pq_sign(&kp.seed, &pk_bip, &schnorr, &span).expect("sign");
    assert!(pq_verify(&kp.verifying_key, &pk_bip, &schnorr, &span, &pq_sig, at).is_ok());
    let mut other = schnorr_bytes();
    other[10] ^= 0x40;
    assert!(pq_verify(&kp.verifying_key, &pk_bip, &other, &span, &pq_sig, at).is_err());
    // The all-zero key is not the zero bytes a blanked bound field would read as.
    assert_ne!(pq_bind(&kp.verifying_key), [0u8; PQ_BIND_LEN]);
}

/// `pq_bind` over the key a seed produces, which is what a record carries. Written as a
/// function so the rows above name the record's key rather than a variable that happens to
/// hold it.
fn pq_bind_key_of(seed: &[u8; PQ_SEED_LEN]) -> Vec<u8> {
    pq_public_key_from_seed(seed)
}
