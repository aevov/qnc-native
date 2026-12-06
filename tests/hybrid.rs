//! The tests that give the binding rule its teeth: each one changes exactly one field and
//! requires a refusal. A hybrid that only proves "the good case passes" would also accept
//! an unbound concatenation, which is the construction this crate exists to replace.

use qnc_native::{
    pq_keygen, pq_public_key_from_seed, pq_sign, pq_sign_with_encoded_key, pq_verify,
    HybridSignature, ALG_ID, BIP340_PUBKEY_LEN, BIP340_SIG_LEN, PQ_SEED_LEN,
};

fn keys() -> ([u8; PQ_SEED_LEN], Vec<u8>) {
    let mut seed = [0u8; PQ_SEED_LEN];
    seed[0] = 0xA1;
    seed[31] = 0x7F;
    let kp = pq_keygen(&seed);
    (seed, kp.verifying_key)
}

fn schnorr_bytes() -> Vec<u8> {
    (0..BIP340_SIG_LEN).map(|i| (i as u8) ^ 0x5A).collect()
}

fn pk_bip_bytes() -> Vec<u8> {
    (0..BIP340_PUBKEY_LEN).map(|i| (i as u8) ^ 0x33).collect()
}

#[test]
fn honest_pair_verifies() {
    let (seed, pq_pk) = keys();
    let msg = b"a .q record naming one content hash";
    let schnorr = schnorr_bytes();
    let pk_bip = pk_bip_bytes();
    let pq_sig = pq_sign(&seed, &pk_bip, &schnorr, msg).expect("sign");
    pq_verify(&pq_pk, &pk_bip, &schnorr, msg, &pq_sig).expect("the honest case must verify");
}

#[test]
fn editing_the_message_refuses() {
    let (seed, pq_pk) = keys();
    let schnorr = schnorr_bytes();
    let pk_bip = pk_bip_bytes();
    let pq_sig = pq_sign(&seed, &pk_bip, &schnorr, b"record v1").expect("sign");
    assert!(pq_verify(&pq_pk, &pk_bip, &schnorr, b"record v2", &pq_sig).is_err());
}

#[test]
fn swapping_in_another_classical_signature_refuses() {
    // This is the attack an unbound concatenation allows: keep a valid post-quantum
    // signature, pair it with a different BIP-340 half.
    let (seed, pq_pk) = keys();
    let pk_bip = pk_bip_bytes();
    let pq_sig = pq_sign(&seed, &pk_bip, &schnorr_bytes(), b"record").expect("sign");
    let mut forged = schnorr_bytes();
    forged[0] ^= 1;
    assert!(pq_verify(&pq_pk, &pk_bip, &forged, b"record", &pq_sig).is_err());
}

#[test]
fn swapping_in_another_classical_key_refuses() {
    let (seed, pq_pk) = keys();
    let schnorr = schnorr_bytes();
    let pq_sig = pq_sign(&seed, &pk_bip_bytes(), &schnorr, b"record").expect("sign");
    let mut other_pk = pk_bip_bytes();
    other_pk[31] ^= 0x80;
    assert!(pq_verify(&pq_pk, &other_pk, &schnorr, b"record", &pq_sig).is_err());
}

#[test]
fn a_signature_under_another_post_quantum_key_refuses() {
    let (seed, _) = keys();
    let (other_seed, other_pk) = {
        let mut s = [0u8; PQ_SEED_LEN];
        s[0] = 0xA2;
        let kp = pq_keygen(&s);
        (s, kp.verifying_key)
    };
    let schnorr = schnorr_bytes();
    let pk_bip = pk_bip_bytes();
    let pq_sig = pq_sign(&other_seed, &pk_bip, &schnorr, b"record").expect("sign");
    let _ = seed;
    assert!(pq_verify(&other_pk, &pk_bip, &schnorr, b"record", &pq_sig).is_ok());
    let bound = pq_sign(&seed, &pk_bip, &schnorr, b"record").expect("sign");
    assert!(pq_verify(&other_pk, &pk_bip, &schnorr, b"record", &bound).is_err());
}

#[test]
fn wrong_widths_refuse_before_any_cryptography() {
    let (seed, pq_pk) = keys();
    let schnorr = schnorr_bytes();
    let pk_bip = pk_bip_bytes();
    let pq_sig = pq_sign(&seed, &pk_bip, &schnorr, b"record").expect("sign");

    // short classical key
    assert!(pq_verify(&pq_pk, &pk_bip[..31], &schnorr, b"record", &pq_sig).is_err());
    // short classical signature
    assert!(pq_verify(&pq_pk, &pk_bip, &schnorr[..63], b"record", &pq_sig).is_err());
    // truncated post-quantum signature
    assert!(pq_verify(&pq_pk, &pk_bip, &schnorr, b"record", &pq_sig[..pq_sig.len() - 1]).is_err());
    // truncated post-quantum key
    assert!(pq_verify(&pq_pk[..pq_pk.len() - 1], &pk_bip, &schnorr, b"record", &pq_sig).is_err());
    // empty post-quantum signature -- the sentinel a careless caller might read as absent
    assert!(pq_verify(&pq_pk, &pk_bip, &schnorr, b"record", &[]).is_err());
}

#[test]
fn signing_is_deterministic_in_the_seed_and_message() {
    let (seed, _) = keys();
    let schnorr = schnorr_bytes();
    let pk_bip = pk_bip_bytes();
    let a = pq_sign(&seed, &pk_bip, &schnorr, b"record").expect("sign a");
    let b = pq_sign(&seed, &pk_bip, &schnorr, b"record").expect("sign b");
    assert_eq!(a, b, "two runs of one seed and one message must agree byte for byte");
}

#[test]
fn the_encoded_key_path_matches_the_seed_path() {
    // olokun signs from an encoded signing key; this crate signs from a seed. If those two
    // paths disagreed, the corpus would hold two ML-DSA implementations.
    let (seed, _) = keys();
    let encoded = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&ml_dsa::Seed::from(seed))
        .encode()
        .to_vec();
    let schnorr = schnorr_bytes();
    let pk_bip = pk_bip_bytes();
    let by_seed = pq_sign(&seed, &pk_bip, &schnorr, b"record").expect("seed path");
    let by_key = pq_sign_with_encoded_key(&encoded, &pk_bip, &schnorr, b"record").expect("key path");
    assert_eq!(by_seed, by_key);
    let kp = pq_keygen(&seed);
    assert_eq!(kp.verifying_key, pq_public_key_from_seed(&seed));
}

#[test]
fn envelope_round_trips_and_refuses_another_algorithm_label() {
    let (seed, pq_pk) = keys();
    let schnorr = schnorr_bytes();
    let pk_bip = pk_bip_bytes();
    let pq_sig = pq_sign(&seed, &pk_bip, &schnorr, b"record").expect("sign");
    let env = HybridSignature {
        schnorr: schnorr.clone(),
        pq_public_key: pq_pk.clone(),
        pq_signature: pq_sig.clone(),
    };
    let bytes = env.encode();
    let back = HybridSignature::decode(&bytes).expect("decode");
    assert_eq!(back, env);
    back.verify(b"record", &pk_bip).expect("envelope verify");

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
    let msg = b"record signed the lazy way";
    let schnorr = schnorr_bytes();
    let pk_bip = pk_bip_bytes();

    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&ml_dsa::Seed::from(seed));
    let unbound = sk
        .sign_deterministic(msg, &[])
        .expect("sign")
        .encode()
        .to_vec();

    assert!(
        pq_verify(&pq_pk, &pk_bip, &schnorr, msg, &unbound).is_err(),
        "an ML-DSA signature over the bare message must not pass a bound verification"
    );

    // And the bound signature is a different string, so the two are not the same field
    // wearing different labels.
    let bound = pq_sign(&seed, &pk_bip, &schnorr, msg).expect("bound sign");
    assert_ne!(bound, unbound);
    assert!(pq_verify(&pq_pk, &pk_bip, &schnorr, msg, &bound).is_ok());
}

#[test]
fn reported_widths_are_the_widths_the_encoder_produces() {
    let (pk_len, sig_len, seed_len) = qnc_native::pq_widths();
    assert_eq!(seed_len, PQ_SEED_LEN);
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
    let pq_sig = pq_sign(&kp.seed, &pk_bip, &schnorr, b"record").expect("sign");
    assert!(pq_verify(&kp.verifying_key, &pk_bip, &schnorr, b"record", &pq_sig).is_ok());
    let mut other = schnorr_bytes();
    other[10] ^= 0x40;
    assert!(pq_verify(&kp.verifying_key, &pk_bip, &other, b"record", &pq_sig).is_err());
}
