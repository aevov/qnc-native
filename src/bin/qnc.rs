//! qnc -- the command the QNS verifier calls for the post-quantum half.
//!
//! Exit codes are part of the contract, because a shell caller that reads only stdout will
//! treat a crash as a pass:
//!
//!   0  the operation succeeded (for `verify`: the post-quantum signature is valid over the
//!      binding of exactly the classical key, classical signature and message supplied, AND
//!      the 32 bytes at `--pq-bind-at` inside that message are SHA-256("CR8QNC/bind" || pq_pk)
//!      -- this verb does not check the classical signature itself)
//!   1  `verify` completed and refused -- the record is not authentic
//!   2  the command itself was unusable -- bad hex, unreadable file, missing argument
//!
//! A refusal to read a key is never reported as rc 1, so "we could not check" cannot be
//! mistaken for "it did not check out". `--pq-bind-at` has no default and `verify` exits 2
//! without it: a silently unbound verification is the downgrade this check was written to
//! remove, so the flag is mandatory rather than advisory.

use qnc_native::{
    pq_bind, pq_keygen, pq_sign, pq_verify, pq_widths, HybridSignature, BIP340_PUBKEY_LEN,
    BIP340_SIG_LEN, PQ_SEED_LEN,
};
use std::io::Read;
use std::process::exit;

fn die(msg: &str) -> ! {
    eprintln!("qnc: {msg}");
    exit(2)
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err(format!("hex string has odd length {}", s.len()));
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    let mut i = 0;
    while i < b.len() {
        let hi = hexny(b[i])?;
        let lo = hexny(b[i + 1])?;
        out.push(hi << 4 | lo);
        i += 2;
    }
    Ok(out)
}

fn hexny(c: u8) -> Result<u8, String> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(format!("'{c}' is not a hex digit")),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn read_message(spec: &str) -> Vec<u8> {
    if spec == "-" {
        let mut buf = Vec::new();
        std::io::stdin()
            .read_to_end(&mut buf)
            .unwrap_or_else(|e| die(&format!("cannot read message from stdin: {e}")));
        return buf;
    }
    std::fs::read(spec).unwrap_or_else(|e| die(&format!("cannot read message file {spec}: {e}")))
}

fn read_seed_file(path: &str) -> [u8; PQ_SEED_LEN] {
    let raw = std::fs::read(path).unwrap_or_else(|e| die(&format!("cannot read {path}: {e}")));
    let trimmed: Vec<u8> = raw.iter().copied().filter(|b| !b.is_ascii_whitespace()).collect();
    let bytes = if trimmed.len() == PQ_SEED_LEN * 2 && trimmed.iter().all(|b| b.is_ascii_hexdigit())
    {
        unhex(&String::from_utf8_lossy(&trimmed)).unwrap_or_else(|e| die(&e))
    } else if trimmed.len() == PQ_SEED_LEN {
        trimmed
    } else {
        die(&format!(
            "{path} holds {} bytes, a seed is {PQ_SEED_LEN} raw bytes or {} hex characters",
            trimmed.len(),
            PQ_SEED_LEN * 2
        ));
    };
    let mut out = [0u8; PQ_SEED_LEN];
    out.copy_from_slice(&bytes);
    out
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let cmd = argv.first().cloned().unwrap_or_default();
    let rest = &argv[1..];

    match cmd.as_str() {
        "keygen" => {
            let seed: [u8; PQ_SEED_LEN] = match arg(rest, "--seed-file") {
                Some(p) => read_seed_file(&p),
                None => match arg(rest, "--seed") {
                    Some(h) => {
                        let b = unhex(&h).unwrap_or_else(|e| die(&e));
                        if b.len() != PQ_SEED_LEN {
                            die(&format!("--seed is {} bytes, want {PQ_SEED_LEN}", b.len()));
                        }
                        let mut s = [0u8; PQ_SEED_LEN];
                        s.copy_from_slice(&b);
                        s
                    }
                    None => die("keygen needs --seed <hex> or --seed-file <path>; it will not \
                                invent a seed, because an unreachable RNG makes a fixture \
                                unreproducible"),
                },
            };
            let kp = pq_keygen(&seed);
            println!("ALG {}", qnc_native::ALG_ID);
            println!("SEED {}", hex(&seed));
            println!("PQ_PK {}", hex(&kp.verifying_key));
            // The 32 bytes the record must carry inside its signed span for this key. Printed
            // here rather than in `sidecar` because the sidecar is what an attacker can rewrite:
            // the value that matters is the one the signer copies into the record.
            println!("PQ_BIND {}", hex(&pq_bind(&kp.verifying_key)));
        }

        "sign" => {
            let seed = read_seed_file(&arg(rest, "--seed-file").unwrap_or_else(|| {
                die("sign needs --seed-file <path>; a secret key is never taken as an argument, \
                    because argv is visible in another user's ps output")
            }));
            let pk_bip = unhex(&arg(rest, "--pk-bip").unwrap_or_else(|| die("sign needs --pk-bip <hex>")))
                .unwrap_or_else(|e| die(&e));
            let schnorr =
                unhex(&arg(rest, "--schnorr").unwrap_or_else(|| die("sign needs --schnorr <hex>")))
                    .unwrap_or_else(|e| die(&e));
            let msg = read_message(
                &arg(rest, "--message-file")
                    .unwrap_or_else(|| die("sign needs --message-file <path|->")),
            );
            let sig = match pq_sign(&seed, &pk_bip, &schnorr, &msg) {
                Ok(s) => s,
                Err(e) => die(&format!("cannot sign: {e}")),
            };
            println!("ALG {}", qnc_native::ALG_ID);
            println!("PQ_SIG {}", hex(&sig));
        }

        "verify" => {
            let pq_pk =
                unhex(&arg(rest, "--pq-pk").unwrap_or_else(|| die("verify needs --pq-pk <hex>")))
                    .unwrap_or_else(|e| die(&e));
            let pk_bip =
                unhex(&arg(rest, "--pk-bip").unwrap_or_else(|| die("verify needs --pk-bip <hex>")))
                    .unwrap_or_else(|e| die(&e));
            let schnorr =
                unhex(&arg(rest, "--schnorr").unwrap_or_else(|| die("verify needs --schnorr <hex>")))
                    .unwrap_or_else(|e| die(&e));
            let pq_sig =
                unhex(&arg(rest, "--pq").unwrap_or_else(|| die("verify needs --pq <hex>")))
                    .unwrap_or_else(|e| die(&e));
            let msg = read_message(
                &arg(rest, "--message-file")
                    .unwrap_or_else(|| die("verify needs --message-file <path|->")),
            );
            // Required, with no default: an offset guessed at by a caller that never looked at
            // the field table would compare the key against 32 bytes of whatever follows it.
            let pq_bind_at = arg(rest, "--pq-bind-at")
                .unwrap_or_else(|| die("verify needs --pq-bind-at <offset of pq_bind in the span>"))
                .parse::<usize>()
                .unwrap_or_else(|_| die("--pq-bind-at must be a byte offset in decimal"));
            match pq_verify(&pq_pk, &pk_bip, &schnorr, &msg, &pq_sig, pq_bind_at) {
                Ok(()) => {
                    println!("QNC VERIFY OK");
                    exit(0);
                }
                Err(e) => {
                    println!("QNC VERIFY FAIL {e}");
                    exit(1);
                }
            }
        }

        "wrap" => {
            // Emit the exact bytes a hybrid QNS record puts in its signature field.
            let seed = read_seed_file(&arg(rest, "--seed-file").unwrap_or_else(|| {
                die("wrap needs --seed-file <path>")
            }));
            let pk_bip = unhex(&arg(rest, "--pk-bip").unwrap_or_else(|| die("wrap needs --pk-bip")))
                .unwrap_or_else(|e| die(&e));
            let schnorr =
                unhex(&arg(rest, "--schnorr").unwrap_or_else(|| die("wrap needs --schnorr")))
                    .unwrap_or_else(|e| die(&e));
            let msg = read_message(
                &arg(rest, "--message-file").unwrap_or_else(|| die("wrap needs --message-file")),
            );
            let pq_sig = pq_sign(&seed, &pk_bip, &schnorr, &msg).unwrap_or_else(|e| die(&e.to_string()));
            let env = HybridSignature {
                schnorr,
                pq_public_key: pq_keygen(&seed).verifying_key,
                pq_signature: pq_sig,
            };
            let bytes = env.encode();
            println!("LEN {}", bytes.len());
            println!("ENVELOPE {}", hex(&bytes));
        }

        "unwrap" => {
            let bytes =
                unhex(&arg(rest, "--envelope").unwrap_or_else(|| die("unwrap needs --envelope <hex>")))
                    .unwrap_or_else(|e| die(&e));
            let env = match HybridSignature::decode(&bytes) {
                Ok(e) => e,
                Err(err) => {
                    println!("QNC UNWRAP FAIL {err}");
                    exit(1);
                }
            };
            println!("SCHNORR {}", hex(&env.schnorr));
            println!("PQ_PK {}", hex(&env.pq_public_key));
            println!("PQ_SIG {}", hex(&env.pq_signature));
        }

        "sidecar" => {
            // The detached post-quantum signature a QNS record travels with, in the exact
            // form qns-native/src/pq.rs reads. It is emitted here rather than assembled by a
            // shell script so the record-side caller and the producer share one encoder.
            let seed = read_seed_file(&arg(rest, "--seed-file").unwrap_or_else(|| {
                die("sidecar needs --seed-file <path>")
            }));
            let pk_bip =
                unhex(&arg(rest, "--pk-bip").unwrap_or_else(|| die("sidecar needs --pk-bip")))
                    .unwrap_or_else(|e| die(&e));
            let schnorr =
                unhex(&arg(rest, "--schnorr").unwrap_or_else(|| die("sidecar needs --schnorr")))
                    .unwrap_or_else(|e| die(&e));
            let msg = read_message(
                &arg(rest, "--message-file").unwrap_or_else(|| die("sidecar needs --message-file")),
            );
            let pq_sig = match pq_sign(&seed, &pk_bip, &schnorr, &msg) {
                Ok(s) => s,
                Err(e) => die(&format!("cannot sign: {e}")),
            };
            let kp = pq_keygen(&seed);
            println!("QNC-SC1");
            println!("ALG {}", qnc_native::ALG_ID);
            println!("PQ_PK {}", hex(&kp.verifying_key));
            println!("PQ_SIG {}", hex(&pq_sig));
        }

        "selftest" => {
            let (pk_len, sig_len, seed_len) = pq_widths();
            let mut results: Vec<(&str, bool)> = Vec::new();
            let mut check = |name: &'static str, ok: bool| results.push((name, ok));

            let seed = [0x2Cu8; PQ_SEED_LEN];
            let kp = pq_keygen(&seed);
            let pk_bip = vec![0x11u8; BIP340_PUBKEY_LEN];
            let schnorr = vec![0x22u8; BIP340_SIG_LEN];
            // A span that carries its own bound field, which is the shape a QNS record will
            // have once the schema does. The digest sits at a stated offset; every check below
            // names that offset rather than the bytes, so a caller cannot pass the value
            // beside the span and have it count.
            let mut msg = b"selftest record".to_vec();
            let pq_bind_at = msg.len();
            msg.extend_from_slice(&pq_bind(&kp.verifying_key));
            let sig = pq_sign(&kp.seed, &pk_bip, &schnorr, &msg).expect("selftest sign");
            check(
                "honest pair verifies",
                pq_verify(&kp.verifying_key, &pk_bip, &schnorr, &msg, &sig, pq_bind_at).is_ok(),
            );

            let mut flipped = schnorr.clone();
            flipped[0] ^= 1;
            check(
                "swapped classical half refuses",
                pq_verify(&kp.verifying_key, &pk_bip, &flipped, &msg, &sig, pq_bind_at).is_err(),
            );
            let mut edited = msg.clone();
            edited[0] ^= 1;
            check(
                "edited message refuses",
                pq_verify(&kp.verifying_key, &pk_bip, &schnorr, &edited, &sig, pq_bind_at).is_err(),
            );
            check(
                "empty post-quantum signature refuses",
                pq_verify(&kp.verifying_key, &pk_bip, &schnorr, &msg, &[], pq_bind_at).is_err(),
            );
            check(
                "truncated post-quantum key refuses",
                pq_verify(
                    &kp.verifying_key[..kp.verifying_key.len() - 1],
                    &pk_bip,
                    &schnorr,
                    &msg,
                    &sig,
                    pq_bind_at,
                )
                .is_err(),
            );
            // The case the whole check exists for: another seed's key and that key's own valid
            // signature, against a span that names this one.
            let other = pq_keygen(&[0xF8u8; PQ_SEED_LEN]);
            let other_sig =
                pq_sign(&other.seed, &pk_bip, &schnorr, &msg).expect("selftest sign");
            check(
                "substituted post-quantum pair refuses",
                pq_verify(&other.verifying_key, &pk_bip, &schnorr, &msg, &other_sig, pq_bind_at)
                    .is_err(),
            );
            check(
                "span with no bound field refuses",
                pq_verify(
                    &kp.verifying_key,
                    &pk_bip,
                    &schnorr,
                    &msg[..pq_bind_at],
                    &sig,
                    pq_bind_at,
                )
                .is_err(),
            );
            let env = HybridSignature {
                schnorr: schnorr.clone(),
                pq_public_key: kp.verifying_key.clone(),
                pq_signature: sig.clone(),
            };
            let bytes = env.encode();
            check(
                "envelope round-trips",
                HybridSignature::decode(&bytes).map(|d| d == env).unwrap_or(false),
            );
            check(
                "keygen is deterministic",
                pq_keygen(&seed).verifying_key == kp.verifying_key,
            );

            let mut fails = 0usize;
            for (name, ok) in &results {
                if *ok {
                    println!("PASS {name}");
                } else {
                    println!("FAIL {name}");
                    fails += 1;
                }
            }
            println!(
                "WIDTHS seed={seed_len} pq_pk={pk_len} pq_sig={sig_len} schnorr={BIP340_SIG_LEN} pk_bip={BIP340_PUBKEY_LEN}"
            );
            println!("ALG {}", qnc_native::ALG_ID);
            println!("CHECKS {} PASS {} FAIL {}", results.len(), results.len() - fails, fails);
            if fails != 0 {
                exit(1);
            }
            println!("QNC SELFTEST OK");
        }

        other => die(&format!(
            "unknown command '{other}'; expected keygen | sign | verify | wrap | unwrap | sidecar | selftest"
        )),
    }
}
