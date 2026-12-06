# qnc-native

Hybrid post-quantum signatures for the cr8OS naming layer: a BIP-340 Schnorr signature over
secp256k1 and a FIPS 204 ML-DSA-65 signature, bound to each other so that swapping either half
for another record's half is refused.

This repository is separate from `cr8OS-complete-quantum`. It holds the post-quantum half only.
QNS — the `.q` naming and resolution layer — stays where it is and calls in through one binary and
one text format; see [`qns/INTEGRATION.md`](qns/INTEGRATION.md).

## Status, stated honestly

| Claim | Evidence |
| --- | --- |
| The binding rule works | `cargo test` — 15 rows, green |
| Each rule can fail | `sh tools/teeth-sweep.sh` — 5 mutants, each kills its own row, control green |
| The span can name the post-quantum key | row `a_wholly_substituted_post_quantum_pair_refuses`, killed by mutant `M5-span-pin-not-checked`; the record field itself is `qns/ROADMAP.md` phase 0 item 1 |
| The widths are what the code says | `qnc selftest` prints `WIDTHS seed=32 pq_pk=1952 pq_sig=3309 schnorr=64 pk_bip=32` |
| It is quantum-native compute | **No.** Not yet. |

The last row is the one that matters for anything published. This crate computes with the
RustCrypto `ml-dsa` crate on a classical control flow. The base-20 qudit formulation — the
lattice operation expressed as H₂₀ kinetics rather than as matrix arithmetic over a classical
field — is the target and it is not implemented here. Nothing in this repository should be
described as quantum-native compute until that path lands and a gate grades it. See
[`qns/ROADMAP.md`](qns/ROADMAP.md).

What *is* native to cr8OS already lives elsewhere and is not duplicated here: the BIP-340 side is
`user/cr8pkg.c` and its kernel counterpart, and this crate binds to those bytes rather than
reimplementing the curve.

## The rule

A signature is over a length-prefixed concatenation with a domain tag:

```
bind    = "CR8QNC/bind" || u32_le(pk_bip.len()) || u32_le(schnorr.len()) || pk_bip || schnorr || message
pq_bind = SHA-256("CR8QNC/bind" || pq_pk)   -- carried inside `message`, which is the signed span
```

and ML-DSA-65 signs `bind`. `pk_bip` is the publisher's 32-byte x-only key and `schnorr` is the
64-byte BIP-340 signature that is already inside the record. So the post-quantum half commits to
the classical half and to the key that made it, and `pq_verify` now works the other way too: it
reads the 32 bytes at the offset it is given, inside the same `message`, and refuses with
`Error::PqBindMismatch` unless they are `pq_bind` for the key supplied. A sidecar replaced whole —
new key, new signature, same record — is refused by that comparison, which is the downgrade that
was measured on `station-a.bin` before the check existed.

What is still missing is the field, not the check. No QNS record format carries `pq_bind` yet, so
there is no offset for a real record to point at: `specs/qns/record.v1.json` gains it under
`qns/ROADMAP.md` phase 0 item 1, which re-signs every fixture, and until that lands this rule is
proven against synthetic spans only (`tests/hybrid.rs`) and the helper refuses to verify a record
that carries nothing. Both lengths are checked before encoding, so the prefixes are what makes the
encoding self-describing rather than what makes it unambiguous — the fixed widths do that.

The reason is that concatenation is not a hybrid. If the two halves sign the same bytes
independently, an attacker who has one live signature from a victim gets two chances to pair it
with something: a classical signature from record A travels with a post-quantum signature from
record B, and a verifier that checks each half against `message` accepts. Binding removes that,
because the post-quantum signature is now over bytes that include the classical signature itself.
The row `a_naive_concatenation_is_refused` is the mutant that proves the difference, and mutant
`M4-halves-checked-separately` in the teeth sweep is the proof that the row has teeth.

## Build

`cargo build --offline`.

The `Cargo.lock` in this repository is not incidental. `ml-dsa 0.1.0-rc.2` pulls `sha3`, whose
current release needs a `keccak` version that is yanked, so a fresh resolve fails to build. The
lockfile carries the same pins the `cr8OS-2.0/orisha` tree already uses, and that is the supported
build:

```sh
cargo build --offline        # fine
cargo build                  # resolve failure, see PROVENANCE.md
sh tools/provenance-check.sh # says which pins are in force and why
```

## Use

```sh
qnc keygen  --seed <hex32>                     # PQ_PK, no secret printed
qnc sign    --seed-file k --pk-bip <hex> --schnorr <hex> --message-file m
qnc verify  --pq-pk <hex> --pk-bip <hex> --schnorr <hex> --pq <hex> --message-file m
qnc sidecar --seed-file k --pk-bip <hex> --schnorr <hex> --message-file m
qnc selftest
```

Exit codes: `0` succeeded, `1` a verification refused, `2` the command was unusable. `1` is a
result, not an error; `2` means nothing was checked.

Secret keys are taken from a file (`--seed-file`) and never from an argument, because arguments
are readable in another user's process list. The message is taken from a path or `-` for stdin on
the same grounds: a record body is longer than a comfortable argument and does not belong in
`ps`.

`qnc sidecar` prints the four lines `qns-native/src/pq.rs` reads. That format is the whole
interface between the two repositories.

## Layout

```
src/lib.rs          the binding rule, HybridSignature, the widths
src/bin/qnc.rs      the seven verbs
tests/hybrid.rs     15 rows: accept, four swaps, widths, determinism, encoding, naive concat,
                    the substituted pair, and what a span without the bound field does
tools/teeth-sweep.sh   mutation sweep over src/lib.rs
tools/provenance-check.sh  which crate pins are in force, and what they do not prove
qns/INTEGRATION.md  how QNS calls this, and what it refuses
qns/ROADMAP.md      the base-20 / QLVM path, and what is missing before any claim changes
PROVENANCE.md       dated record of where the post-quantum work in this corpus came from
```

## What is deliberately not here

* No ML-KEM. QNS records need authentication, not encapsulation, and a second primitive would be
  a second surface to bind. ML-KEM stays in `cr8OS-2.0/orisha/olokun`, which is where it was
  already implemented and tested.
* No key hierarchy, no certificate format, no revocation. Those are naming-layer questions.
* No quantum-native arithmetic yet. Stated above, and repeated in every document that could be
  quoted.
