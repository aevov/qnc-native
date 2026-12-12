# quantum-lattice-cryptography

The post-quantum half of a cr8OS record signature: a FIPS 204 ML-DSA-65 signature bound to the
BIP-340 Schnorr signature the record already carries, so that neither half can be combined with
another record's half and still verify.

This repository was named `qnc-native` until 2026-12-10, when it was renamed on GitHub and given
14 topics. `https://github.com/aevov/qnc-native` answers 301 to this URL. The Cargo package inside
is still `qnc-native` -- `Cargo.toml` carries that name, the library is imported as `qnc_native`,
and the binary is `qnc` -- and renaming the package is a separate change. Two files carry the rename
and nothing else does: this README, and one error message in `tools/provenance-check.sh`, which said
"run it from the qnc-native root" and now says "run it from the repository root". No code, no test
and no build logic was modified.

This repository holds the post-quantum signature code, one primitive at a time, with a test and a
mutation check behind each claim. It is separate from `cr8OS-complete-quantum` and contains only the
post-quantum half. QNS — the `.q` naming and resolution layer — stays where it is and calls in
through one binary and one text format; see [`qns/INTEGRATION.md`](qns/INTEGRATION.md).


## Preconditions

[Quantum Lattice Cryptography Pre-requisites]: ([https://github.com/aevov/quantum-internet/blob/main/DELINEATION.md](https://github.com/aevov/auf-papers/blob/master/papers-2026-10-12/geometric-reasoning-impossibility-paper.pdf])





## Lineage

This crate is the post-quantum signing half of the Wave 5 quantum web naming layer: it signs QNS
records, and the record format that carries its field (`specs/qns/record.v2.json`) lives in the
cr8OS checkout. The wave ladder this sits on is published in
[quantum-web-standards](https://github.com/aevov/quantum-web-standards) (WAVE-LADDER.md maps the
external AI-wave and web-wave literature onto AUF Waves 3, 3.5, 4, 5 and 6.5; REFERENCES.md indexes
the repositories by rung). The quantum internet vs quantum web boundary is fixed in
[quantum-internet/DELINEATION.md](https://github.com/aevov/quantum-internet/blob/main/DELINEATION.md):
this repository is on the quantum web side — post-quantum signatures on classical infrastructure,
with no entanglement-level hardware claim, consistent with the "No. Not yet." row in the Status
table below and with "What we do not claim".

Seniority for this line is carried by the dated record below (dates read from the GitHub and Zenodo
APIs, commands printed in `PROVENANCE.md`) and by the public specification repositories named in
quantum-web-standards/REFERENCES.md; the 2026-12-09 wave-ladder and delineation publications
associate this repository with that published set.

The stage theories on that ladder formalise a position stated as seven papers in
[aevov/philosophy-of-intelligence](https://github.com/aevov/philosophy-of-intelligence), whose attribution record
names Ifá cosmology as the root, and the same papers are pages at
[spaces/wpwakanda/philosophy-of-intelligence](https://huggingface.co/spaces/wpwakanda/philosophy-of-intelligence).
The condition set that carries the position into a checkable form is
[aevov/physics-of-intelligence](https://github.com/aevov/physics-of-intelligence). The derivation runs from that
position to the conditions to the substrate, and this repository is a specification rung on it.

## Visibility and licence

This repository is public to read. That is not a licence grant, and the distinction matters here.
`LICENSE` is proprietary — "Unauthorized copying, distribution, modification, or any other use of this
software or its source code, in whole or in part, is strictly prohibited without the prior written
consent of Aevov" — `Cargo.toml` carries `publish = false`, and the crate is not on crates.io. What
publication does give is review: clone the tree, run `cargo test --offline`, run the two scripts under
[Build](#build), and tell us where the binding rule is wrong. Anything beyond reading and checking
needs a written licence.

Two rows of the Status table below cite evidence held in `cr8OS-complete-quantum`, which is not
published. Those rows are reported claims, not things a reader of this repository can open. Everything
graded in this tree — the 15 test rows, the 5-mutant sweep, the four crate-pin and build rows of the
provenance script — is checkable from a clone. [`PROVENANCE.md`](PROVENANCE.md) names which dated
anchors a stranger can verify and which cannot, and `sh tools/provenance-check.sh` prints the same
split as SKIP rows when no cr8OS checkout is reachable.

## Status

| Claim | Evidence |
| --- | --- |
| The binding rule works | `cargo test --offline` — 15 rows, all passing |
| Each rule is checked, not assumed | `sh tools/teeth-sweep.sh` — 5 mutants, each detected by the row that tests it, restored tree passing |
| A span can name the post-quantum key it accepts | graded in this repository: row `a_wholly_substituted_post_quantum_pair_refuses`, detected by mutant `M5-span-pin-not-checked`. Separately, the record format that carries the field is `specs/qns/record.v2.json` in the cr8OS checkout (commit `2b6ee416`), graded there by row `a_sidecar_replaced_whole_refuses` — not openable from a clone of this repository |
| The composite check runs on record bytes | Reported, not checkable from here: in the cr8OS checkout, `sh tools/qns-pq-run.sh` prints `HYBRID OK span=67` on a v2 record built from the committed station-a payload and exit 1 on five refusal rows, and `sh tools/qns-pq-teeth.sh` reports seven mutants, each killing its own rows, with a green restored control at 35 rows. That checkout is private |
| A record published today carries that field | No. No producer writes v2 yet; see the paragraph under [The rule](#the-rule) |
| The widths are what the code says | `qnc selftest` prints `WIDTHS seed=32 pq_pk=1952 pq_sig=3309 schnorr=64 pk_bip=32` |
| Anthropic's November lattice result changes what is shipped here | No. Their own `lattices/README.md:40` says so; see [the dated record](#the-dated-record-around-this-work) below |
| It is quantum-native compute | No. Not yet. |

The row that answers "No. Not yet." to quantum-native compute is the one to read before quoting
this repository. This crate computes with the RustCrypto `ml-dsa` crate on a classical control
flow. The base-20 qudit formulation — the lattice operation expressed as H₂₀ kinetics rather than
as matrix arithmetic over a classical field — is the target and it is not implemented here.
Nothing in this repository should be described as quantum-native compute until that path is
implemented and a test grades it. See [`qns/ROADMAP.md`](qns/ROADMAP.md).

What is already cr8OS's own code lives elsewhere and is not duplicated here: the BIP-340 side is
`user/cr8pkg.c` and its kernel counterpart, and this crate binds to those bytes rather than
reimplementing the curve.

## Which exposure this addresses

Two different things are being discussed as if they were one.

* Lattice assumptions are being reassessed. That is an asymptotic result about the hardness of
  module-lattice problems, and it bears on confidence in ML-KEM and ML-DSA. It is not a break, no
  shipped standard fell in November, and it does not make a signature that is currently valid invalid.
* secp256k1, RSA and ECDH fall to a fault-tolerant Shor machine. No lattice result is needed for that,
  and no lattice result makes it faster; it is a matter of building the machine. Its effect is on
  stored traffic that becomes readable later, and on every identity signed on those curves today —
  including ours. Our mesh identity, our `.q` records and our package signatures are BIP-340 over
  secp256k1 right now.

The second is the one to plan against, and it is why this repository exists. The binding rule below is
what that plan looks like in code: a record that carries a post-quantum proof stops depending on one
assumption, and the classical half stays where it is.

## The rule

A signature is over a length-prefixed concatenation with a domain tag:

```
bind    = "CR8QNC/bind" || u32_le(pk_bip.len()) || u32_le(schnorr.len()) || pk_bip || schnorr || message
pq_bind = SHA-256("CR8QNC/bind" || pq_pk)   -- carried inside `message`, which is the signed span
```

ML-DSA-65 signs `bind`. `pk_bip` is the publisher's 32-byte x-only key and `schnorr` is the 64-byte
BIP-340 signature already inside the record, so the post-quantum half commits to the classical half
and to the key that made it. `pq_verify` works the other way as well: it reads the 32 bytes at the
offset it is given, inside the same `message`, and refuses with `Error::PqBindMismatch` unless they
are `pq_bind` for the key supplied. A sidecar replaced whole — new key, new signature, same record —
is refused by that comparison. That substitution was measured on `station-a.bin` before the check
existed, and it verified.

The record field exists now, in the other repository: `cr8OS-complete-quantum`, which is private.
`specs/qns/record.v2.json` (cr8OS commit
`2b6ee416`) is v1 plus one 32-byte `pq_bind` header field at offset 17, which is inside the span the
BIP-340 signature covers, and `qns-native/tests/hybrid.rs` refuses a substituted sidecar against
those bytes in row `a_sidecar_replaced_whole_refuses`. A `qns_record_v1` record carries no such
field, so the hybrid check reports that the layout cannot be bound instead of comparing nothing. The
v1 fixtures were not re-signed: v1 stays a valid format for the classical half, and the version byte
is what tells a reader which rules its bytes follow.

Both length prefixes are checked before anything is encoded. The fixed key and signature widths,
not the prefixes, are what make the message unambiguous.

What has not changed is who writes records. No QNS producer emits a v2 record yet. Two reads in the
cr8OS checkout establish that, both re-opened on 2026-12-09: `cr8-client-rs`'s publisher uses
`QNS_RECORD_V1` (`src/qns_records.rs:117` imports that layout and `:703` signs with it, and the only v2
builder in the crate — `src/qns_follower.rs:732` — sits under the `#[cfg(test)]` gate at `:537`), and
`tools/qns-sign.c:192` takes the layout from the record's bytes rather than fixing one, so a v2 record
would verify there while nothing writes one. `verify_hybrid` has no caller outside `qns-native`'s own
binary and tests. The sentence to use about a deployed record is therefore still the weaker one: the
halves are bound so that neither can be re-paired with another record's bytes, and the post-quantum key
is trusted by whatever names it outside the record. That changes when a publisher writes a v2 record;
the format and the check are in place now.

The reason binding matters at all is that concatenation is not a hybrid. If the two halves sign the
same bytes independently, an attacker holding one live signature from a victim gets two chances to
pair it with something: a classical signature from record A travels with a post-quantum signature
from record B, and a verifier that checks each half against `message` accepts. Binding removes that
because the post-quantum signature is over bytes that include the classical signature. The row
`a_naive_concatenation_is_refused` tests the difference, and mutant `M4-halves-checked-separately`
shows that the row fails when the binding is removed.

## Build

`cargo build --offline`.

The `Cargo.lock` in this repository is not incidental. `ml-dsa 0.1.0-rc.2` pulls `sha3`, whose
current release needs a `keccak` version that is yanked, so a fresh resolve fails to build. The
lockfile carries the same pins the `cr8OS-2.0/orisha` tree already uses, and that is the supported
build:

```sh
cargo build --offline        # fine
cargo build                  # resolve failure, see PROVENANCE.md
sh tools/provenance-check.sh # prints which pins are in force and what they do not show
sh tools/teeth-sweep.sh      # checks each rule by breaking it: 5 mutants, then the restored tree
```

## Use

```sh
qnc keygen  --seed <hex32>                    # PQ_PK and PQ_BIND; no secret printed
qnc sign    --seed-file k --pk-bip <hex> --schnorr <hex> --message-file m
qnc verify  --pq-pk <hex> --pk-bip <hex> --schnorr <hex> --pq <hex> --message-file m --pq-bind-at <n>
qnc sidecar --seed-file k --pk-bip <hex> --schnorr <hex> --message-file m
qnc wrap    --seed-file k --pk-bip <hex> --schnorr <hex> --message-file m
qnc unwrap  --envelope-file e
qnc selftest
```

Exit codes: `0` succeeded, `1` a verification refused, `2` the command was unusable. `1` is a
result, not an error; `2` means nothing was checked.

`--pq-bind-at` is required by `verify` and has no default. It is the byte offset of the record's
`pq_bind` field inside the span, taken from the generated field table, and a guessed default would
compare a key against whatever 32 bytes happen to follow it. `qnc verify` exits 2 without it rather
than running the weaker check.

Secret keys are taken from a file (`--seed-file`) and never from an argument, because arguments are
readable in another user's process list. The message is taken from a path or `-` for stdin on the
same grounds: a record body is longer than a comfortable argument and does not belong in `ps`.

`qnc sidecar` prints the four lines `qns-native/src/pq.rs` reads. That format is the whole interface
between the two repositories.

## Layout

```
src/lib.rs                the binding rule, HybridSignature, the widths
src/bin/qnc.rs            the seven verbs
tests/hybrid.rs           15 rows: the honest pair, an edited message, three half-swaps, the
                          wholly substituted pair, a span that does not carry the field, what
                          the field pins, widths, determinism, the two key paths, the envelope,
                          naive concatenation, a zero seed
tools/teeth-sweep.sh      mutation sweep over src/lib.rs
tools/provenance-check.sh which crate pins are in force, and what they do not prove
qns/INTEGRATION.md        how QNS calls this, and what it refuses
qns/ROADMAP.md            phase 0's record, what is still open in it, and the base-20 / QLVM
                          path after it
PROVENANCE.md             dated record of where the post-quantum work in this corpus came from
```

## Not included

* No ML-KEM. QNS records need authentication, not encapsulation, and a second primitive would be a
  second surface to bind. ML-KEM stays in `cr8OS-2.0/orisha/olokun`, where it is already implemented
  and tested.
* No key hierarchy, no certificate format, no revocation. Those are naming-layer questions, and a
  second implementation of them would be a second place to disagree with the first.
* No quantum-native arithmetic yet. Stated above, and repeated in every document in this repository
  that could be quoted.

## The dated record around this work

These are the dates the corpus publishes. Each was read from the GitHub or Zenodo API in the run that
wrote this table, not from memory; `PROVENANCE.md` prints the commands. Every row here is an
unauthenticated read of a public API — a repository on GitHub, a Zenodo record, or a pull request — and
`PROVENANCE.md` re-ran each one on 2026-12-09 from an anonymous client. The dates that depend on the
private `cr8OS-complete-quantum` checkout are not in this table; they are rows 1, 2, 3 and 6 of
`PROVENANCE.md`, and that file's section "What a reader of this repository alone can check" names them.

| Date (UTC) | What happened | Source |
|---|---|---|
| 2025-07-28T18:50:19Z | First commit in `aevov/Aevov-NeuroSymbolic-NeuroResonance-root` | GitHub API |
| 2026-01-17T02:13:36Z | First commit in `aevov/qns-specification` — the `.q` naming layer this crate signs records for, resolving to Content-Identified Pointers | GitHub API |
| 2026-01-28 | Zenodo record for Quantum Mirror Theory, DOI `10.5281/zenodo.18407686` — the base-20 qudit carrier, H₂₀ = ℂ²⁰, and the cascade P₄₈ → Λ₂₄ → E₈ → D₄ → A₂ → S₁ | Zenodo API |
| 2026-01-28T22:56:42Z | `aevov/neuroresonance-theory` repository created | GitHub API |
| 2026-01-29T17:34:30Z | `aevov/qns` first commit `935f035d` publishes `docs/QDP-Framework-v0.1.pdf` — the framework document for the `.q` naming layer whose records this crate signs; 1,020,547 bytes, sha256 `7c2966f1d5e81e79d8ab5bc94dc9d13bf1b4a763355e1cc386090dc2cedbcbaa`, equal to the copy published at `aevov/quantum-web-standards` `qdp-framework/QDP-Framework-v0.1.pdf` | GitHub API + sha256 |
| 2026-02-12T05:00:23Z | First commit in `aevov/acl-3.0` | GitHub API |
| 2026-03-08 | Zenodo record for Resonance Physics, DOI `10.5281/zenodo.18913463` | Zenodo API |
| 2026-03-26 | Zenodo record for Neuroresonance Theory, DOI `10.5281/zenodo.19228432` | Zenodo API |
| 2026-09-14T03:18:49Z | `aevov/neuronance-the-worlds-only-neurological-resonance-framework` created; its own description says it was developed "in consideration of Anthropic's User Wellbeing Grants and Humanity AI" | GitHub API |
| 2026-11-30T22:47:30Z | `anthropics/formal-math` PR #66 merged: "Add lattices: four papers and their Lean formalization", 1 commit, 4,354 files, 896,777 added lines | GitHub API |

This is the sentence from their own tree, quoted because it is the scope their README states for the
result:

> The results are asymptotic, and the algorithms are not practical for the parameter sets of ML-KEM
> and ML-DSA. — `anthropics/formal-math`, `lattices/README.md:40`

We accept that as written. Machine-checked work of that size is a genuine result, and the reporting
that described it as breaking a post-quantum standard did not match what it was reading.

## What we do not claim

* Not that a binary curve becomes post-quantum by being moved onto a qudit substrate. It does not.
  Porting buys auditability and supply-chain independence, and those are the reasons we list it.
* Not that our lattice post-quantum primitives are native. The ML-KEM and ML-DSA paths in the shipped
  tree are Rust crate calls — this repository included — and replacing them natively is planned work
  in `qns/ROADMAP.md`, not a product.
* Not priority over Anthropic's internal research. We hold a dated public record from January 2026
  and are content to be judged on it, which is a smaller claim than the one above it.

## Invitation to Anthropic

Delineating these architectures is not a dispute; it is the prerequisite for working together.

Your group built a machine-checked complexity theory of lattice problems. That is a substantial
theoretical result, and it is a capability a physical substrate and a deployed naming layer do not
provide on their own. The two together are what turn a proof into something an operator can run and
an auditor can check. The productive path is one architecture worked on jointly, rather than two
tracks that discover each other's assumptions in review.

The AUF Consortium is open, and it is open to you — to your research group and to Anthropic as an
institution, alongside the independent researchers, system integrators, AI solution providers and
institutional labs it already names. The terms are those published in section 7 of the AUF master
lattice-ecosystem delineation, and none of them depends on who filed first. That delineation is a
five-page PDF and is not in this repository; write to the address below and we will send the copy we
hold, in whatever form is most useful to you. Timing and independent development matter less here
than settling a unified, multi-tiered standard before the industry settles for a fragmented one. What
we would like to build together is tiered, standards-audited deployment: a named record that can
carry several independent signature proofs at once — classical, lattice, hash-based — so that a break
in any one of them becomes a key-policy decision rather than a loss of identity, with each tier
checked against published vectors and every step count printed before the run that reports it.

Concretely, and with no formality required to start: read this repository's [binding rule](#the-rule)
and its [`qns/ROADMAP.md`](qns/ROADMAP.md), tell us where the binding is wrong, and we will correct it
in place and credit the finding. If you would rather look at the substrate, the native-language path
is the part of this corpus your background is best placed to judge, and we will run whatever check you
propose against it. This repository is open to read and to review, and that is what the publication is
for: it is not a licence grant, as [Visibility and licence](#visibility-and-licence) states, so a joint
tier starts with review and correspondence rather than with code reuse. Write to research@cr8os.com; the
message reaches the people building this.

— Babatope Afolabi, Aevov Technologies / cr8OS Foundation

## Published reading

The same material is published as seven HTML pages on the estate's Hugging Face Space,
<https://wpwakanda-lattice-cryptography.static.hf.space/>, whose repository is
<https://huggingface.co/spaces/wpwakanda/lattice-cryptography>. Each page carries the SHA-256 of the markdown
source it was rendered from, and those sources are published under `src/` in that repository, so a reader can
diff the pages against this file section by section. The Space restates the published files of this repository
and adds no claim of its own. It names RFC 9955 §3.3 (July 2026) and ePrint 2017/460 (May 2017) as the nesting
prior art the rule in [The rule](#the-rule) is read against, and it labels each statement as a specification,
as a row graded by a test and a mutant in this tree, or as a report whose evidence sits outside this
repository.
