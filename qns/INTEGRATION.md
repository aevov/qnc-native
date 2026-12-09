# How QNS calls this repository

QNS is a naming and resolution layer. It asks a node for the signed record behind a `.q` name and
refuses a name the lattice has not signed. It has never contained a signature scheme, and this
change does not put one there.

What landed in `cr8OS-complete-quantum` on 2026-12-06 is a second gate in front of the same record,
and the only thing it adds to QNS is a question.

That repository is not published, so no path named on this page — `qns-native/`, `user/cr8pkg.c`,
`tools/qschema.mjs`, `specs/qns/record.v2.json` — is a link a reader of this repository can follow. What
is openable from here is this repository's own `src/`, `tests/` and `tools/`, and the `qnc` binary's
command line and sidecar text format described below, which together are the whole interface between the
two trees. A reader can exercise that interface directly: `qnc sign`, `qnc verify` and `qnc sidecar` run
against any bytes, and the refusal cases in `tests/hybrid.rs` are the cases the gate in the other tree
relies on.

## The two questions

```
qns-wire verify      <layout> <record.bin> <pubkey-hex>
qns-wire verify-pqc  <layout> <record.bin> <pubkey-hex> <sidecar.txt>
```

`verify` is the existing path and is unchanged: the C units in `user/cr8pkg.c`, linked by
`qns-native/build.rs`, answer whether the record's 64 bytes are that publisher's BIP-340 signature
over the signed span.

`verify-pqc` runs that first. Only if it passes does it ask this repository's `qnc` binary whether
an ML-DSA-65 signature covers the same span, that same publisher key, and that same BIP-340
signature. One line, four outcomes:

| Line | Meaning | rc |
| --- | --- | --- |
| `HYBRID OK span=35 digest=… pq_sig_len=3309` | both halves verified | 0 |
| `HYBRID FAIL classical …` | the record is not the publisher's; the post-quantum half was not consulted | 1 |
| `HYBRID FAIL pq-refused …` | classical passed, FIPS 204 did not | 1 |
| `HYBRID FAIL pq-unavailable …` | classical passed, the check could not be run | 1 |

The helper's `verify` verb now requires `--pq-bind-at <offset>`, the position of the record's
`pq_bind` field inside the span, and there is no default for it. Pointing `QNC_BIN` at a binary from
this branch therefore changes `verify-pqc` before any schema change lands: the helper exits 2, the
mapping in `qns-native/src/pq.rs:328-338` reports `Unavailable`, and the wire prints
`HYBRID FAIL pq-unavailable` at rc 1. That is the fail-closed direction — a record is never
promoted by a helper it could not interrogate — and it is the reason the crate half and the record
half are one change and not two releases.

That paragraph describes the state on 2026-12-06. A v2 layout has since been published as
`specs/qns/record.v2.json` in the same private checkout, `verify.rs` passes the offset from the
generated field table rather than nothing, and a v1 layout is reported as unbindable instead of being
compared against whatever 32 bytes follow the offset. The exit-2 path above is what a v1 record still
does, which is the case the fail-closed design is for.

The two companion edits that paragraph asked for have landed in that checkout. `verify.rs:275-277`
takes the offset from the layout's field table — `fields.iter().find(|f| f.id == "pq_bind")`, then
`f.offset` — rather than a literal, and `pq.rs:298` pipes the helper's stderr so the `Unavailable`
reason built at `:332-335` carries the usage line written there instead of an empty explanation. Both
files were re-opened in the private checkout on 2026-12-09; neither is in this repository, so those
line numbers are a description of a tree a reader cannot fetch.

The last row is the one to read carefully. `Unavailable` is a refusal with the same exit status as
a failed verification, and it is named separately so nobody turns it into a pass later. It exists
because `aevq/aevqcrypto/src/aevqcrypto_stubs.c:99-108` — a file in the private `cr8OS-complete-quantum`
checkout, so not openable from here — returns success when it cannot check: `aevqcrypto_verify` tests
that the three pointers are non-null and then returns `AEVQCRYPTO_SUCCESS` without looking at the
signature, with the comment `/* Real implementation verifies signature */` in place of the check.
Re-read in that tree on 2026-12-09. A hybrid gate whose binary can be deleted is a gate whose binary
will be deleted, and the same reasoning covers a binary that reports success for work it does not do.

## The sidecar

```
QNC-SC1
ALG QNC-HYB-MLDSA65-SCHNORR64-v1
PQ_PK 7d4c…  (1952 bytes, hex)
PQ_SIG 5cbe…  (3309 bytes, hex)
```

Four lines, produced by `qnc sidecar`, parsed by `qns-native/src/pq.rs::Sidecar::parse`. The parser
is strict on purpose: an unknown field, a repeated field, an odd-length hex run or a missing line is
a parse error, not a default. A field a reader ignores is a field a writer can change.

`ALG` is compared against one accepted string before anything runs. An algorithm change therefore
cannot silently widen what verifies; mutant `M2-no-alg-check` in `tools/qns-pq-teeth.sh` is the
proof, and it moves exactly the two rows that grade that rule.

## Why a sidecar and not a record v2

I looked at putting the post-quantum signature inside the record first, and the arithmetic refuses
it. `specs/qns/record.v1.json` caps `sig_len` at `u16` with a maximum of 4096 bytes, and the
envelope this scheme needs is 1952 + 3309 = 5261 bytes plus the classical 64, which is over the
ceiling before the rest of the record is counted. Beyond that, `tools/qschema.mjs` reads the v1
schema path directly, so a v2 is a generator change, a kernel header change, a second codec table
and a fixture regeneration — a schema migration whose entire purpose is to carry bytes that do not
need to be inside the record.

Updated 2026-12-07: the migration in that last sentence happened, for 32 bytes. `record.v2.json`
now exists in `cr8OS-complete-quantum` and `tools/qschema.mjs` generates three layouts from one
schema set. The arithmetic above is unchanged and still rules: the ML-DSA signature stays in the
sidecar, because 5261 bytes does not fit under a 4096-byte ceiling. What v2 carries is the key
commitment, which is what the record needed in order to refuse a substituted sidecar on its own
bytes rather than on the sidecar's say-so.

The record is what BIP-340 signs, and that stays true. The sidecar is bound to it by content: the
ML-DSA signature covers the span bytes, the publisher key and the BIP-340 signature, so a sidecar
cannot be moved to a different record without breaking. Mutant `M5-span-not-fed` proves the binding
by feeding the helper an empty message instead of the span, and `a_sidecar_made_for_another_record_refuses`
proves it by pairing `station-a.bin` with a sidecar made for `station-a-qik.bin`.

## What did not change

* `record.v1.json`, the generated layout tables, the C verifier, the kernel's `qns.c`, and every
  existing fixture. The 18 rows that were green before are the same 18 rows now; 5 `pq` unit rows
  and 7 `hybrid` rows were added.
* Nothing in QNS depends on `qnc` being installed. `verify` behaves exactly as it did. Only
  `verify-pqc` reaches outside the repository, and if it cannot reach it, it says so and refuses.

The row counts in the first bullet are the state at that landing. `record.v2.json` added hybrid
rows afterwards, so read them from the suite instead of from here:
`cargo test --offline` in `cr8OS-complete-quantum/qns-native`, with `QNC_BIN` pointing at a built
`qnc`, prints a `test result` line per target.

## Reproduce

From `cr8OS-complete-quantum`:

```sh
QNC_BIN=/path/to/qnc sh tools/qns-pq-run.sh          # build, fixture, three refusals, test table
QNC_BIN=/path/to/qnc sh tools/qns-pq-teeth.sh        # 5 mutants, each must move its own rows
```

`qns-pq-run.sh` exits 2 when it cannot find a helper rather than running the hybrid rows in their
absent-helper branch, because a green table printed by a gate with half its parts is exactly the
thing this file says not to do.

## Publishing side

A publisher that wants its records to verify under `verify-pqc` does this once, after signing the
record the way it already does:

```sh
qnc sidecar --seed-file /secure/qnc.seed \
            --pk-bip <32-byte publisher key, hex> \
            --schnorr <the record's 64 signature bytes, hex> \
            --message-file <the record's signed span> > record.qnc
```

`--seed-file` and `--message-file` are paths, not inline values, so a record body and a signing seed
do not appear in another user's process list. The span is the record's first `span_len` bytes —
`qns-wire signed qns_record_v1 record.bin` prints the length and the bytes.
