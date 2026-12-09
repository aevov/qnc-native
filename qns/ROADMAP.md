# Roadmap: the quantum-native path

Phase 0 is done and is classical. This document is what has to be true before this repository can
say it computes cryptography natively on the cr8OS substrate, and what stops it from saying so now.

The distinction is not modesty. `README.md`'s status table has one row that reads "No." and the
only way that row changes is a gate that grades it.

## Where phase 0 sits

| Component | What runs today | Native? |
| --- | --- | --- |
| BIP-340 / secp256k1 | `cr8OS-complete-quantum/user/cr8pkg.c`, C, ring 3 and ring 0 | No — classical curve arithmetic, and it is not meant to become native |
| ML-DSA-65 | RustCrypto `ml-dsa 0.1.0-rc.2`, called from `src/lib.rs` | No |
| SHAKE256 / SHA3 | `sha3 0.10.8` inside `ml-dsa` | No |
| The binding rule | `bind_message()` in `src/lib.rs`, length-prefixed concatenation | No, but it is the part that is mine |

Phase 0's contribution is the rule, not the arithmetic: the post-quantum signature is made over
bytes that contain the classical key, the classical signature and the message, so a pair assembled
from two different records no longer verifies. That is what `a_naive_concatenation_is_refused`
grades.

## Phase 0 gap — the binding runs one way in the record, both ways in the crate

The rule was asymmetric: `bind_message()` was the only consumer of `BIND_TAG`, so the classical
signature said nothing about `pq_pk` and the verifier learned which post-quantum key to use from the
sidecar it was being asked to accept. Measured on `station-a.bin`: replace `PQ_PK` and `PQ_SIG`
together, using a key the record never named and a signature that key genuinely made, and
`verify-pqc` printed `HYBRID OK` with the original record digest at exit 0. Nobody forged anything;
the post-quantum guarantee was removed and the report still said both halves checked.

The check now exists. `pq_verify()` takes a span offset, reads the 32 bytes there, and refuses with
`Error::PqBindMismatch` unless they equal `SHA-256("CR8QNC/bind" || pq_pk)` for the key supplied. On
the same 35-byte span from `station-a.bin`, extended with the bound field at offset 35, the same
substituted pair that the previous binary accepted at rc 0 now comes back rc 1, while the owner's
pair still verifies at rc 0 and the substituted pair verifies against a span that names *its* key —
so the refusal is the binding and not a broken fixture. `qnc verify` requires `--pq-bind-at` and
exits 2 without it, because an unbound verification that prints the same line as a bound one is the
defect this closes.

Recorded 2026-12-06T22:51Z on branch `phase0-pq-bind`. The sweep table, because `build/` is ignored
and the file it writes is not a tracked artifact:

```text
M1-schnorr-not-committed    KILLED  2  swapping_in_another_classical_signature_refuses
M2-pkbip-not-committed      KILLED  1  swapping_in_another_classical_key_refuses
M3-absent-signature-accepted KILLED 1  wrong_widths_refuse_before_any_cryptography
M4-halves-checked-separately KILLED 5  a_naive_concatenation_is_refused
M5-span-pin-not-checked      KILLED 3  a_wholly_substituted_post_quantum_pair_refuses
CONTROL-restored             GREEN  15 -
```

The same substituted pair, both binaries, one input set (`record` = the first 35 bytes of
`specs/qns/fixtures-signed/station-a.bin`, `schnorr` = its last 64, span = record + the bound field):

```text
pre-fix binary, verify --pq-pk B --pq <B's signature over the owner's span>   QNC VERIFY OK    rc=0
this branch,     same pair, --pq-bind-at 35                                   QNC VERIFY FAIL  rc=1
                 the span's pq_bind bytes are not SHA-256(BIND_TAG || pq_pk) for the key supplied
this branch,     owner's pair, --pq-bind-at 35                                QNC VERIFY OK    rc=0
this branch,     B's pair against a span naming B (control)                   QNC VERIFY OK    rc=0
this branch,     owner's pair, no --pq-bind-at                                 qnc: verify needs… rc=2
```

What was left is the record. Items 1 and 2 below were written as open work; both have since landed
in the `cr8OS-complete-quantum` checkout, and their status lines say what is true now. The binding code
this page stamps 2026-12-06T22:51Z was written on branch `phase0-pq-bind` and now sits on `main` of this
repository, at `224d1ba` and the commits after it; that branch name records where the run was made, not
a branch still waiting to be merged. Corrected 2026-12-09, when the sentence above it still read "is
still on a branch and not on `main`".

1. **Landed 2026-12-07, as a new schema rather than an edit to v1.** `pq_bind =
   SHA-256("CR8QNC/bind" || pq_pk)` is a 32-byte field in the header at offset 17 of
   `specs/qns/record.v2.json`, declared there and emitted by `tools/qschema.mjs`, so the classical
   half commits to the post-quantum key. Two predictions in the original wording were wrong, and
   the commit says so. The schema was published as `record.v2.json` with `version` equal to 2
   rather than keeping `version` at 1, because a v1 reader pointed at a record with an extra header
   field reads the wrong bytes as the signature. And no committed fixture was re-signed: the hybrid
   rows and `tools/qns-pq-run.sh` build their v2 record from the decoded fields of the existing
   `station-a` fixture, so the pinned digests and span literals in `manifest.json`,
   `tools/qns-wire.mjs`, `qns-native/src/query.rs` and the `cr8-extension` tests moved by zero. The
   sign tag and `ALG_ID` stayed unchanged for the reason given at `ALG_ID` in `src/lib.rs`.
2. **Landed in both.** The refusal rows are here (`tests/hybrid.rs` rows
   `a_wholly_substituted_post_quantum_pair_refuses`, `a_span_that_does_not_carry_the_bound_field_refuses`,
   `the_bound_field_names_exactly_one_key`, and the flipped assertion in
   `a_signature_under_another_post_quantum_key_refuses`). `qns-native` now passes the offset out of
   the generated field table into the helper call, and the substitution row is on the wire:
   `a_sidecar_replaced_whole_refuses` in `qns-native/tests/hybrid.rs`, with mutants
   `M6-bind-offset-zero` and `M7-bind-not-passed` in `tools/qns-pq-teeth.sh` killing their named
   rows. A `qns_record_v1` record is reported as unbindable rather than passed.
3. **Landed.** Mutant `M5-span-pin-not-checked` in `tools/teeth-sweep.sh` neutralizes the comparison
   and is killed by the substitution row; the sweep reports 5 mutants killed and a green control.

What is still open is a producer. `verify_hybrid` has no caller outside `qns-native`'s own binary and
tests: `cr8-client-rs` publishes and verifies `qns_record_v1` through its classical-only path, so no
record currently in the mesh carries the field. A v1 record given to `qns-wire verify-pqc` is refused
for that reason. So the sentence to use about a deployed record is still the weaker one -- the halves
are bound so that neither can be re-paired with another record's bytes, and the post-quantum key is
trusted by whatever names it outside the record -- and it strengthens when a publisher writes a v2
record. The 2026-12-06 lattice notice uses that weaker sentence, and it stays correct.

## Phase 1 — an arithmetic substrate in Qassembly

The blocker is not speed, it is that QLVM today cannot express modular arithmetic. Three specific
gaps, each of which is a measured property of the assembler rather than an opinion:

1. **No bitwise opcodes.** `OP_AND`/`OP_OR` are boolean, not 40-bit word operations. Keccak's
   `θ`, `ρ` and `χ` steps are rotations and XOR over 64-bit lanes, so there is no way to write
   SHAKE256 in Qassembly at all. The first deliverable is word-level `xor`, `and`, `or`, `shl`,
   `shr` over the 40-bit instruction word, with an assembler round-trip test for each.
2. **The 20-bit immediate field.** Its ceiling is 1,048,575 and the assembler refuses rather than
   masking. ML-DSA-65's modulus is `q = 8,380,417`, which is eight times that ceiling, so `q`
   cannot appear as a literal in an instruction; it has to be bound to a variable or built by
   multiplication. Every constant in the scheme needs the same treatment, and the scheme's
   constants are not small: `gamma1 = 2^19 = 524,288`, `gamma2 = (q-1)/32 = 261,888`, and
   `two_gamma2 = 523,776`. The set this crate uses, read out of the dependency rather than
   remembered: `k = 6`, `l = 5`, `eta = 4`, `tau = 49`, `lambda = 48`, `omega = 55`, at
   `~/.cargo/registry/src/*/ml-dsa-0.1.0-rc.2/src/lib.rs:823-832` (`type K = U6` at 823, `type L = U5`
   at 824, through `const TAU: usize = 49` at 832).
3. **Modular reduction.** `ml-dsa` reduces mod `q` after every ring operation. There is no
   division opcode and no Barrett or Montgomery path. Phase 1 ends when a Qassembly routine adds,
   subtracts and multiplies two elements of Z_q and agrees with `olokun`'s Rust result on a fixed
   vector set.

Phase 1 is graded by a differential, not by a claim: same inputs to the Qassembly routine and to
`olokun`'s ML-DSA-65, and every output byte compared. `tools/` gets `qasm-modq-check.sh`.

## Phase 2 — the qudit representation

This is where the base-20 substrate stops being a naming exercise and either earns its place or
does not.

`q = 8,380,417` sits between `20^5 = 3,200,000` and `20^6 = 64,000,000`, so one ring coefficient is
exactly six base-20 digits. The ring dimension is `n = 256` -- you can read it out of the width
this repository already prints: a public key is 1,952 bytes, of which 32 are `rho`, and the
remaining 1,920 = 6 x 256 x 10 / 8 is `k` polynomials of `n` coefficients packed at `d = 10` bits.
That gives a concrete mapping rather than a metaphor: a single degree-256 polynomial is
256 x 6 = 1,536 qudit symbols over H20, the signature's vector `z` carries `l = 5` of them (7,680
symbols) and the key matrix `S1` carries `k x l = 30` of them (46,080). A ring multiplication is a
negacyclic convolution over those digit lanes.

The claims I will make and will not make:

* **Will make:** the digit-lane form is a complete representation of the scheme. Every operation
  FIPS 204 defines can be expressed on it, and a gate can prove agreement byte for byte.
* **Will not make:** that it is faster, or that it is more secure, or that a lattice operation on
  20-level amplitudes is a quantum computer running Shor. A base-20 qudit register is a
  representation choice; it does not become a post-quantum-security argument, because the reason
  ML-DSA resists a quantum attack is the hardness of Module-SIS/Module-LWE, not the substrate the
  arithmetic runs on.

The falsifiable question Phase 2 answers is whether the resonance and kinetics formulation
(D3Q19/D3Q27 neighbour sets, Kuramoto coupling between lanes) does anything a plain digit-vector
does not. If the answer is no, the honest outcome is to keep the digit-lane implementation and drop
the kinetics framing from this repository. That outcome is a result, not a failure, and the phase
gate has to be able to print it.

## Phase 3 — native signing path

`qnc sign` and `qnc verify` get a `--backend native` option running the Phase 2 arithmetic, with
the RustCrypto backend kept as the reference. Both backends sign the same `bind` bytes and the
same seed, and ML-DSA-65 signing is deterministic, so the two outputs must be byte-identical.
Any difference is a defect in the native path, and `--backend native` stays off by default until a
full fixture sweep is byte-clean.

## Phase 4 — QNS with no external binary

Today `qns-native/src/pq.rs` calls out to `qnc` because `qns-native/Cargo.toml` carries no
crates.io dependencies by design, and a Rust restatement of a byte layout is how two codecs start
disagreeing. Once the native path exists, the honest way to fold it in is as the same kind of
external artifact the C verifier already is: linked units built by a script, called through one
narrow interface, generated widths, no second opinion about what a signature means.

The `QNC-SC1` sidecar format and `verify-pqc`'s four outcomes do not change at any phase. That is
deliberate: the interface between the two repositories is what QNS operators and gates depend on,
and swapping the arithmetic underneath it should be invisible above it.

## What would change the README's "No."

All four, in this order, each with a printed artifact:

1. Word-level bitwise and shift opcodes exist in QLVM and round-trip through the assembler.
2. A Qassembly `Z_q` add/sub/mul matches `olokun` byte for byte on a committed vector set.
3. A full ML-DSA-65 sign in the native backend is byte-identical to the reference on every
   `tests/` fixture.
4. A teeth sweep over the native backend kills one row per rule, the way `tools/teeth-sweep.sh`
   does for the binding rule.

Until then, anything published about this repository says: classical runtime, novel binding rule,
quantum-native formulation pending.
