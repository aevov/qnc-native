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

## Phase 0 gap — the binding runs one way

The rule is not yet symmetric, and the difference matters for a claim about swapping halves.
`bind_message()` is the only consumer of `BIND_TAG`, so the classical signature says nothing about
`pq_pk`, and the verifier learns which post-quantum key to use from the sidecar it is being asked
to accept. Measured on `station-a.bin`: replace `PQ_PK` and `PQ_SIG` together, using a key the
record never named and a signature that key genuinely made, and `verify-pqc` prints `HYBRID OK`
with the original record digest at exit 0. Nobody forged anything; the post-quantum guarantee was
removed and the report still says both halves checked.

Closing it is a record format step, not a crate step, and it is listed ahead of the substrate work
because it changes what QNS is allowed to claim:

1. Carry `pq_bind = SHA-256("CR8QNC/bind" || pq_pk)` in a 32-byte field inside the signed span, so
   the classical half commits to the post-quantum key. This re-signs every committed fixture and
   moves `specs/qns/record.v1.json`, so it goes through the schema generator rather than a patch to
   the codec.
2. Land the refusal row in the same change: a sidecar whose pair is wholly substituted must come
   back `PostQuantumRefused`. It fails today, so the row and the field are one commit, not two.
3. Add the matching mutant to `tools/teeth-sweep.sh` so the new row is shown to have teeth.

Until item 1 lands, write the guarantee as: the halves are bound so that neither can be re-paired
with another record's bytes, and the post-quantum key is trusted by whatever names it outside the
record.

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
   `~/.cargo/registry/src/*/ml-dsa-0.1.0-rc.2/src/lib.rs:825-834`.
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
