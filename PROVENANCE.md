# Provenance

Where the post-quantum work in this corpus came from, with the date each thing became true and the
command that re-runs the read. This file exists because the claim "we had lattice cryptography
before the announcement" has two different supporting facts and they are not equally strong, and
because I would rather state the difference here than have a reader find it.

All timestamps are UTC. Author dates are used for git reads, and each row says which.

## The record

| Date (UTC) | sha / id | What became true | Where |
| --- | --- | --- | --- |
| 2026-04-09T03:49:39Z | `0df961f` | `ml-kem = "0.1.0-rc.2"` and `ml-dsa = "0.1.0-rc.2"` are pinned as dependencies, with no ML-DSA or ML-KEM call in the source they pin. | `cr8OS-2.0` repo, `orisha/Cargo.toml:61-62`, at that commit |
| 2026-10-14T11:04:38Z | `a6997dad` | `kernel/qns.c` exists in tracked history — the kernel naming layer that this crate's signatures are for. | `cr8OS-complete-quantum` |
| 2026-10-20T06:29:22Z | `e6a081a2` | `user/cr8pkg.c` exists in tracked history: the BIP-340 Schnorr signer and verifier over secp256k1 that the classical half of this crate binds to. | `cr8OS-complete-quantum` |
| 2026-11-30T22:42:22Z | pr#66 | Anthropic opens its formal-math pull request. | `github.com/anthropics/formal-math` |
| 2026-11-30T22:47:30Z | pr#66 | It is merged by `steinke-ant`. This is the date the public discussion I am answering is dated from. | same |
| 2026-12-01T17:16:22Z | `d504bb6` | `olokun` computes real ML-KEM, ML-DSA and AES-GCM instead of padded digests: 13 ML-DSA references in `olokun/src/lib.rs`, where the pinned commit had zero. | `cr8OS-2.0`, `orisha/olokun/src/lib.rs` |
| 2026-12-06 | this repository | The binding rule lands: ML-DSA-65 over the record span plus the publisher key plus the BIP-340 signature, with 12 rows and a 4-mutant teeth sweep. | `src/lib.rs`, `tests/hybrid.rs`, `tools/teeth-sweep.sh` |
| 2026-12-06 | `cr8OS-complete-quantum` | QNS gets the second gate: `qns-native/src/pq.rs`, `verify_hybrid()` and the `qns-wire verify-pqc` verb, plus a 5-mutant sweep of its own. | `qns/INTEGRATION.md` |
| 2026-12-06T22:51Z | this repository, branch `phase0-pq-bind` | The reverse binding lands as a check: `pq_verify` reads a 32-byte `pq_bind` out of the span at a caller-supplied offset and refuses unless it is `SHA-256("CR8QNC/bind" \|\| pq_pk)`. 15 rows, 5 mutants, and `sha2 0.10.9` added as the one SHA-256 the scheme needs. No record format carries the field yet, so this is on a branch and not on `main`. | `src/lib.rs`, `tests/hybrid.rs`, and `sh tools/teeth-sweep.sh` for the sweep table |
| 2026-12-07T00:41Z | `4ca53db`, branch `phase0-pq-bind` | The README gains the dated public record — nine rows re-read from the GitHub and Zenodo APIs in the commit run, the earliest of them ten months before pr#66 — and the invitation whose terms are section 7 of the AUF master delineation. No claim about the crate changes, and `ALG_ID` stays `-v1`. | `README.md`, and the commands under "Re-run every row" for each date |
| 2026-12-07T02:04Z | `2b6ee416`, `cr8OS-complete-quantum`, branch `m68j-hold-and-mesh` | The record half of the phase 0 gap closes: `specs/qns/record.v2.json` publishes `pq_bind` as a 32-byte header field at offset 17, `qns-native/src/verify.rs` passes that offset to `pq_verify`, and a layout with no binding is reported as unbindable instead of compared against nothing. `ALG_ID` and the sign tag stay as they are, no v1 fixture was re-signed, and no record producer writes v2 yet. | `qns/ROADMAP.md` items 1 and 2, and `sh tools/qns-pq-teeth.sh` in that checkout for the seven-mutant table |

## What this supports

I had a declared, pinned, in-tree intention to use FIPS 203 and FIPS 204 seven and a half months
before Anthropic's release, and a working BIP-340 signing path six weeks before it.

The form of the claim that survives the table is: **the post-quantum dependency and the classical
signing path were both in my tree before the announcement, and the lattice computation itself
landed one day after it.**

## What this does not support

Do not write "my lattice implementation predates their work". It does not. `0df961f` added the
crate names to a manifest; `git show 0df961f:orisha/olokun/src/lib.rs` contains no ML-DSA call, and
the first commit where that file actually computes is `d504bb6`, stamped 2026-12-01T17:16:22Z,
which is 18 hours and 29 minutes *after* the merge in row five.

A reader who checks — and the point of publishing the commands is that a reader can check — would
find the pin and the empty implementation within one minute of each other, and an unsupported
sentence in a document that is otherwise supported costs more than the sentence gains.

The honest ordering is also the stronger argument in another direction: the dependency was declared
in April, so the December work is the completion of a plan, not a response to an announcement.

## Re-run every row

```sh
export TZ=UTC
Q=/home/baba/Desktop/complete\ quantum/cr8OS-complete-quantum
O=$Q/cr8OS-2.0

# 1 — the pins, and the absence of any call under them
git -C "$O" show 0df961f:orisha/Cargo.toml | grep -n 'ml-kem\|ml-dsa'
git -C "$O" show 0df961f:orisha/olokun/src/lib.rs | grep -c 'ml_dsa\|MlDsa\|ml-dsa'   # 0

# 2 and 3 — first tracked appearance of the two classical files
git -C "$Q" log --format='%h %ad %s' --date=format-local:%Y-%m-%dT%H:%M:%SZ --reverse -- kernel/qns.c | head -1
git -C "$Q" log --format='%h %ad %s' --date=format-local:%Y-%m-%dT%H:%M:%SZ --reverse -- user/cr8pkg.c | head -1

# 4 and 5 — the Anthropic dates, from GitHub rather than from memory
gh api repos/anthropics/formal-math/pulls/66 \
  --jq '"opened=\(.created_at) merged=\(.merged_at) by=\(.merged_by.login)"'

# 6 — the first commit where the lattice arithmetic is real
git -C "$O" show d504bb6:orisha/olokun/src/lib.rs | grep -c 'ml_dsa\|MlDsa\|ml-dsa'   # 13

# 10 — the README's dated public record, each row from the API that publishes it
for r in Aevov-NeuroSymbolic-NeuroResonance-root qns-specification acl-3.0; do
  printf 'first-commit %-44s ' "$r"
  gh api "repos/aevov/$r/commits?per_page=100" --paginate --jq '.[].commit.committer.date' \
    | LC_ALL=C sort | head -1
done
for r in neuroresonance-theory Neuronance; do
  printf 'repo-created   %-44s ' "$r"; gh api "repos/aevov/$r" --jq .created_at
done
for z in 18407686 18913463 19228432; do
  printf 'zenodo %-10s ' "$z"
  curl -s "https://zenodo.org/api/records/$z" \
    | jq -r '(.metadata.publication_date + " " + .metadata.title) | .[0:44]'
done

# 11 — the QDP framework document aevov/qns publishes, and the local copies that must match it
gh api repos/aevov/qns/commits/935f035d --jq '.commit.committer.date'    # 2026-01-29T17:34:30Z
gh api repos/aevov/qns/contents/docs/QDP-Framework-v0.1.pdf --jq .size   # 1020547
p=$(mktemp --suffix=.pdf); q=$(mktemp --suffix=.md)
curl -sS -o "$p" https://raw.githubusercontent.com/aevov/qns/main/docs/QDP-Framework-v0.1.pdf
sha256sum "$p" "$Q/quantum-web-standards/qdp-framework/QDP-Framework-v0.1.pdf" \
  | awk '{print $1}' | LC_ALL=C sort -u | wc -l                          # 1: one digest, two copies
gh api repos/aevov/qns/contents/specs/QDP-SPECIFICATION.md --jq .content | base64 -d > "$q"
diff -q "$q" "$Q/quantum-web-standards/qdp-framework/SPECIFICATION.md" && echo identical
# The proposal is a subset, not an identity: the local file is the published text plus one section.
gh api repos/aevov/qns/contents/specs/QDP-PROPOSAL.md --jq .content | base64 -d > "$q"
diff "$q" "$Q/docs/proposals/qdp-quantum-domain-protocol.md" \
  | awk '/^>/{a++} /^</{d++} END{print "local-only", a+0, " published-only", d+0}'
rm -f "$p" "$q"
```

`sh tools/provenance-check.sh` runs rows 1 and 6 against whatever the working tree holds now, so
this table cannot quietly stop being true. Rows 7 to 9 are graded by `cargo test --offline` and the
two sweeps instead of by a command here. The last block is not in the script at all: it reads the public
APIs that rows 4, 5, 10 and 11 quote, over the network, and a gate whose pass depends on a network
read is a gate that goes red on a plane. Run it by hand before publishing anything that quotes those
dates.

## The crates this repository depends on

| Crate | Version | Why this version |
| --- | --- | --- |
| `ml-dsa` | `=0.1.0-rc.2` | The same pin `orisha/Cargo.toml:62` has carried since `0df961f`. A second, different pin in one corpus is how two implementations of FIPS 204 end up disagreeing about a signature width. |
| `sha3` | `=0.10.8` | `ml-dsa`'s SHAKE. The current release needs a `keccak` that is yanked, so `10.8` is the version that resolves from the local registry. |
| `digest` | `=0.10.7` | Pairs with `sha3 0.10.8`; `0.11`'s trait shape is what fails to resolve. |

`Cargo.lock` is committed and is derived from `orisha/Cargo.lock` with the root package renamed.
It is not decoration: without it a fresh clone resolves the wrong graph and does not build. See
`tools/provenance-check.sh`.
