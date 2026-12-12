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

## What a reader of this repository alone can check

The table mixes two kinds of anchor and the difference matters once this file is public.

Publicly openable, no credentials and no other tree required:

* Rows 4 and 5 — `anthropics/formal-math` pull request 66.
  `curl -s https://api.github.com/repos/anthropics/formal-math/pulls/66` returns `merged_at
  2026-11-30T22:47:30Z` and `merged_by.login steinke-ant`.
* Rows 7, 9 and 10 — this repository's own history, tests and sweeps: `git log`, `cargo test --offline`,
  `sh tools/teeth-sweep.sh`. Row 10 names commit `4ca53db`, which is an ancestor of `main` here
  (`git merge-base --is-ancestor 4ca53db main` exits 0). Rows 9 and 10 also name branch
  `phase0-pq-bind`, which is not a ref in this repository: the work was done on that branch and the
  commits are on `main`, so `git log` is where a reader finds them. `qns/ROADMAP.md` carries the same
  correction with its date.
* The `aevov/*` repositories named in the README's dated record and lineage — `qns`,
  `qns-specification`, `neuroresonance-theory`, `acl-3.0`,
  `Aevov-NeuroSymbolic-NeuroResonance-root`, `quantum-web-standards`, `quantum-internet` and
  `neuronance-the-worlds-only-neurological-resonance-framework` are all public, and the three Zenodo
  DOIs resolve. Every one of those reads returned HTTP 200 to an unauthenticated call on 2026-12-09.
* Row 11's document check is public on both sides. `docs/QDP-Framework-v0.1.pdf` in `aevov/qns` and
  `qdp-framework/QDP-Framework-v0.1.pdf` in `aevov/quantum-web-standards` measure 1,020,547 bytes each
  with sha256 `7c2966f1d5e81e79d8ab5bc94dc9d13bf1b4a763355e1cc386090dc2cedbcbaa`, and the two
  `SPECIFICATION.md` copies compare equal. The commands are under "Re-run every row", block 11.

Not openable from this repository, by choice:

* Rows 1, 2, 3 and 6 quote commits in `cr8OS-complete-quantum` (`0df961f`, `a6997dad`, `e6a081a2`,
  `d504bb6`) and row 11 quotes `2b6ee416` in the same repository. That repository stays private, so
  those five dates are assertions a stranger cannot independently confirm. Two of them — rows 1 and 6 —
  are re-graded by `tools/provenance-check.sh` against a local checkout, and that check was shown to
  work: a copy of the script with its expected pin date changed printed `FAIL pin commit` and exited 1
  on 2026-12-09, while the unmodified script exits 0 with all six rows OK. The rows are kept in the
  table because the claim they support is about my tree, not about theirs, and because a reader who
  wants them confirmed can ask; the README already states that no priority over anyone's internal
  research is being asserted.
* Row 8's `qns-native/src/pq.rs` and `verify_hybrid()`, and row 11's `tools/qns-pq-teeth.sh` and the v2
  record layout, live in that same private checkout. The seven-mutant table row 11 refers to is
  therefore described here, not reproducible from a clone; `qns/INTEGRATION.md` says the same thing
  about the paths it names.

`sh tools/provenance-check.sh` reports this split rather than hiding it: without the checkout it
grades the four rows a clone can reach and prints `SKIP` for the two commit dates, and its summary
line states that nothing in the run checked them.

## Publication note, 2026-12-09

This repository became readable without credentials on 2026-12-09. `Cargo.toml` still carries
`publish = false`, the `LICENSE` is unchanged and proprietary, and the README's
"Visibility and licence" section states that the publication is not a licence grant.

Two things a reader who inspects the history should know rather than discover.

1. The commands under "Re-run every row" used to assign the author's own checkout path to `Q`, and
   `tools/provenance-check.sh` used to probe a second copy of that path. Both are gone from the files
   at the current commit on `main`. They remain in the eleven commits from `02c81db` (2026-12-06T13:46Z) to
   `90fb669` (2026-12-09T08:43Z), because the correction is a commit on top of that range and not a
   rewrite of it. The range is left intact because row 9 above quotes commit `4ca53db` from inside it,
   and rewriting the range would move the sha the dated record depends on. Two commands that read it:

   ```sh
   git rev-list 90fb669 | while read -r c; do git show "$c:PROVENANCE.md" 2>/dev/null | grep -q '/home/' && echo "$c"; done | wc -l          # 11
   git rev-list 90fb669 | while read -r c; do git show "$c:tools/provenance-check.sh" 2>/dev/null | grep -q Desktop && echo "$c"; done | wc -l   # 11
   ```

   The first pattern is `/home/` and not the full path: every blob in the range carries the same
   prefix, so the count is the same 11, and this file does not have to print the username to prove
   the point. The string is a directory layout on the author's machine. It names no credential.
   Corrected in `19089f4`, 2026-12-09: the version pushed at `d5f2a03` used the full path as this command's
   pattern, so the file still printed a host path while the sentence above it said the host paths were
   gone from the files at the current commit. The two reads that show both halves of that, and the
   pattern is a character class rather than the username so that the check does not print what it
   reports:

   ```sh
   git grep -q '/home/[a-z]' d5f2a03; echo "rc=$?"   # 0 — a host path sat in this file's own audit command
   git grep -q '/home/[a-z]' HEAD;    echo "rc=$?"   # 1 — no tracked file here carries one
   ```

2. The history was read for credentials before publication. Every blob reachable from `90fb669` was
   scanned for private-key headers, GitHub and cloud-provider token forms, and bearer strings, and for
   email addresses, host paths and token-shaped assignments; 0 matched the credential patterns. The
   read, and the two counts it produced on 2026-12-09:

   ```sh
   git rev-list --objects 90fb669 -- | awk '{print $1}' | git cat-file --batch-check='%(objecttype)' | grep -c blob   # 40
   git cat-file --batch-all-objects --batch-check='%(objecttype)' | grep -c blob                                     # 40: nothing unreferenced
   ```

   The working tree has 13 tracked files and none of them is a key, a seed, or a fixture carrying
   secret material — the tests generate their seeds in code, which is what makes row 7's determinism
   claim checkable.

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
# Rows 1, 2, 3, 6 and 11b read a checkout of cr8OS-complete-quantum, which is not published. Point
# CR8OS at such a checkout on a machine that has one. Rows 4, 5, 10 and 11 are unauthenticated reads
# of the public GitHub and Zenodo APIs and need no local tree.
Q=${CR8OS:?set CR8OS to a local cr8OS-complete-quantum checkout to run rows 1-3, 6 and 11b}
O=$Q/cr8OS-2.0

# 1 — the pins, and the absence of any call under them
git -C "$O" show 0df961f:orisha/Cargo.toml | grep -n 'ml-kem\|ml-dsa'
git -C "$O" show 0df961f:orisha/olokun/src/lib.rs | grep -c 'ml_dsa\|MlDsa\|ml-dsa'   # 0

# 2 and 3 — first tracked appearance of the two classical files
git -C "$Q" log --format='%h %ad %s' --date=format-local:%Y-%m-%dT%H:%M:%SZ --reverse -- kernel/qns.c | head -1
git -C "$Q" log --format='%h %ad %s' --date=format-local:%Y-%m-%dT%H:%M:%SZ --reverse -- user/cr8pkg.c | head -1

# 4 and 5 — the Anthropic dates, from GitHub rather than from memory.  Unauthenticated read.
curl -s https://api.github.com/repos/anthropics/formal-math/pulls/66 \
  | jq -r '"opened=\(.created_at) merged=\(.merged_at) by=\(.merged_by.login)"'

# 6 — the first commit where the lattice arithmetic is real
git -C "$O" show d504bb6:orisha/olokun/src/lib.rs | grep -c 'ml_dsa\|MlDsa\|ml-dsa'   # 13

# 10 — the README's dated public record, each row from the API that publishes it.
# A single page is the whole history for these three repositories: the commits endpoint returns no
# Link header for any of them, so page 1 at per_page=100 is not a truncated read. Measured 2026-12-09.
for r in Aevov-NeuroSymbolic-NeuroResonance-root qns-specification acl-3.0; do
  printf 'first-commit %-44s ' "$r"
  curl -s "https://api.github.com/repos/aevov/$r/commits?per_page=100" \
    | jq -r '.[].commit.committer.date' | LC_ALL=C sort | head -1
done
# The second name is the repository the README's 2026-09-14 row cites. The shorter `Neuronance` is a
# renamed handle: an unauthenticated read of it returns 301, not a created_at, so the full name is
# what the row is measured on.
for r in neuroresonance-theory neuronance-the-worlds-only-neurological-resonance-framework; do
  printf 'repo-created   %-56s ' "$r"
  curl -s "https://api.github.com/repos/aevov/$r" | jq -r '.created_at // .message'
done
for z in 18407686 18913463 19228432; do
  printf 'zenodo %-10s ' "$z"
  curl -s "https://zenodo.org/api/records/$z" \
    | jq -r '(.metadata.publication_date + " " + .metadata.title) | .[0:44]'
done

# 11 — the QDP framework document, compared across the two repositories that publish it.  Both reads
# are unauthenticated HTTP GETs, so this row needs no local tree and no GitHub login.
curl -s https://api.github.com/repos/aevov/qns/commits/935f035d | jq -r '.commit.committer.date' # 2026-01-29T17:34:30Z
curl -s https://api.github.com/repos/aevov/qns/contents/docs/QDP-Framework-v0.1.pdf | jq -r .size # 1020547
p=$(mktemp --suffix=.pdf); r=$(mktemp --suffix=.pdf); q=$(mktemp); s=$(mktemp)
curl -sS -o "$p" https://raw.githubusercontent.com/aevov/qns/main/docs/QDP-Framework-v0.1.pdf
curl -sS -o "$r" https://raw.githubusercontent.com/aevov/quantum-web-standards/main/qdp-framework/QDP-Framework-v0.1.pdf
sha256sum "$p" "$r" | awk '{print $1}' | LC_ALL=C sort -u | wc -l   # 1: one digest, two published copies
curl -sS -o "$q" https://raw.githubusercontent.com/aevov/qns/main/specs/QDP-SPECIFICATION.md
curl -sS -o "$s" https://raw.githubusercontent.com/aevov/quantum-web-standards/main/qdp-framework/SPECIFICATION.md
cmp -s "$q" "$s" && echo identical                                  # measured 2026-12-09: identical
rm -f "$p" "$r" "$q" "$s"

# 11b — the same document against the copies inside the private cr8OS checkout.  Needs $Q, and the
# [ -f ] guard is not decoration: sha256sum on a missing path prints nothing to stdout, so an
# unguarded `sort -u | wc -l` reads 1 and looks like a match.
p=$(mktemp --suffix=.pdf); q=$(mktemp)
l="$Q/quantum-web-standards/qdp-framework/QDP-Framework-v0.1.pdf"
curl -sS -o "$p" https://raw.githubusercontent.com/aevov/qns/main/docs/QDP-Framework-v0.1.pdf
[ -f "$l" ] || { echo "11b: no checkout at $l"; false; }
sha256sum "$p" "$l" | awk '{print $1}' | LC_ALL=C sort -u | wc -l         # 1: one digest, two copies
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

## Publication note, 2026-12-12

The material in `README.md` is also published as seven HTML pages on a Hugging Face Space:
<https://wpwakanda-lattice-cryptography.static.hf.space/>, repository
<https://huggingface.co/spaces/wpwakanda/lattice-cryptography>, tip `48a15666fdae271bd6b805a4bfda740b5de06680`
read from `GET /api/spaces/wpwakanda/lattice-cryptography` on 2026-12-12T03:39Z. The pages are
`index`, `binding-rule`, `record-layer`, `threat-model`, `dated-record`, `prior-art` and `substrate-path`.
Each page prints the SHA-256 of the markdown source it was rendered from, and those seven sources are
committed under `src/` in the Space repository, so the diff a reviewer needs is between two published trees.

This note is a dated record, not a specification: it says what was published and where, and it does not add a
claim. The Space restates `README.md`, `PROVENANCE.md` and the test and mutant names in this tree; the only
new material there is the category label each statement carries (A specification, B graded by a named row in
this repository, C reported with evidence outside it) and the prior-art page, which names RFC 9955 §3.3
(July 2026) and ePrint 2017/460 (May 2017) as the nesting construction that precedes this binding.

Line anchors on the published pages point into `main` at specific line numbers, so this note and the
`Published reading` section it records were placed by appending rather than inserting. Two reads show that:

```sh
head -n 290 README.md   | sha256sum
head -n 66 PROVENANCE.md | sha256sum
```

measured after both edits, against the values recorded before them:

| Prefix | Digest after this note | Cited from |
| --- | --- | --- |
| `README.md` lines 1-290 | `3e7ae4ca294278c4a281e953545c6bff0ca8ab42293832b997618dfc881d4e48` | `README.md:71`, `README.md:280-284`, `README.md:290` |
| `PROVENANCE.md` lines 1-66 | `4400e9ea04f9ca12208707df1d0a13014fdc4417a5c86c9317b6fe83dcd5da04` | `PROVENANCE.md:67-69` |

The new `README.md` text occupies lines 297-307 of a 307-line file, and this section begins after line 235 of
the previous 235-line file. `git diff --numstat` for the pair reads `12 0` and `N 0`: insertions, no deletions.
Both gate instruments were re-run after the edits and read as they did before them:
`sh tools/provenance-check.sh` grades 4 rows OK and skips the two `cr8OS-complete-quantum` commit dates that
are not reachable from a public clone, and `sh tools/teeth-sweep.sh` kills M1-M5 with their own rows and
reports `CONTROL-restored GREEN 15`.
