#!/bin/sh
# teeth-sweep.sh -- prove the binding rule is load-bearing, not decorative.
#
# Each mutant removes exactly one commitment from src/lib.rs and the suite must go red on
# the row that checks it. A suite that stays green under these edits never tested the
# binding, and that is the real failure mode of a hybrid signature: the honest case verifies
# whether or not the halves are bound to each other.
#
#   usage: sh tools/teeth-sweep.sh
#   exit:  0 only when every mutant killed its own row and the restored tree is green
#
# POSIX sh, because /bin/sh on this host is dash: no arrays, no `local` in command
# substitutions, no GNU `0,/re/` addresses. Every edit below is a single-line sed form
# anchored on text that occurs once, and a mutant whose anchor is missing is reported as
# PATTERN-MISSING rather than silently as a kill -- an edit that changed nothing would
# otherwise look like a surviving mutant or, worse, a passing one.

set -u
cd "$(dirname "$0")/.." || exit 2
ROOT=$(pwd)
SRC=src/lib.rs
BACKUP=$ROOT/.teeth-backup-lib.rs
LOGDIR=$ROOT/build/teeth
RESULTS=$LOGDIR/results.tsv
RUNSTAMP=$(date -u +%Y%m%dT%H%M%SZ)

mkdir -p "$LOGDIR" || exit 2
cp -p "$SRC" "$BACKUP" || exit 2
: > "$RESULTS"

fail=0
ANCHOR_VERIFY='^    let vk_encoded = EncodedVerifyingKey::<MlDsa65>::try_from(pq_pk)$'

restore () {
  cp -p "$BACKUP" "$SRC" || exit 2
  touch "$SRC"
}

# report <mutant> <sed-program> <expected-row>
mutate () {
  name=$1
  prog=$2
  row=$3

  before=$(cksum < "$SRC")
  # shellcheck disable=SC2086
  sed -e "$prog" "$BACKUP" > "$SRC" || {
    printf '%s\tSED-ERROR\t-\t%s\n' "$name" "$row" >> "$RESULTS"
    fail=1
    return
  }
  after=$(cksum < "$SRC")
  if [ "$before" = "$after" ]; then
    printf '%s\tPATTERN-MISSING\t-\t%s\n' "$name" "$row" >> "$RESULTS"
    fail=1
    restore
    return
  fi

  out=$(cargo test --offline --test hybrid 2>&1)
  killed=$(printf '%s\n' "$out" | grep -c '\.\.\. FAILED')
  if printf '%s\n' "$out" | grep -q "^test $row \.\.\. FAILED"; then
    printf '%s\tKILLED\t%s\t%s\n' "$name" "$killed" "$row" >> "$RESULTS"
  else
    printf '%s\tNOT-KILLED\t%s\t%s\n' "$name" "$killed" "$row" >> "$RESULTS"
    fail=1
  fi
  restore
}

# M1: the binding stops carrying the caller's BIP-340 signature.
mutate "M1-schnorr-not-committed" \
  's|^    out.extend_from_slice(schnorr);$|    out.extend_from_slice(\&[0u8; BIP340_SIG_LEN]);|' \
  'swapping_in_another_classical_signature_refuses'

# M2: the binding stops carrying the caller's BIP-340 public key.
mutate "M2-pkbip-not-committed" \
  's|^    out.extend_from_slice(pk_bip);$|    out.extend_from_slice(\&[0u8; BIP340_PUBKEY_LEN]);|' \
  'swapping_in_another_classical_key_refuses'

# M3: an absent post-quantum signature means "unsigned" instead of "refused". This is the
# exact defect aevq/aevqcrypto/src/aevqcrypto_stubs.c:99-108 carries, so it gets its own row.
mutate "M3-absent-signature-accepted" \
  "/$ANCHOR_VERIFY/i\\
    if pq_sig.is_empty() { return Ok(()); }
" \
  'wrong_widths_refuse_before_any_cryptography'

# M4: verification checks the halves independently, i.e. the unbound concatenation.
mutate "M4-halves-checked-separately" \
  "/$ANCHOR_VERIFY/i\\
    let bind = message.to_vec();
" \
  'a_naive_concatenation_is_refused'

# M5: the reverse binding stops being checked, i.e. the span's pq_bind field is read and then
# ignored. This is the substitution downgrade the notice measured on station-a.bin: the guard
# made inert accepts another seed's key together with that key's own valid signature, so the
# row that requires the refusal is the thing this mutant has to kill.
mutate "M5-span-pin-not-checked" \
  's|^    if pinned != pq_bind(pq_pk).as_slice() {|    if pinned.len() != PQ_BIND_LEN {|' \
  'a_wholly_substituted_post_quantum_pair_refuses'

# Control: the restored tree must be green, or the sweep has said nothing about the mutants.
out=$(cargo test --offline --test hybrid 2>&1)
rc=$?
rows=$(printf '%s\n' "$out" | sed -n 's/^test result: ok\. \([0-9]*\) passed.*/\1/p' | head -1)
if [ "$rc" -eq 0 ]; then
  printf 'CONTROL-restored\tGREEN\t%s\t-\n' "${rows:-?}" >> "$RESULTS"
else
  printf 'CONTROL-restored\tRED\t?\t-\n' >> "$RESULTS"
  fail=1
fi

rm -f "$BACKUP"

echo "qnc teeth sweep $RUNSTAMP"
echo "mutant | outcome | rows-killed | expected-row"
while IFS="$(printf '\t')" read -r m o k r; do
  printf '%s | %s | %s | %s\n' "$m" "$o" "$k" "$r"
done < "$RESULTS"

if [ "$fail" -eq 0 ]; then
  echo "TEETH OK: every mutant killed its own row and the restored suite is green"
  exit 0
fi
echo "TEETH INCOMPLETE: see the rows above"
exit 1
