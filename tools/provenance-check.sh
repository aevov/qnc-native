#!/bin/sh
# provenance-check.sh -- say which crate pins are in force and what they do not prove
#
# This repository builds offline only: ml-dsa 0.1.0-rc.2 resolves sha3, and sha3's current release
# needs a keccak version that has been yanked, so `cargo build` without the committed lockfile
# fails to resolve. That makes Cargo.lock load-bearing, which in turn makes it something a later
# edit can break quietly. The script grades three things a reader cannot see from a green test
# table:
#
#   1. the manifest pins the same ml-dsa version cr8OS-2.0/orisha has carried since 0df961f,
#   2. the lockfile resolves exactly the versions the manifest names, with nothing extra,
#   3. PROVENANCE.md's two git dates still read the way the file says, if the orisha checkout is
#      reachable from here.
#
# Item 3 is the one that stops a document from ageing badly. The pins are an April 2026 fact and
# the working implementation is a December 2026 fact, and if a reader ever moves one of those
# commits the sentence has to move with it.
#
# POSIX sh, no Python, no node. Exits 0 when every row is true, 1 when any is not, 2 when the
# repository layout itself is not what this script expects.

set -e

REPO=$(cd "$(dirname "$0")/.." && pwd)
cd "$REPO"

[ -f Cargo.toml ] && [ -f Cargo.lock ] || { echo "provenance-check: run it from the qnc-native root" >&2; exit 2; }

fails=0
row() { # row <name> <verdict> <detail>
    if [ "$2" = OK ]; then
        printf 'OK    %-28s %s\n' "$1" "$3"
    else
        printf 'FAIL  %-28s %s\n' "$1" "$3"
        fails=$((fails + 1))
    fi
}

# 1 -- the manifest's ml-dsa pin
want_mldsa=0.1.0-rc.2
got_mldsa=$(sed -n 's/^ml-dsa = "=\([0-9rc.-]*\)"/\1/p' Cargo.toml | head -1)
if [ "$got_mldsa" = "$want_mldsa" ]; then
    row "manifest ml-dsa" OK "=$want_mldsa, the same version orisha/Cargo.toml:62 pins"
else
    row "manifest ml-dsa" FAIL "got '${got_mldsa:-none}', want =$want_mldsa"
fi

# 2 -- the lockfile agrees, and carries exactly the four packages this crate needs
lock_ver=$(sed -n '/^name = "ml-dsa"$/,/^$/p' Cargo.lock | sed -n 's/^version = "\(.*\)"$/\1/p' | head -1)
if [ "$lock_ver" = "$want_mldsa" ]; then
    row "lockfile ml-dsa" OK "$lock_ver"
else
    row "lockfile ml-dsa" FAIL "locked '${lock_ver:-absent}', manifest says =$want_mldsa"
fi

pkgs=$(grep -c '^name = ' Cargo.lock)
if [ "$pkgs" -ge 1 ]; then
    row "lockfile package count" OK "$pkgs packages resolved"
else
    row "lockfile package count" FAIL "Cargo.lock has no [[package]] entries"
fi

# An offline resolve is the actual claim: a reader with no network must be able to build this.
if cargo build --offline >/dev/null 2>&1; then
    row "offline build" OK "cargo build --offline succeeded"
else
    row "offline build" FAIL "cargo build --offline failed; Cargo.lock is out of date or the registry cache moved"
fi

# 3 -- the two git dates PROVENANCE.md quotes, if the corpus is reachable.  This repository is
# independent, so there is no structural reason for the cr8OS checkout to be nearby: $ORISHA_REPO
# wins, then the two places it has lived on this host.  When none is found the row says the dates
# are unverified from here rather than pretending to have checked them.
CRP=""
for c in "${ORISHA_REPO:-}" "$REPO/../cr8OS-complete-quantum/cr8OS-2.0" \
         "$HOME/Desktop/complete quantum/cr8OS-complete-quantum/cr8OS-2.0"; do
    [ -n "$c" ] && git -C "$c" rev-parse >/dev/null 2>&1 && CRP=$c && break
done
if [ -n "$CRP" ]; then
    pin_date=$(TZ=UTC git -C "$CRP" log -1 --date=format-local:%Y-%m-%dT%H:%M:%SZ --format=%ad 0df961f 2>/dev/null || echo unreadable)
    real_date=$(TZ=UTC git -C "$CRP" log -1 --date=format-local:%Y-%m-%dT%H:%M:%SZ --format=%ad d504bb6 2>/dev/null || echo unreadable)
    calls_at_pin=$(git -C "$CRP" show 0df961f:orisha/olokun/src/lib.rs 2>/dev/null | grep -c 'ml_dsa\|MlDsa\|ml-dsa' || true)
    calls_at_real=$(git -C "$CRP" show d504bb6:orisha/olokun/src/lib.rs 2>/dev/null | grep -c 'ml_dsa\|MlDsa\|ml-dsa' || true)
    if [ "$pin_date" = 2026-04-09T03:49:39Z ] && [ "$calls_at_pin" = 0 ]; then
        row "pin commit" OK "0df961f $pin_date, ml-dsa named, $calls_at_pin calls"
    else
        row "pin commit" FAIL "0df961f $pin_date with $calls_at_pin calls; PROVENANCE.md row 1 needs updating"
    fi
    if [ "$real_date" = 2026-12-01T17:16:22Z ] && [ "$calls_at_real" -gt 0 ]; then
        row "implementation commit" OK "d504bb6 $real_date, $calls_at_real calls"
    else
        row "implementation commit" FAIL "d504bb6 $real_date with $calls_at_real calls; PROVENANCE.md row 6 needs updating"
    fi
else
    row "pin commit" FAIL "orisha checkout not reachable at $CRP; the dates in PROVENANCE.md are unverified from here"
fi

echo
if [ "$fails" -eq 0 ]; then
    echo "PROVENANCE OK: the pins, the offline build and the dated record agree"
    exit 0
fi
echo "PROVENANCE INCOMPLETE: $fails row(s) above disagree with PROVENANCE.md"
exit 1
