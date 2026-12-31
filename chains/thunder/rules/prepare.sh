#!/usr/bin/env bash
# Puts Thunder's own state code (lib/state, at the pinned Thunder) into the rules program: copies five files, cuts off their test modules,
# and applies thunder-state.patch, which holds every change made to Thunder's code. Run by build.sh. Usage: prepare.sh <thunder-rust> <crate>
set -euo pipefail
T=$1; C=$2
mkdir -p "$C/src/state"
for f in mod block two_way_peg_data error rollback; do
    awk '/^#\[cfg\(test\)\]$/ { exit } { print }' "$T/lib/state/$f.rs" > "$C/src/state/$f.rs"
done
patch -s -p1 -d "$C" < "$(dirname "$0")/thunder-state.patch"
