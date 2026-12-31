#!/usr/bin/env bash
# chains/thunder/rules/build.sh [fetch|build|test|all]: build Thunder's two programs for SideSnark, reproducibly, in pinned containers.
#
#   thunderrules  the rules program: Thunder's own validation code (thunder-rust v0.19.4, 9818efe), with the changes in
#                 thunder-state.patch, judging one block at a time
#   second        the second opinion: the bookkeeper in ../books, written from Thunder's rules, not from its code
#
#   fetch   fetch thunder-rust by commit, apply the patch, and fetch every crate at the version Thunder's own Cargo.lock names
#   build   build both programs with no network (--offline, --locked), linked statically so they load in SideSnark's box on any
#           distribution, then print their sha256
#   test    run the bookkeeper's tests against Thunder's own node code, with no network (WORLDS, BLOCKS and SEED make the
#           made-up chains longer; THUNDER_DATA, a folder inside W holding a copy of a stopped node's data.mdb, adds its real chain)
#   all     fetch, build and test. With no step given: fetch and build.
#
# Needs Docker, and the network for the fetch only. The same commit and images give the same programs, byte for byte: the images
# are pinned by digest, the crates by Thunder's Cargo.lock, and the paths inside the containers are always the same. Build with
# Thunder's own Rust (1.97, as its rust-toolchain.toml says). Settings, all optional:
#   W            the work folder (default: target/thunder at the repository's root). The programs land in $W/bin
#   CACHE        where fetched crates are kept between runs (default: $W/cargo-home)
#   JOBS         cargo's parallel jobs (default: every core)
#   NICE         the niceness to run cargo at (default 0)
#   DOCKER_ARGS  more arguments for docker run, such as "--cpus 2 --memory 3g"
set -euo pipefail

THUNDER_REPO=https://github.com/LayerTwo-Labs/thunder-rust.git
THUNDER_COMMIT=9818efeaf0bfda2f22016a03da641815cc1e356d   # v0.19.4
# rust:1.97-slim-bookworm (rustc 1.97.1): builds and tests
RUST=rust@sha256:2775a09d208ff0d7c1f50490c45b62db929e87ba1dcbc3f2132ac71a704bcdd3
# rust:1-bookworm: the fetch and the patch only (it has git and patch); it compiles nothing here
TOOLS=rust@sha256:2c873f08f668851095c2df73442a1a3097ba696d5a3ad46b05b52b69cf6b2e19
# a crate the tests add that Thunder's lock doesn't hold, at the one version allowed
EXTRA_CRATES='temp-dir 0.2.0'

die() { echo "build.sh: $*" >&2; exit 2; }
STEPS=${1:-default}
case $STEPS in fetch|build|test) ;; all) STEPS="fetch build test" ;; default) STEPS="fetch build" ;; *) die "usage: $0 [fetch|build|test|all]" ;; esac
command -v docker >/dev/null || die "needs Docker"
H=$(cd "$(dirname "$0")/.." && pwd)   # chains/thunder
W=${W:-$H/../../target/thunder}; mkdir -p "$W"; W=$(cd "$W" && pwd)
case "$W/" in "$H/rules/"*|"$H/books/"*) die "W can't be inside rules/ or books/, which are copied into it" ;; esac
CACHE=${CACHE:-$W/cargo-home}; mkdir -p "$CACHE"; CACHE=$(cd "$CACHE" && pwd)
JOBS=${JOBS:-$(nproc)}
NICE=${NICE:-0}

# A throwaway container: no capabilities, a read-only root, only W (at /w) and the crate cache (at /cargo) mounted.
# The first argument is the network: "net" for the fetch, "none" for everything else.
box() {
    local net=none; [ "$1" != net ] || net=bridge; shift
    # shellcheck disable=SC2086
    docker run --rm --network "$net" --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges \
        --read-only --tmpfs /tmp:rw,exec,size=2g -v "$W:/w" -v "$CACHE:/cargo" \
        -e HOME=/tmp -e CARGO_HOME=/cargo -e CARGO_TERM_COLOR=never ${DOCKER_ARGS:-} "$@"
}

# rules/ and books/ as they are now, each with Thunder's own Cargo.lock, and Thunder's state code put into the rules program
copy() {
    local c
    for c in rules books; do
        rm -rf "${W:?}/$c"; mkdir -p "$W/$c"
        (cd "$H/$c" && tar --exclude=./target -cf - .) | tar -xf - -C "$W/$c"
        cp "$W/thunder-rust/Cargo.lock" "$W/$c/"
    done
    box none "$TOOLS" bash /w/rules/prepare.sh /w/thunder-rust /w/rules
}

# every crate either of ours uses is in Thunder's lock, at the same version and source, or is one of EXTRA_CRATES
check_locks() {
    local c bad
    for c in rules books; do
        bad=$(awk '
            function flush() { if (src != "") print lab, name, ver, src; name = ver = src = "" }
            /^\[\[package\]\]/ { flush(); lab = FILENAME == ARGV[1] ? "T" : "O" }
            /^name = / { name = $3 } /^version = / { ver = $3 } /^source = / { src = $3 }
            END { flush() }' "$W/thunder-rust/Cargo.lock" "$W/$c/Cargo.lock" | tr -d '"' | awk -v extra="$EXTRA_CRATES" '
            $1 == "T" { t[$2 " " $3 " " $4] = 1; next }
            !(($2 " " $3 " " $4) in t) && index(" " extra " ", " " $2 " " $3 " ") == 0 { print "  " $2 " " $3 " (" $4 ")" }')
        [ -z "$bad" ] || die "$c needs crates that Thunder's Cargo.lock doesn't hold:"$'\n'"$bad"
    done
}

for step in $STEPS; do
    case $step in
    fetch)
        if [ ! -d "$W/thunder-rust/.git" ]; then rm -rf "$W/thunder-rust"; box net "$TOOLS" git clone -q "$THUNDER_REPO" /w/thunder-rust; fi
        box net -w /w/thunder-rust "$TOOLS" sh -c "git cat-file -e $THUNDER_COMMIT^{commit} 2>/dev/null || git fetch -q origin;
            git -c advice.detachedHead=false checkout -q $THUNDER_COMMIT && git submodule update --init -q"
        [ "$(box none -w /w/thunder-rust "$TOOLS" sh -c 'git rev-parse HEAD; git status --porcelain --ignore-submodules=none')" = "$THUNDER_COMMIT" ] \
            || die "W/thunder-rust isn't a clean copy of $THUNDER_COMMIT"
        copy
        for c in rules books; do box net -w "/w/$c" "$RUST" cargo fetch -q; done
        check_locks
        echo "fetched thunder-rust $THUNDER_COMMIT and its crates"
        ;;
    build)
        [ -f "$W/rules/Cargo.lock" ] || die "nothing fetched: run $0 fetch first"
        lock_rules=$(sha256sum < "$W/rules/Cargo.lock"); lock_books=$(sha256sum < "$W/books/Cargo.lock")
        cp "$W/rules/Cargo.lock" "$W/rules.lock"; cp "$W/books/Cargo.lock" "$W/books.lock"
        copy   # the sources as they are now, with the locks the fetch made
        cp "$W/rules.lock" "$W/rules/Cargo.lock"; cp "$W/books.lock" "$W/books/Cargo.lock"
        # Static (crt-static), since the box lets a program read only a few library folders; --target keeps the flag off build scripts.
        # getrandom straight from libc: a static program can't look it up with dlsym, and the fallback opens /dev/random, which the
        # box doesn't allow, so the program would panic on its first random number (signature checks).
        for p in "rules thunderrules" "books second"; do
            set -- $p
            box none -w "/w/$1" -e "CARGO_TARGET_DIR=/w/target-$1" \
                -e 'RUSTFLAGS=-C target-feature=+crt-static --cfg getrandom_backend="linux_getrandom"' "$RUST" \
                nice -n "$NICE" cargo build --release --offline --locked -j "$JOBS" --target x86_64-unknown-linux-gnu --bin "$2"
        done
        [ "$lock_rules$lock_books" = "$(sha256sum < "$W/rules/Cargo.lock")$(sha256sum < "$W/books/Cargo.lock")" ] || die "a lock changed"
        mkdir -p "$W/bin"
        cp "$W/target-rules/x86_64-unknown-linux-gnu/release/thunderrules" "$W/target-books/x86_64-unknown-linux-gnu/release/second" "$W/bin/"
        for b in thunderrules second; do
            ! box none "$RUST" sh -c "readelf -l /w/bin/$b | grep -q 'program interpreter'" || die "$b came out dynamically linked"
            echo "sha256 $(sha256sum "$W/bin/$b" | cut -d' ' -f1)  $b"
        done
        ;;
    test)
        [ -f "$W/books/Cargo.lock" ] || die "nothing fetched: run $0 fetch first"
        data=(); [ -z "${THUNDER_DATA:-}" ] || data=(-e "THUNDER_DATA=/w/$(realpath --relative-to="$W" "$THUNDER_DATA")")
        box none -w /w/books -e CARGO_TARGET_DIR=/w/target-books -e WORLDS -e BLOCKS -e SEED "${data[@]}" "$RUST" \
            nice -n "$NICE" cargo test --offline --locked -j "$JOBS" -- --test-threads=2
        ;;
    esac
done
