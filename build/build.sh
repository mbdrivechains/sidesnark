#!/bin/sh
# build/build.sh [build|test|all]: build SideSnark and run its tests in a pinned container with no network.
#
# The same source and the same image give the same binary, byte for byte: the image is pinned by digest, Cargo.lock is used as it
# is (--locked), nothing is fetched (--offline, --network none), and the paths inside the container are always the same.
# SideSnark has no outside crates, so nothing needs fetching first.
#
#   build   build the release binary (and the tests, without running them), then print the binary's sha256
#   test    run the tests on the release build (cargo test --release)
#   all     both (the default)
#
# Needs Docker. The source is mounted read-only. Settings, all optional:
#   OUT          where the build goes (default: target/repro in the source); the binary is $OUT/release/sidesnark
#   JOBS         cargo's parallel jobs (default: every core)
#   NICE         the niceness to run cargo at (default 0)
#   DOCKER_ARGS  more arguments for docker run, such as "--cpus 2 --memory 3g"
set -eu
# rust:1-bookworm (rustc 1.101.0, Debian 12): the full image, not the slim one, since the tests' stand-in programs run on /usr/bin/python3
IMAGE=rust@sha256:2c873f08f668851095c2df73442a1a3097ba696d5a3ad46b05b52b69cf6b2e19

STEP=${1:-all}
case $STEP in build|test|all) ;; *) echo "usage: $0 [build|test|all]" >&2; exit 2 ;; esac
command -v docker >/dev/null || { echo "build.sh needs Docker" >&2; exit 2; }
SRC=$(cd "$(dirname "$0")/.." && pwd)
[ -f "$SRC/Cargo.toml" ] && [ -f "$SRC/Cargo.lock" ] || { echo "no Cargo.toml and Cargo.lock in $SRC" >&2; exit 2; }
OUT=${OUT:-$SRC/target/repro}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
JOBS=${JOBS:-$(nproc)}
NICE=${NICE:-0}

# A throwaway container: no network, no capabilities, a read-only root, only the source (read-only) and $OUT mounted.
run() {
    # shellcheck disable=SC2086
    docker run --rm --network none --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges \
        --read-only --tmpfs /tmp:rw,exec,size=2g \
        -v "$SRC:/src:ro" -v "$OUT:/out" -w /src \
        -e HOME=/tmp -e CARGO_HOME=/out/cargo-home -e CARGO_TARGET_DIR=/out -e CARGO_TERM_COLOR=never \
        ${DOCKER_ARGS:-} "$IMAGE" nice -n "$NICE" "$@"
}

if [ "$STEP" != test ]; then
    run sh -c "rustc --version && cargo build --release --locked --offline -j $JOBS && cargo test --release --locked --offline -j $JOBS --no-run"
    echo "sha256 $(sha256sum "$OUT/release/sidesnark" | cut -d' ' -f1)  sidesnark"
fi
if [ "$STEP" != build ]; then
    run cargo test --release --locked --offline -j "$JOBS"
fi
