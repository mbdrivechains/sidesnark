# SideSnark

Back sidechain withdrawals by rule, not by judgment.

SideSnark is a small program an eCash miner runs beside its BIP300/301 enforcer. It checks every block of the sidechains the
miner backs, using each sidechain's own rules, and votes only for the withdrawal bundle that a valid chain commits to. The miner
doesn't need to run any sidechain's node.

**Status: pre-release.** It hasn't had an outside audit yet. Linux on x86_64 only, because of the sandbox.

## Why

BIP300 pays a sidechain's withdrawals only after a long miners' vote, which assumes miners check the withdrawals during that
window. In practice miners don't run sidechain nodes, so their votes come from defaults, hand-made lists or a template server.
None of those checks that the withdrawals follow the sidechain's rules.

SideSnark does that check without a sidechain node. It follows the sidechain's blocks through the commitments eCash already
holds (BMM), re-runs each block from published data, and keeps only what the next block needs: a fingerprint of the
sidechain's state, or for some chains the state itself.

## How it works

- **One program, one ruleset per sidechain.** The shared program follows eCash through the miner's own enforcer, fetches each
  committed sidechain block with its evidence from one or more sources, and votes. Each sidechain adds a **rules program** and a
  small **data file**, both pinned by hash in the miner's settings.
- **Each block is re-run in a locked box.** The rules program gets the block, the evidence for the state it touches, and the
  fingerprint of the parent's state. It answers VALID (with the new fingerprint and the chain's bundles), INVALID, or that it can't
  tell. It runs with no network, no files, no threads and capped memory and CPU (Landlock, seccomp and resource limits).
- **No data, no vote.** A committed block that nobody publishes, or that comes without the evidence it needs, can't be checked.
  While unchecked blocks could still win, SideSnark backs nothing.
- **It votes only for the checked chain's bundle.** In *ack mode* it sets the enforcer to back nothing by itself and acks bundles
  by ID. In *known mode* the enforcer keeps its default policy, SideSnark hands it only the bundles it has judged valid, and it
  checks the enforcer's own block template. On any doubt it drops back to acking by ID.
- **It guards the slot.** A proposal to take over a sidechain's slot is flagged and never backed by the enforcer's own setting.
- **A watchdog clears the votes** if SideSnark stops responding. A checker that isn't running casts no votes.

The full design, the trust model and the limits are in [docs/DESIGN.md](docs/DESIGN.md).

## Proofs

Re-running decides votes. SideSnark also has a slot for **proofs**: hash-based STARK proofs that a block was checked by the same
rules program. Each proof system is a pinned verifier program, also run in the box. For each chain, the miner sets
`proofs.mode` to one of:

- `re-run` (the default): every block is re-run; proofs are ignored.
- `both`: proofs are checked and compared with the re-run, and the re-run decides. Mismatches are reported.
- `proof first`: a proof may let the miner vote before its own re-run, which still runs in the background and stops the vote on
  any disagreement. **It is refused at start** until a verifier has been reviewed and is listed in the build.

Proofs stay hash-based. No elliptic-curve wrap (such as Groth16) is used, because it needs a trusted setup and wouldn't survive
a quantum computer.

## Sidechains

| Sidechain | What SideSnark uses | Where |
|---|---|---|
| FreeBank | FreeBank's header names its bundle. The rules program, `fbrules`, ships in FreeBank's releases. | [chains/freebank](chains/freebank) |
| Thunder | Thunder's header names no bundle, so a second program, written separately, must agree with the rules program on every block's bundles. Off unless you turn it on (see its page). | [chains/thunder](chains/thunder) |

Adding a sidechain means writing its rules program and data file. The shared program doesn't change.

## Build

SideSnark uses only Rust's standard library.

```
cargo build --release --locked
cargo test --release
```

[build/](build) holds the reproducible build: a pinned container with no network. `sh build/build.sh build` prints the binary's
sha256, which matches the one in the release notes.

## Run

See [docs/OPERATIONS.md](docs/OPERATIONS.md): the settings file, the two enforcer modes, the watchdog, upgrades and the
`--rebuild` start.

```
sidesnark run settings.json        # the checker
sidesnark watchdog settings.json   # clears the votes if the checker stops responding
```

## Reporting a flaw

Please report security flaws privately, as described in [SECURITY.md](SECURITY.md).

## Licence

MIT. See [LICENSE](LICENSE).
