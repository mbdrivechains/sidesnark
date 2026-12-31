# Thunder

**Not yet checked against a recording from Thunder's own node across a reorg.** Until it is, Thunder support is off unless you
turn it on: set `"thunder_ack": true` on the Thunder chain in your settings. Without it, SideSnark refuses to start that chain,
and with it, SideSnark says at every start that this check is still to come.

Thunder's block header doesn't name a withdrawal bundle. Which bundles are live, and their heights, come only from re-running
Thunder's rules. So SideSnark needs two programs for Thunder, and votes only when both say the same thing.

- **The rules program** (`rules/`): Thunder's own validation code (thunder-rust, pinned at v0.19.4), with a small patch that keeps
  Thunder's state in memory, built as a program that judges one block at a time. Built in a container with no network, with
  Thunder's own `Cargo.lock`.
- **The second opinion** (`books/`): a separate bookkeeper written from Thunder's rules, not from its code. It keeps the coins,
  the coin fingerprint each header must name, and the life of each bundle. It doesn't check signatures, fees or limits; SideSnark
  says so at start.
- **The data file** (`thunder.json`): `{"kind": "thunder", "slot": …, "name": "Thunder", "genesis": "…", "state_max_bytes": …}`.

SideSnark keeps Thunder's state (its whole coin set) on disk, and only its digest in the record. Without a second opinion in the
settings, it follows Thunder but never votes. SideSnark doesn't hand Thunder's bundles to the enforcer.

## Building the two programs

`rules/build.sh` (needs Docker, and the network for its first step only):

1. **fetch:** clones thunder-rust and checks out commit `9818efeaf0bfda2f22016a03da641815cc1e356d` (v0.19.4), applies the patch,
   and fetches every crate at the version Thunder's own `Cargo.lock` names.
2. **build:** builds both programs with no network, in `rust:1.97-slim-bookworm` pinned by digest (Thunder's own Rust version),
   linked statically so they load in SideSnark's box on any Linux. It prints each program's sha256.
3. **test** (optional): runs the second opinion's tests against Thunder's own node code, with no network.

```sh
chains/thunder/rules/build.sh          # fetch, then build: the programs land in target/thunder/bin
chains/thunder/rules/build.sh test     # the second opinion's tests
```

The same commit gives the same programs, byte for byte. Pin their sha256 in the settings (`rules.program_sha256` and
`rules.second.program_sha256`), and compare them with the ones in the release notes.
