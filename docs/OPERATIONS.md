# Running SideSnark

This guide is for a pool or miner that runs SideSnark beside its own BIP300/301 enforcer. It covers:
- what the machine needs;
- every setting;
- the two ways SideSnark can vote;
- the watchdog;
- what to watch;
- upgrades;
- sources;
- what to do when SideSnark pauses;
- your own say over its votes (the override).

How SideSnark decides is in [DESIGN.md](DESIGN.md).

1. [What you need](#1-what-you-need)
2. [Install, and check the locked box](#2-install-and-check-the-locked-box)
3. [The settings file](#3-the-settings-file)
4. [Ack mode and known mode](#4-ack-mode-and-known-mode)
5. [The watchdog, and running both under systemd](#5-the-watchdog-and-running-both-under-systemd)
6. [What to watch](#6-what-to-watch)
7. [Upgrades](#7-upgrades)
8. [Sources](#8-sources)
9. [When it pauses](#9-when-it-pauses)
10. [Stopping for good](#10-stopping-for-good)
11. [Your own say: the override](#11-your-own-say-the-override)

## 1. What you need

- **Linux on x86_64.** The locked box that runs each rules program is built for that platform only. On anything else, SideSnark
  stops at start unless the settings name another sandbox (`rules.sandbox`). No other sandbox has been reviewed yet.
- **An ordinary user.** The box won't run as root, so give SideSnark its own user, and let that user own SideSnark's folder.
- **A kernel with Landlock and seccomp.** The box needs:
  - Landlock: Linux 5.13 or later, with Landlock switched on. `cat /sys/kernel/security/lsm` must list `landlock`. The box takes away
    every right the kernel's Landlock knows about.
  - seccomp filters and `close_range` (Linux 5.9), which every mainstream kernel has.
- **Crash dumps kept away from crash handlers.** A rules program that crashes must not hand its memory to a crash handler. SideSnark
  checks this at start, and stops with a clear message when it can't be sure:
  - `/proc/sys/kernel/core_pattern` must be readable;
  - if crashes go to a socket (the pattern starts with `@`), it refuses. Send crashes to a file or to a handler program instead;
  - if crashes go to a handler program (the pattern starts with `|`, as with apport or systemd-coredump), the hard core-dump limit
    must be at least 1. `LimitCORE=1` in the systemd unit sets it (section 5).
- **glibc 2.34 or later for the release binary**, which is built on Debian 12: Debian 12 or later, Ubuntu 22.04 or later, Fedora 35
  or later, and RHEL 9 or later fit. On an older system, build SideSnark yourself (section 2).
- **glibc 2.27 or later, with a merged /usr.** FreeBank's rules program is linked against the system's C library, and the box lets
  a program load libraries only from `/usr/lib/x86_64-linux-gnu` and `/usr/lib64`. Debian 12 or later, Ubuntu 20.04 or later,
  Fedora, and RHEL 8 or later fit. Debian without a merged /usr, and Alpine (musl, not glibc), don't. On anything else, the check
  in section 2 tells.
- **L2L's eCash enforcer**, on the same machine:
  - the build L2L publishes for eCash: `bip300301-enforcer-latest` from releases.drivechain.info;
  - or one built from L2L's tag `ecash-mainnet-4` (aaea6cf, 13 November 2026).

  It needs:
  - its gRPC server (`--serve-grpc-addr`, 127.0.0.1:50051 by default), serving `BlockProducerService`. The enforcer serves that
    service when started with `--enable-mempool --enable-block-template-server`, or with `--enable-wallet`;
  - its block template server (`--serve-rpc-addr`, 127.0.0.1:8122 by default), with the pool mining from it. The votes SideSnark
    sets live in this enforcer, so they count only in blocks built from its templates. Known mode also reads those templates
    (section 4);
  - both kept on 127.0.0.1. Neither asks for a password, so anything that can reach the gRPC port can change the miner's votes.
  - best started without `--enable-wallet`. With it, the same password-free gRPC port also serves the enforcer's wallet. SideSnark
    reads block files from outside sources, so a fault there could reach that wallet. If the enforcer must keep its wallet,
    count the wallet as part of what SideSnark exposes.
- **For each sidechain:** its rules program, its data file, and at least two sources of its blocks. Each sidechain's folder in
  [chains/](../chains) says where to get them.
- **Disk:** little for FreeBank, whose state is a short fingerprint kept in the record. The record keeps the last 12,240 blocks, about
  7 MB at most, plus each bundle they name, stored once, up to about 100 KB each. Every header is kept in a file of its own, about
  7 MB a year. Thunder's state is its whole set of coins. SideSnark keeps a full copy for every block within 144 blocks of the tip.
  Each copy is at most the data file's `state_max_bytes`.

## 2. Install, and check the locked box

Take the release binary and check it with the `.sha256` file beside it (`sha256sum -c`; the release notes give the same hash), or
build it yourself:

```
cargo build --release --locked
sudo install -m 755 target/release/sidesnark /usr/local/bin/sidesnark
```

Then check that the box works on this machine. Run this as the user SideSnark will run as:

```
sidesnark box 5 64 /usr/bin/true < /dev/null; echo $?
```

`0` means the box works. If it doesn't work, it prints one line that starts with `sandbox:`, saying what's missing (Landlock, say,
or the crash-dump rule above), and it exits with 125. The box lets a program read the system's C libraries under `/usr/lib/x86_64-linux-gnu` and
`/usr/lib64` only, so on a distribution that keeps them elsewhere (without a merged /usr), this check fails for that reason alone.

SideSnark reads no environment variables of yours. `SIDESNARK=<path>` is read only by the tests, to pick the binary they run.

## 3. The settings file

SideSnark reads one JSON file, named on its command line, once at start. Its watchdog reads the same file.
- **A change takes effect only after a restart.** SideSnark notices a change while it runs and raises an ALARM.
- **Unknown keys are ignored**, so a misspelled optional key quietly keeps its default. Check the spelling.
- **True and false are JSON's `true` and `false`.** Anything else for `propose`, such as `"false"` as text, stops the start.
- **No passwords go in it.** It holds paths, hashes and addresses.

The file comes in two shapes:
- **One chain:** every key at the top level.
- **Several chains:** a `"chains"` list with one object per sidechain. One running SideSnark watches them all, with one enforcer, one
  mode and one watchdog. Each chain keeps its own folder, record and status file.

### Program-wide settings

These go at the top level only. With `"chains"`, putting one of them inside a chain stops the start. The exception is `dir`: inside
a chain, it names that chain's folder.

| Key | Type | Default | What it does |
|---|---|---|---|
| `enforcer` | text, `host:port` | required | The enforcer's gRPC address (its `--serve-grpc-addr`). No `http://`. |
| `dir` | text, a folder | required | SideSnark's own folder: the heartbeat, `alarms.log`, `status.json` and the program's records. With `"chains"`, each chain's folder is `<dir>/<slot>` unless the chain names its own. Create it before the first start. |
| `bundle_mode` | `"ack"` or `"known"` | `"ack"` | How it votes (section 4). |
| `template_addr` | text, `host:port` | required in known mode | The enforcer's block template server (its `--serve-rpc-addr`), the one the pool mines from. Ack mode doesn't use it. |
| `poll` | number, seconds | required | How often it looks at eCash's tip. A round runs at each new eCash block, and sooner when something is due again. |
| `retry_seconds` | number, seconds | `1` | The first wait before it asks the same source again for a block it didn't get. The wait doubles each time, up to 10 minutes, or an hour once that source's block has made the rules program run. Other sources are asked at once. |
| `cycle_seconds` | number, seconds | `watchdog_seconds` / 2 | How long a round may spend fetching and judging each chain's new blocks before it votes. What doesn't fit waits for the next round. `0` means the default. |
| `watchdog_seconds` | number, seconds | `120` | How long the heartbeat may stand still before the watchdog clears the votes. See section 5 for how to choose it. |
| `doubt_blocks` | whole number | `3` | With `doubt_seconds`: when to stop trusting a record carried over from an earlier run (below). |
| `doubt_seconds` | number, seconds | `600` | See `doubt_blocks`. |

**`doubt_blocks` and `doubt_seconds`.** After a restart, SideSnark carries on from its record. Sometimes the evidence the sources send
for a block on its tip doesn't fit that record. SideSnark gives up on the record when all of these hold:
- the evidence hasn't fitted for `doubt_seconds`;
- no evidence has fitted the record since the start;
- the sidechain has built at least `doubt_blocks` − 1 blocks on that block.

Then either every source is wrong or the record is, and SideSnark takes the record to be wrong. It raises an ALARM and re-runs the
chain from its genesis. One lying source can't cause this alone, because the sidechain must also have built blocks on that block.

### Settings for each chain

In the one-chain shape, these go at the top level. With `"chains"`, they go in each chain's object. Any of them except `slot` and
`format` can also go at the top level, as a default for every chain. A chain's own key replaces the default whole: objects such as
`rules` aren't merged.

| Key | Type | Default | What it does |
|---|---|---|---|
| `slot` | whole number | required | The sidechain's slot. It must match the data file. |
| `format` | text, a file | required | The sidechain's data file. |
| `format_sha256` | text, 64 hex digits | required | The data file's sha256, in lowercase. If it doesn't match, the start stops. |
| `sources` | list of text | required, at least one | Where to fetch blocks from: `http://host[:port]/path` or a local folder (section 8). |
| `source_timeout` | number, seconds | required | The longest wait to connect to a source, or for its next bytes. |
| `max_block` | whole number, bytes | required | The largest block file it reads. A bigger one isn't read. |
| `max_evidence` | whole number, bytes | required | The largest evidence file it reads. Thunder's kind fetches no evidence, but the key is still required. |
| `rules` | object | required | The rules program and its limits (below). |
| `proofs` | object | `{"mode": "re-run"}` | The proof slot (below). |
| `depth` | whole number, sidechain blocks | required | How many blocks must be built on a bundle's block before SideSnark backs the bundle. |
| `min_lead` | whole number, commitments | required | How far the checked branch must lead any branch SideSnark can't see. It is counted from every point where such a branch could have split off, up to the bundle's block. Below it, the chain pauses. Use 2 or more. |
| `max_unmatched` | whole number, commitments | required | Pause when this many of the latest commitments in a row match no checked block. Use 1 or more. |
| `propose` | `true` or `false` | required in ack mode | Ack mode: hand the bundle SideSnark judges valid to the enforcer, which proposes it, if eCash hasn't listed it yet. For FreeBank's kind only: it must be `false` for Thunder, or the start stops. Known mode always hands over, where it may: the key can be left out there, and if it is given it must still be `true` or `false`. |
| `propose_every` | whole number, eCash blocks | required | At most one hand-over per chain in this many eCash blocks. |
| `thunder_ack` | `true` or `false` | `false` | Thunder's kind only: turns Thunder support on. Without it, a Thunder chain won't start (section 6, "The alarms"). Other kinds ignore it. |
| `dir` | text, a folder | `<top-level dir>/<slot>` | With `"chains"` only: this chain's folder. Each chain needs its own folder, apart from the top-level one. |

**Choosing `depth`, `min_lead` and `max_unmatched`.**
- Higher values make SideSnark wait longer and pause sooner. Lower values make it vote sooner. A bundle's vote lasts thousands of
  eCash blocks, so waiting a few dozen more costs little.
- `min_lead` is also the price of an attack that publishes a valid hidden branch late. The attacker must win that many more
  commitments than the honest chain. Set it against the size of a typical bundle.
- Keep `min_lead` at 2 or more. A block that breaks the rules counts as zero, and one block per branch could be miscounted that way.
- Leave `max_unmatched` some room. A commitment that nobody publishes can turn up for ordinary reasons, for example after an eCash
  reorganisation.
- **A slot that held another sidechain before.** SideSnark can't tell that chain's old commitments from a hidden branch of this one,
  so it pauses for good. The data file's `start` fixes that. It gives the eCash height where this chain's blocks begin, and SideSnark
  ignores the slot's commitments below it: it never fetches them and never counts them. Take `start` from the chain's page or
  release notes. Don't lower `min_lead` to get past the pause. That turns the check off for the chain's whole life.
  - A `start` that is too low only counts more. One that is too late would hide commitments at the chain's beginning. SideSnark
    catches a `start` past the chain's first checked block: on a fresh run the chain's first blocks are never fetched, nothing
    after them can be checked, and it never votes (`waiting` shows `its parent isn't a checked block` for good). If a checked
    block lies below `start`, the chain pauses with an ALARM (section 9). It can't catch a `start` that is still at or below the
    chain's first block but after the chain's genesis went public: commitments someone made in that gap are ignored.
  - **For the chain's publisher:** set `start` no later than the first eCash block after both of these: the genesis was made
    public, and the slot's previous holder stopped committing. If unsure, set it lower. Publish a genesis only after the previous
    holder has stopped.

### `rules`

| Key | Type | Default | What it does |
|---|---|---|---|
| `program` | text, a file | required | The rules program. |
| `program_sha256` | text | required | Its sha256. It is checked at start and before every run. A different file stops SideSnark. |
| `sandbox` | text, a program | the built-in box | Another sandbox to run the rules program in. It is called as `<sandbox> <cpu seconds> <memory MB> <program>`. Leave it out on Linux x86_64. |
| `network` | text | required | The sidechain's network, passed to the rules program (`main` for FreeBank's mainnet). `main` or `mainnet` also tells SideSnark to use eCash mainnet's takeover limits when the enforcer doesn't report them. |
| `family` | text | required | eCash's address family, `main` or `test`, passed to the rules program. FreeBank's program needs it to read payout addresses. Thunder's program ignores it. |
| `args` | list of text | required | Extra switches for the rules program. Leave it empty on public networks, unless the chain's release notes say otherwise. |
| `cpu_seconds` | whole number above 0 | required | The CPU seconds one run may use. Set it above the chain's worst valid block (the chain's release notes give the worst valid block's check time). |
| `memory_mb` | whole number above 0 | required | The memory (address space) one run may use, in MB. |
| `last_height` | whole number | required | The last sidechain height this program may judge, from its release notes. Past it, the chain pauses until a newer program is pinned. |
| `second` | object | none | Thunder's kind only: `{"program", "program_sha256"}` and nothing else. This is the second program, which must agree with the rules program on every block's bundles. It runs in the same box, with the same limits. Without it, SideSnark follows Thunder but never votes for its bundles. |
| `save` | text, a folder | none | Writes each job sent to the rules program, and the program's answers, to `<folder>/<n>.job`. Use it only to reproduce a problem: it grows with every block. |

Proof verifiers run with the same sandbox and the same limits as the rules program.

### `proofs`

This object is optional. Leaving it out is the same as `"re-run"`.

| Key | Type | Default | What it does |
|---|---|---|---|
| `mode` | text | `"re-run"` | `"re-run"`: proofs are ignored. `"both"`: each proof is checked and compared with the re-run, and the re-run decides. `"proof first"`: see below. |
| `systems` | list | `[]` | The proof systems. Each one is `{"name", "verifier", "verifier_sha256", "pins", "role"}`. |
| `proof_first_ack` | list of text | `[]` | The `verifier_sha256` of each system you accept letting decide blocks in `"proof first"`. |
| `max_bytes` | whole number above 0 | `8388608` (8 MiB) | The largest proof it reads from a source. A bigger one counts as missing. |

Each system has:
- `name`: lowercase letters, digits and `-`, at most 32, each name used once. Proofs are fetched as
  `<eCash block hash>.<name>.proof`.
- `verifier` and `verifier_sha256`: the verifier program and its sha256.
- `pins`: what the verifier must say is built into it (its PINS line: the proof system and its version, the program image, the rules
  version). It is checked at start, and a difference stops the start.
- `role`: `"compare"` (the default) or `"decide"`.

A few rules:
- `"both"` and `"proof first"` need at least one system.
- `"proof first"` works only for chains whose header names the bundle (FreeBank's kind). Thunder's kind uses `"both"`.
- `"proof first"` also needs a system with role `"decide"` whose verifier:
  - is on the reviewed list built into SideSnark;
  - is listed in `proof_first_ack`.

  That list is empty in this release, so `"proof first"` is refused at start.
- Each chain's proof record is `<chain folder>/proofs.json`. It keeps counts for each verifier pin: matches, mismatches, and missing,
  refused and failed proofs.
- In `"proof first"`, a mismatch stops the vote and marks that pin as dropped. A dropped pin never decides again, until a new verifier
  is pinned or the mark is taken out of `proofs.json` by hand.
- A `proofs.json` that can't be read stops the start.

### Several chains: the rules

- The top-level `dir` is required. Each chain's folder defaults to `<dir>/<slot>`.
- `slot` and `format` go in each chain, never at the top.
- These stop the start:
  - a slot named twice;
  - a chain folder that is the top-level folder or another chain's folder;
  - an empty `chains` list;
  - a chain that isn't an object.
- Each chain's data file must name the same slot as its settings. If any doesn't, or can't be read, SideSnark and its watchdog stop
  without touching any votes.
- A chain's trouble stays its own:
  - a chain whose rules program, sources or data fail pauses and abstains, and the others vote on;
  - a chain that can't go on (its record can't be written, say) halts, and abstains until a restart;
  - a problem that needs you, such as a pin that doesn't match, stops the whole program, and the message names the chain.

### A full example

This example runs ack mode with FreeBank and Thunder. It would sit in `/etc/sidesnark/settings.json`:

```json
{
  "enforcer": "127.0.0.1:50051",
  "dir": "/var/lib/sidesnark",
  "bundle_mode": "ack",
  "poll": 2,
  "cycle_seconds": 60,
  "watchdog_seconds": 450,

  "source_timeout": 10,
  "max_evidence": 67108864,
  "depth": 6,
  "min_lead": 6,
  "max_unmatched": 6,
  "propose": false,
  "propose_every": 6,

  "chains": [
    {
      "slot": 130,
      "format": "/opt/sidesnark/chains/freebank/freebank.json",
      "format_sha256": "<sha256 of freebank.json>",
      "sources": ["http://feed-a.example.org/freebank", "http://feed-b.example.net/freebank"],
      "max_block": 8388608,
      "propose": true,
      "rules": {
        "program": "/opt/sidesnark/chains/freebank/fbrules",
        "program_sha256": "<sha256 of fbrules, from FreeBank's release>",
        "network": "main",
        "family": "main",
        "args": [],
        "cpu_seconds": 60,
        "memory_mb": 1500,
        "last_height": 100000
      },
      "proofs": {"mode": "re-run"}
    },
    {
      "slot": 9,
      "format": "/opt/sidesnark/chains/thunder/thunder.json",
      "format_sha256": "<sha256 of thunder.json>",
      "sources": ["http://feed-a.example.org/thunder", "http://feed-c.example.com/thunder"],
      "max_block": 33554432,
      "thunder_ack": true,
      "rules": {
        "program": "/opt/sidesnark/chains/thunder/thunderrules",
        "program_sha256": "<sha256 of thunderrules>",
        "network": "main",
        "family": "main",
        "args": [],
        "cpu_seconds": 60,
        "memory_mb": 1000,
        "last_height": 100000,
        "second": {
          "program": "/opt/sidesnark/chains/thunder/second",
          "program_sha256": "<sha256 of second>"
        }
      }
    }
  ]
}
```

What to change:
- **The hashes:** each `*_sha256` is the file's sha256. Check it against the release with `sha256sum`.
- **`last_height`:** take it from each program's release notes. The example's value is only a stand-in.
- **The slots:** take them from each chain's data file. They must match.
- **The sources:** use real feeds, at least two per chain, run by different people (section 8).
- **The numbers:** `depth`, `min_lead`, `max_unmatched`, the size limits and the CPU limits above are examples. Check each chain's
  README.

Notes on the example:
- The top-level `source_timeout`, `max_evidence`, `depth`, `min_lead`, `max_unmatched`, `propose` and `propose_every` are defaults for
  both chains. FreeBank overrides `propose`, since only FreeBank's kind may propose. Thunder keeps `false`.
- `watchdog_seconds` is 450 because of the rule in section 5: 60 + 4 × 60 + 125 = 425, rounded up.
- Thunder's chain sets `"thunder_ack": true`. Without it, that chain won't start.
- The chains' folders are `/var/lib/sidesnark/130` and `/var/lib/sidesnark/9`.

**For known mode**, set `"bundle_mode": "known"` and add `"template_addr": "127.0.0.1:8122"`. Read section 4 first: in known mode
this pool backs Thunder's bundles by ID, as ack mode does, and only with a second opinion that agrees.

## 4. Ack mode and known mode

The enforcer has one bundle policy for all sidechains, plus acks for single bundles by ID:
- `NONE`: abstain for every sidechain, except for bundles acked by ID;
- `KNOWN`, the enforcer's default: back the first pending bundle the enforcer holds the transaction for;
- `ALL`: back each sidechain's first pending bundle, whoever proposed it.

The policy has no slot, so both modes also affect sidechains that SideSnark doesn't watch.

### Ack mode (the default)

- At start, SideSnark sets the policy to `NONE` and clears the old acks for its slots. It says what the policy was before.
- Each round, for each chain, it acks the bundle it judges valid, by ID, once eCash lists that bundle. It removes any other ack for its
  slots, including acks set by hand. To hold a chain or overrule SideSnark on one bundle, use the override file (section 11).
- With `propose` (FreeBank's kind only), it hands that bundle to the enforcer if eCash hasn't listed it yet, and the enforcer
  proposes it. That happens at most once per `propose_every` blocks, and never again once eCash lists the bundle.
- Thunder's own nodes propose Thunder's bundles. SideSnark only acks them.
- If something else changes the policy or its acks, SideSnark puts them back and raises an ALARM.
- Each ack it sets is logged (`voted for bundle ...`), and so is each of its own that it takes off, with the reason (`took its vote
  off bundle ...: it no longer backs it`, or `eCash no longer lists it` once the bundle is paid, failed or gone).
- **The catch:** `NONE` stops the enforcer's automatic votes for every sidechain, not only the ones SideSnark watches.
  - To back another sidechain, ack its bundles by ID. SideSnark leaves acks for other slots alone.
  - `NONE` also stays after SideSnark stops (section 10).

### Known mode

Known mode is for pools that keep the enforcer on its default, `KNOWN`.

- **What it needs:** `"bundle_mode": "known"`, and `template_addr` set to the enforcer's block template server. That must be the
  server the pool mines from:
  - `KNOWN` steers only blocks built from this enforcer's templates;
  - SideSnark reads those templates to see what the pool's next block would back;
  - SideSnark can't see which server the pool's miners really use, so making sure is up to you.
- **Keep the template cache off, or short.** The enforcer's `--gbt-cache-lifetime-s` makes templates lag behind changes, which keeps
  known mode down for longer.
- **How it backs:** it hands the enforcer only the bundles it judges valid, and `KNOWN` backs them. Each round, it reads a template
  and checks that for each watched slot the next block backs or proposes no bundle but that one.
- **A bundle someone else listed first.** `KNOWN` backs only bundles this enforcer stores, and SideSnark never hands over a bundle
  eCash has already listed. So when another pool lists a valid bundle first, known mode acks it by ID, as ack mode does:
  - only while that bundle is the one it judges valid now, pending, and not backed by the template;
  - it writes the ack into its record first, so a restart never takes it for a stranger's, and removes it in the round the bundle
    stops being the one it judges valid;
  - it does the same for a bundle it handed over that `KNOWN` hasn't backed after 6 rounds;
  - after 12 rounds of a valid bundle pending and not backed, it logs an ALARM: the enforcer isn't keeping its acks or hand-overs.
- **SideSnark must be the only one that gives this enforcer bundles for watched slots.** `KNOWN` backs any bundle the enforcer
  holds. A sidechain node connected to the same enforcer can hand it one between SideSnark's rounds, and the next block would back
  it before SideSnark sees it. So connect no sidechain node for a watched slot to this enforcer, and keep its gRPC port reachable by
  SideSnark alone.
- **It hands over bundles for FreeBank's kind only,** that is, only for chains whose header names the bundle.
  - Thunder's own nodes list its bundles, so for Thunder known mode backs by ID, as above, and guards against strangers' bundles.
  - As in ack mode, it backs a Thunder bundle only when the second opinion agrees with the rules program. Without one, it backs none.
- **Down.** On any doubt, SideSnark goes *down*:
  - it records why in its record;
  - it sets the policy to `NONE`;
  - it acks valid bundles by ID, as ack mode does, for every chain it watches.

  It goes down when:
  - any chain's vote pauses for doubt: a reason that starts with `paused:`, a chain that halted, a sidechain that switched branch, or
    the enforcer's eCash tip going back;
  - the template doesn't read;
  - the template backs or proposes, for a watched slot, a bundle SideSnark doesn't judge valid (a template cache may show an ack it
    has just removed for up to 20 rounds, while eCash's tip stays the same);
  - someone else adds an explicit ack for a watched slot;
  - someone changes the policy;
  - the watchdog clears the votes, for example because the enforcer didn't answer for longer than `watchdog_seconds`.

  After a down while running, it comes back by itself, the way a start does (below), once 6 eCash blocks in a row have passed with
  no chain in doubt. A chain in doubt starts the count again. It comes back this way at most 3 times within 144 eCash blocks (about
  a day); the next down lasts until SideSnark is restarted. Two kinds of down always last until a restart, because someone else changed
  the enforcer's votes and SideSnark can't tell what else they changed:
  - someone else set the policy, or added an explicit ack for a watched slot, while it was up;
  - either happened while it was down and waiting to come back.

  The watchdog's `NONE` is not someone else's: SideSnark comes back from it by itself.
- **Every start begins down.** The first round that finds everything clean puts `KNOWN` back. Clean means:
  - no chain is in doubt;
  - no stranger's bundle is pending or proposed;
  - the template shows exactly what SideSnark set while down: `NONE`, and its own ack, if it has one.

  A template that shows something else usually means one of two things: `template_addr` isn't the enforcer the pool mines from, or a
  cache is lagging.
- **Strangers' bundles.** Sometimes the enforcer backs or proposes a bundle for a watched slot that SideSnark didn't judge valid. That
  bundle goes on the `bad` list in known mode's record. While any bundle on the list is pending or proposed on eCash, `KNOWN` stays
  off, because the enforcer can't drop a stored bundle. A bundle leaves the list once eCash pays it, or once it fails.
- **Seeing it:** status.json's `known` shows `state` (`up` or `down`), `why` it went down, and `until` (what keeps it down). While it
  is down, the log has one line per round: `known mode: down (<why>); KNOWN stays off: <until>`.
- **To bring `KNOWN` back:** usually nothing: it comes back by itself once clean, and `until` says when it will try. If `until` says
  `only at a restart`, find what changed the enforcer's votes (or why it kept going down), fix it, then restart SideSnark.

### The takeover guard

In both modes, SideSnark guards the slots it watches. If a proposal to take over one of those slots passed, it would hand that slot's
escrow and pending bundles to a new sidechain. SideSnark raises an ALARM for each such proposal, and never lets the enforcer's own
setting back one:
- **Under `ALL`:** if the enforcer acks every proposal (`ALL`), SideSnark sets `NEW_SLOTS` while such a takeover is pending. It acks
  takeovers of other slots by name, as `ALL` would. It puts `ALL` back once the takeover is gone.
- **Its record:** it writes what it changed to `<dir>/guard` first, so that a restart can undo it. While that file exists, the
  enforcer stays at `NEW_SLOTS`. If SideSnark stops for good, set the setting you want by hand (section 10).
- **Your own acks:** an ack you give a takeover by hand is yours. SideSnark leaves it alone, and flags it.
- **A takeover that went through:** each chain's folder keeps the sidechain that held its slot when SideSnark first saw it
  (`<dir>/holder`: its description hash and activation height). If another sidechain holds the slot later, in this run or after a
  restart, that chain halts and abstains until a restart. To go on with the new sidechain, pin a data file and rules program for it,
  remove `<dir>/holder`, and restart.

## 5. The watchdog, and running both under systemd

The enforcer keeps the votes that SideSnark sets. A SideSnark that hangs or dies would keep voting for its last choice. The watchdog
is a separate process that prevents this:

```
sidesnark watchdog /etc/sidesnark/settings.json
```

- **The heartbeat:** it checks `<dir>/heartbeat` every second, timing it by its own clock. SideSnark rewrites the file at every poll,
  and after each chain's judging.
- **Clearing the votes:** once the heartbeat has stood still for `watchdog_seconds`, it sets the policy to `NONE` and removes the acks
  for every watched slot. It keeps doing that for as long as the heartbeat stands still. In known mode, it writes known mode's record
  first, so that a restarted SideSnark starts down.
- **The takeover guard:** if the enforcer acks every proposal (`ALL`), the watchdog sets `NEW_SLOTS` and writes the guard's record.
  Then no takeover of a watched slot is acked while nobody guards it.
- **It reads the settings only at start.** Restart it when you change the chain list, `dir`, `enforcer`, `bundle_mode` or
  `watchdog_seconds`.
- **It puts `NONE` back every second while SideSnark is silent.** Stop it before you set the enforcer's policy by hand.

**Choosing `watchdog_seconds`.** The slowest part of a round is judging a hard block. That can take up to about `cycle_seconds` + 4
× `cpu_seconds` + 125 seconds, using the largest `cpu_seconds` of any chain.
- If `watchdog_seconds` is shorter than that, a slow block can make the watchdog clear the votes while SideSnark is only busy. In
  known mode, that also takes known mode down until it comes back by itself, 6 clean eCash blocks later.
- SideSnark prints a line at start when this can happen:
  `careful: a slow block can take this checker N s, and the watchdog waits only M s`.
- A longer wait leaves a dead SideSnark's votes in place for longer. They count only in blocks found in that time.
- With several chains, each chain's judging beats when it ends, so the rule is for one chain, not their sum. After a failed round
  that holds for three rounds; if rounds keep failing after the judging, the beats stop and the watchdog clears the votes.

**Stopping.** SIGTERM, SIGINT or SIGHUP stops SideSnark. SIGHUP doesn't reload anything: it stops SideSnark too. On a stop, SideSnark:
- ends any rules program that is running;
- clears the votes for every watched slot, trying the enforcer for up to half a minute;
- clears them once more after a call's time, if an earlier call's result was unsure;
- exits.

Allow it three minutes for this (`TimeoutStopSec=180`).

**Exit codes:**

| Code | Means |
|---|---|
| 0 | Stopped by a signal. The votes are cleared. |
| 3 | `STOPPED`: something needs you (the settings, a pin, a data file, a proof record). The last line says what. SideSnark waits for the enforcer for as long as it takes to clear the votes. If it can't tell which slots are its own (the settings or a data file don't read), it touches no votes, and says so. |
| 1 | `CRASHED`: an unexpected failure. The votes are cleared if the enforcer answers within half a minute; if not, the watchdog clears them. |
| 2 | Wrong command line. |

**systemd.** Two units, kept separate: stopping SideSnark mustn't stop the watchdog. Comments in unit files must be on lines of their
own.

`/etc/systemd/system/sidesnark.service`:

```ini
[Unit]
Description=SideSnark: checks sidechain withdrawals and sets this miner's votes
Wants=network-online.target
After=network-online.target
# Add your enforcer's unit here too. SideSnark waits for the enforcer anyway.

[Service]
User=sidesnark
Group=sidesnark
# Creates /var/lib/sidesnark, owned by the user above. Use it as "dir".
StateDirectory=sidesnark
ExecStart=/usr/local/bin/sidesnark run /etc/sidesnark/settings.json
# A stop clears the votes first, and may wait for the enforcer.
TimeoutStopSec=180
# The stop signal goes to SideSnark, which ends its own rules program.
KillMode=mixed
# Exit code 3 means a person must look: don't restart it then.
Restart=on-failure
RestartSec=30
RestartPreventExitStatus=3
# Keeps a crashing rules program's memory away from a crash handler.
LimitCORE=1

[Install]
WantedBy=multi-user.target
```

`/etc/systemd/system/sidesnark-watchdog.service`:

```ini
[Unit]
Description=SideSnark watchdog: clears this miner's votes if SideSnark stops responding
Wants=network-online.target
After=network-online.target

[Service]
User=sidesnark
Group=sidesnark
StateDirectory=sidesnark
ExecStart=/usr/local/bin/sidesnark watchdog /etc/sidesnark/settings.json
# The watchdog stops at once. The setting matches the checker's and costs nothing.
TimeoutStopSec=180
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

Then:

```
sudo useradd --system --no-create-home sidesnark
sudo systemctl daemon-reload
sudo systemctl enable --now sidesnark-watchdog sidesnark
journalctl -u sidesnark -f
```

The settings file and every pinned file must be readable by the `sidesnark` user. Extra systemd sandboxing in the units is fine, as
long as the box still works under it: run the check in section 2 under the same settings. In particular, a `SystemCallFilter=` must
allow the Landlock and seccomp system calls.

## 6. What to watch

### The log

SideSnark writes to standard output, which goes to the journal under systemd. Each line looks like
`<time> eCash <height> <kind>: <text>`. The time is UTC, with no date. When SideSnark watches several chains, `slot N: ` comes before
the text. The kinds are:
- `info`: something it did;
- `ok`: a block it checked;
- `vote`: what it backs and why, written whenever that changes;
- `ALARM`: something you should know about. ALARM lines are also added to `<dir>/alarms.log`.

Start and stop lines have no prefix. Most of the watchdog's lines start with the time and `ALARM:`.

### status.json

SideSnark writes `status.json` at the end of each round. In the one-chain shape, it is `<dir>/status.json`. With several chains:
- each chain's folder has its own `status.json`, with every field below;
- `<dir>/status.json` sums them up (further down).

| Field | What it shows |
|---|---|
| `l1`, `l1_height` | The eCash tip the round decided on, and its height. |
| `height`, `root` | The height of the checked sidechain tip, and its state fingerprint. |
| `backing` | The bundle ID it backs, or `null`. |
| `voting` | `true` when that bundle is listed on eCash and the enforcer is set to back it. While known mode is up, the template must show it backed too. |
| `why` | One line: why it backs what it backs, or why not (section 9). |
| `override` | What your override does to this chain now (section 11), or `null`. |
| `ran`, `blocks`, `bad` | Rules-program runs since the start; checked blocks it holds; blocks judged to break the rules. |
| `waiting` | For each eCash block whose sidechain block isn't checked yet: why not (for example `nobody published the block`). |
| `unnamed` | Bundles eCash lists for the slot that no block of the checked chain names (filled only when the checked chain is up to date). They get no vote (section 6, "The alarms"). |
| `takeovers` | Pending takeovers of watched slots: `hash`, `acks`, `needs`, `blocks_left`, `backed_by_hand`. `null` if the guard's call failed. |
| `guard` | `watching`, `holding NEW_SLOTS`, or `failed: <why>`. |
| `known` | `null` in ack mode. In known mode: `state`, `why`, `until`, what the template `backs` and `proposes` for the slot, and the `bad` list. |
| `proofs` | The proof slot: `mode`, each system's role and counts, the blocks taken on proofs, and how far the background re-run is behind. |
| `seconds` | How long the round took. |

With several chains, `<dir>/status.json` has:
- `slots` and `mode`;
- `l1` and `l1_height`;
- `voting`: `true` if any chain's vote is set;
- `takeovers` and `guard`;
- `known`, with what the template shows for each slot;
- `chains`: each chain's fields as above, without `takeovers`, `guard` and `known`, plus `halted` (why that chain halted, or `null`);
- `seconds`.

### What to alert on

- The service isn't running, has exited with code 3, or keeps crashing.
- `<dir>/heartbeat` hasn't changed for `watchdog_seconds` (the watchdog acts then), or `l1_height` has fallen behind eCash.
- `why` has started with `paused:`, or `halted` has been set, for longer than you expect.
- `known.state` is `down`.
- `guard` is `holding NEW_SLOTS` or `failed: ...`, or `takeovers` isn't empty.
- There is a new line in `alarms.log`.

### The alarms

Messages are quoted by their first words.

| Alarm | What it means | What to do |
|---|---|---|
| `someone changed the enforcer's voting policy to ...: put back` | Something else set the bundle policy (ack mode). | Find what did. Two tools mustn't share these settings. |
| `someone added a vote for ...: removed` / `someone removed the vote for ...: put back` | Something else changed the acks for a watched slot. In known mode, an added one also takes known mode down. | The same. |
| `the operator's override: ...` | Your override file (section 11) now changes this chain's vote, or changed what it does. An `info` line says when it is gone. | Nothing, if it is yours. If it isn't, find out who can write SideSnark's folder. |
| `the operator's override: the override file can't be used (...): every chain abstains until it is fixed or removed` | The file is refused whole: the reason is in brackets. | Fix the file, or remove it. |
| `the operator's override names slot N, which this checker doesn't watch: ignored` | An entry for a slot not in the settings. | Fix the slot number. |
| `the enforcer didn't answer: ...` | The enforcer is down or restarting. SideSnark tries again at every poll. It writes no heartbeat meanwhile, so after `watchdog_seconds` the watchdog may clear the votes when the enforcer answers again. | Check the enforcer. In known mode, it comes back by itself 6 clean eCash blocks after the watchdog's `NONE`. |
| `someone is paying to extend the sidechain with a block that breaks its rules: ...` | A committed block that the rules program judged invalid. SideSnark ignores it. Blocks built on it count as unmatched, so a run of them pauses the vote. | Tell the sidechain's developers if it keeps happening. |
| `the sidechain switched to another branch, at height ...` | A sidechain reorganisation. Ack mode votes on. Known mode goes down. | Usually nothing. |
| `the bundle changed from ... to ...: vote moved` | The checked chain now names another bundle, usually after a reorganisation. | Watch for repeats. |
| `eCash lists bundle ... for slot N, which no block of the checked chain names: it gets no vote from this checker` | A bundle in the slot that the chain never asked for: someone else's, or one a sidechain reorganisation left behind. Said once per bundle, and only when the checked chain is up to date. SideSnark never votes for it; while it backs the chain's own bundle, that vote counts against this one. It fails on age unless others back it. | Check the chain's page for a reorganisation. If there was none, tell the chain's publisher: someone is listing bundles the chain didn't make. |
| `the last ... commitments match no checked block` | A pause (section 9). | See section 9. |
| `the enforcer's eCash tip went back to an older block` | A pause (section 9). | See section 9. |
| `its record can't be trusted (...): starting again from the empty ledger` | The chain's record is damaged, was made with another program (expected after a new pin), or doesn't match eCash. The chain is re-run from genesis. | Nothing, unless it keeps happening. |
| `the evidence doesn't fit its own record: starting again from the empty ledger` | See `doubt_blocks` in section 3. | Nothing, unless it keeps happening. |
| `... Voting stops until someone looks` | Thunder: the rules program and the second program disagree about a block's bundles. That chain halts. | Report it (see [SECURITY.md](../SECURITY.md)). Don't work around it. |
| `settings: slot N: Thunder support is off unless you turn it on, because it hasn't yet been checked against a recording from Thunder's own node across a reorg. To run it anyway, set "thunder_ack": true on this chain` (at start) | A Thunder chain without `"thunder_ack": true`. SideSnark stops at start, clears the votes and exits with 3. | Read [chains/thunder](../chains/thunder). To run Thunder anyway, set `"thunder_ack": true` on that chain, then start again. |
| `notice: Thunder support hasn't yet been checked against a recording from Thunder's own node across a reorg. It runs here only because this chain sets "thunder_ack"` (at start) | Said at every start of a Thunder chain that sets `"thunder_ack": true`. | Nothing. |
| `can't go on: ... This chain abstains until a restart; the others go on` | A local problem with that chain's folder (disk full, permissions). | Fix it, then restart. |
| `the settings file changed while the checker runs` | The change takes effect only after a restart. | Restart SideSnark, and the watchdog too if section 5 says so. |
| `a takeover of slot ... is proposed, where a sidechain is active` | Someone proposes to replace a sidechain SideSnark watches. SideSnark won't let the enforcer ack it. | Don't ack it. Tell the sidechain's community. |
| `the enforcer acked every proposal, takeovers too (ALL): set to NEW_SLOTS ...` / `the enforcer acks every proposal again (ALL) ...: put back to NEW_SLOTS` | The takeover guard is holding `NEW_SLOTS` (section 4). | Leave it. Setting `ALL` by hand while the takeover is pending gets undone. |
| `it can't tell whether a takeover of ... is pending, and the enforcer acks every proposal (ALL): set to NEW_SLOTS ...` | The guard couldn't read the proposals, so it holds `NEW_SLOTS` until it can. | Check the enforcer. |
| `the pool backed the takeover ... by hand: left alone` | There is an explicit ack for that takeover. | If it isn't yours, remove it. |
| `the sidechain in slot ... changed: a takeover went through` / `the sidechain in slot ... is not the one this chain's folder was made for` | A new sidechain holds the slot, and has inherited its escrow and pending bundles. That chain halts. | Find out what happened. Your data file describes the old sidechain (section 4, the takeover guard). |
| `the takeover guard's call to the enforcer failed: ...` / `its takeover guard record can't be read` | The guard couldn't act. It tries again at every poll. | Check the enforcer, and the folder's permissions. |
| `no sign of the checker: cleared ... votes` (watchdog) | SideSnark was silent for `watchdog_seconds`. | Look at SideSnark's log, and restart it. |
| `no sign of the checker, and the enforcer acks every proposal (ALL): ... Set to NEW_SLOTS` (watchdog) | The same, and the watchdog took over the takeover guard. | A restarted SideSnark puts `ALL` back once no takeover is pending. |
| `known mode: ... The enforcer's bundle policy is NONE: ...` | Known mode went down (section 4). The alarm ends by saying how it comes back: `by itself after 6 clean eCash blocks`, or `only after a restart`. | If it comes back by itself, nothing, unless it keeps happening. Otherwise fix what `until` names, then restart. |
| `known mode: someone ... while it was down: KNOWN comes back only at a restart, once clean` | Someone else changed the enforcer's votes while known mode waited to come back. Ack mode undid it. | Find what did. Two tools mustn't share these settings. Then restart. |
| `known mode: the enforcer's template shows ... where this checker set ...` | The template doesn't show what SideSnark set. | Check that `template_addr` is the server the pool mines from, and that its cache is off or short. |
| `known mode: can't look at the enforcer's template` / `the enforcer's template doesn't read` | The template server is down, or the address is wrong. | Check `template_addr` and the enforcer's flags. |
| `the enforcer's next block still doesn't back bundle ..., which this checker judges valid, after N looks` | Known mode acked a valid bundle by ID, or handed it over, and the enforcer's template still doesn't back it. | Check that `template_addr` is the server the pool mines from, and the enforcer's logs. |
| `known mode: the enforcer stores bundle ... which this checker didn't hand over` | A stranger's bundle. `KNOWN` stays off while it is pending or proposed. | Nothing: it clears once eCash settles that bundle. |
| `handing bundle ... to the enforcer failed: ...` | A hand-over didn't go through. It tries again after `propose_every` blocks. | Check the enforcer if it keeps happening. |
| `proof system ... refused the proof from source ...` | A bad proof from that source. The block is judged by the re-run. This is said at most once a day per system; every one is counted. | Tell the source's operator. |
| `... It never decides again: pin a new verifier, or take the mark out of proofs.json by hand` | `"proof first"`: a proof disagreed with the re-run. Voting stops for that chain. | Report it. |
| `... The re-run decides, so voting goes on` | `"both"`: a proof disagreed with the re-run. It is counted. | Report it if it repeats. |

### The files

In `dir`, SideSnark's own folder:

| File | What it is |
|---|---|
| `heartbeat` | The time of the last beat. The watchdog reads it. |
| `status.json` | See above. |
| `alarms.log` | SideSnark's ALARM lines, added at the end. The watchdog's lines go to its own log, apart from its one about the takeover guard. |
| `guard` | The takeover guard's record. It exists only while the guard holds `NEW_SLOTS`, and holds the pool's own proposal setting (`pool`) and the takeovers it acked by name (`added`). |
| `known` | Known mode's record: why it is down (`down`), strangers' bundles (`bad`), the bundles it handed over (`handed`), and its own acks by ID while up (`acked`). |
| `override.json` | Not written by SideSnark: your own say over its votes (section 11). |
| `poke` | Not written by SideSnark. Create it (`touch <dir>/poke`) to make SideSnark try every source again now. SideSnark deletes it. |

In each chain's folder (the same folder, in the one-chain shape):

| File | What it is |
|---|---|
| `state` | The chain's record: the checked blocks of the last 12,240 and their state fingerprints, each bundle once, tied to the pinned programs. It is written only when it changes. Its first line is the sha256 of the rest. A damaged record, or one made with another program, is dropped with an ALARM, and the chain is re-run from genesis. |
| `headers` | Every header below the record's blocks, oldest first, added to as the chain grows. The rules program may ask for any of them. If it doesn't fit the record, the record is dropped with an ALARM, as a damaged one is. |
| `ecash_top` | The highest eCash block this chain has seen. It outlives a dropped record, so an enforcer restored to an older chain is still caught. |
| `holder` | The sidechain that held this chain's slot when SideSnark first saw it. It outlives a dropped record too. |
| `states/` | Thunder only: the full state after each recent block, named by its digest. |
| `status.json` | This chain's status (several chains). |
| `proofs.json` | The proof record, when proofs are on. |
| `crash.job`, `crash2.job`, `crash-<name>.job` | The last job that the rules program, the second program, or a verifier died on without answering, with its questions and answers. Use it to reproduce the problem. |

Don't edit these files by hand, except where this guide says to.

## 7. Upgrades

- **Everything is pinned.** Rules programs, second programs, verifiers and data files are all pinned by sha256. SideSnark checks a
  program's pin at start and before every run.
  - Never replace a pinned file in place while SideSnark runs: SideSnark stops, and clears the votes, as soon as it sees a different
    file.
  - Install each new version beside the old one, under a new name.
- **`last_height`.** Each rules program is good up to its `last_height`. Past it, that chain pauses with
  `the pinned program is only good to height N: pin a newer one`. Upgrade before then: the sidechain's releases say when.
- **A new pin re-runs the chain.** A chain's record is tied to the programs it was made with. When you pin a new rules program, or a
  new second program, SideSnark drops the old record at start. It says so in an ALARM (`its record can't be trusted (made for another
  program)`), and re-runs the chain from genesis. A sidechain release that changes how it lays out its state says "SideSnark rebuild"
  in its notes. Pinning its new program is all that takes.
- **`--rebuild`.** `sidesnark run <settings> --rebuild` ignores every chain's record and re-runs every chain from genesis, without the
  alarm.
  - Use it when you've been told a record is wrong.
  - It covers every chain in the file, and a long chain takes a while to re-run, Thunder's especially.
  - To redo one chain only, stop SideSnark and move that chain's `state` file away. A missing record means a fresh start.
  - Under systemd, stop the unit and run SideSnark once by hand with `--rebuild`, as the `sidesnark` user. Stop it with Ctrl-C once
    each chain has caught up (its `status.json` shows the sidechain's height). That clears the votes. Then start the unit again.

To upgrade a sidechain's program:
1. Read the release notes: the new file's sha256, its `last_height`, and whether the data file changes.
2. Put the new files beside the old ones, and check each sha256 yourself.
3. Edit the settings: `program`, `program_sha256` and `last_height`, and `format` and `format_sha256` if the data file changed.
4. Restart SideSnark: `sudo systemctl restart sidesnark`.
   - The stop clears the votes.
   - The start checks the pins, and re-runs the chain if its program changed.
   - That chain abstains until it has caught up, and the others vote on.
   - In known mode, `KNOWN` comes back once every chain is clean again.
5. Restart the watchdog only if you changed the chain list, `dir`, `enforcer`, `bundle_mode` or `watchdog_seconds`.

**To upgrade SideSnark itself:** install the new binary, check its sha256, and restart both units. Replacing the binary while
SideSnark runs is safe, because it starts its box from its own running image. Its release notes say if anything else changes.

## 8. Sources

**What a source serves.** Files named after the eCash block that carries the sidechain block's commitment:
- `<eCash block hash>.blk`: the sidechain block. Its header must match the commitment exactly, or it is refused.
- `<eCash block hash>.evd`, for FreeBank's kind: the evidence. That is the parts of the state the block reads, with proofs against the
  parent's fingerprint. Thunder's kind needs no evidence, because SideSnark keeps Thunder's state itself.
- `<eCash block hash>.<name>.proof`: a proof, for each proof system in use. These are optional.

Each sidechain's feed build writes these files, and anyone can serve the folder. The chain's README says where the feed build comes
from.

**Two kinds of entry in `sources`:**
- `http://host[:port]/path`. Files are fetched as `<path>/<file>`. A big file arriving over a slow link is resumed over several rounds
  with byte ranges, where the server supports them.
- A local folder. Only plain files are read from it: a pipe, device or socket with a block's name is skipped, as a missing block is.
  Keep it on a local disk: a hung network mount can stall a read, and with it the heartbeat.

SideSnark speaks plain HTTP only. That is safe, because it checks every byte against eCash's commitments and its own state.
- An `https://` entry stops the start: SideSnark has no TLS. So does an entry with a user name (`user@host`), any other `scheme://`,
  and an empty one.

**Use at least two sources, run by different people.**
- SideSnark needs just one honest source that has the block.
- A source can't make SideSnark back a wrong bundle. A block that doesn't match its commitment is refused, and so is evidence that
  doesn't match the parent's fingerprint.
- What a bad or missing source can do is cause delay. When no source serves a block, that chain pauses.

**How it asks.**
- Each source gets a share of each round's time.
- A source that didn't deliver a block is asked again after `retry_seconds`, then after twice as long each time. The wait goes up to
  10 minutes, or an hour if that source's block made the rules program run.
- Another source is tried at once.
- `touch <dir>/poke` makes SideSnark try every source again now.

**Your own feed.** A pool that runs the sidechain's node can run its feed build too, and list the feed's folder as a source. It
doesn't have to: sources run by other people are there so that it needn't.

## 9. When it pauses

Start with three things: `why` in the chain's `status.json`, the `waiting` list, and `alarms.log`.

A listed bundle that the chain never names doesn't pause anything: SideSnark gives it no vote and says so once (`eCash lists
bundle ...`, section 6). `unnamed` in `status.json` lists them.

| `why` | What it means | What to do |
|---|---|---|
| `no bundle is due`, `no block names the bundle yet`, `the bundle isn't buried deep enough yet`, `eCash already settled this bundle` | Normal: there is nothing to back yet. | Nothing. |
| `paused: the last N commitments match no checked block` | SideSnark can't check the newest commitments. Either no source has those blocks, or someone is winning commitments for blocks that nobody publishes. | Look at `waiting`. If each entry says `nobody published the block`, check your sources, add another, and `touch <dir>/poke`. If the sidechain's own nodes don't have those blocks either, it's someone's hidden branch: wait. |
| `paused: a hidden branch could be within N of this chain` (or `N longer than this chain`) | Too many unmatched commitments since the bundle's block for your `min_lead`. | The same checks. It clears as the checked chain grows. If it never clears and the slot held another sidechain before, the data file needs a `start` (section 3, "Choosing"). |
| `paused: the data file's start (S) is too late: this chain's block N is committed in eCash block H ...` | A block SideSnark has checked lies below the data file's `start`, so commitments it should count are left out. | Check `start` against the chain's release. Pin a corrected data file, and restart. |
| `the enforcer's eCash tip went back to an older block (...): waiting for it to move on` | The enforcer went back: a restart, a reindex or a reorganisation. | Wait. Check the enforcer. |
| `the pinned program is only good to height N: pin a newer one` | The rules program's `last_height` has been reached. | Upgrade (section 7). |
| `the rules program gave a broken answer (...)`, `the rules program's bundle is not the one the sidechain's blocks name` | The pinned program misbehaved. The chain abstains until a restart. | Check that the pin is the released file. Report it to the sidechain's project, and to us. |
| `no second opinion is set for this chain ...` | Thunder without `rules.second`. | Add the second program. |
| `Thunder's bundle waits for eCash to list it ...` | Normal: Thunder's nodes propose it. | Nothing. |
| `the chain's state outgrew its data file's limit ...`, `the second opinion's state outgrew ...` | Thunder's state is bigger than `state_max_bytes`. | Pin a data file with a larger limit, from Thunder's release. |
| A reason that ends `Voting stops until someone looks` | The two programs disagree (Thunder). | Report it. Don't work around it. |
| `this chain can't go on (...): it abstains until a restart` | A local problem with the chain's folder. | Fix it, then restart. |
| `the block at height N was taken on a proof the re-run disagrees with` | `"proof first"` only. | Report it. |
| `paused: the background re-run is N eCash blocks behind the proofs ...` | `"proof first"` only: the re-run has fallen behind. | Give it more CPU, or switch to `"both"`. |

Some reasons show up in `waiting`, against single blocks, rather than in `why`:
- `nobody published the block`: no source had it. Check your sources.
- `CANTTELL: the locked box didn't start the program: ...`: the box can't run here. Run the check in section 2.
- `CANTTELL: the program ran too long`: a block took more than `cpu_seconds`. If it keeps happening on honest blocks, raise
  `cpu_seconds`, but keep it above the worst valid block's check time in the chain's release notes.
- `its parent isn't a checked block`: it waits for its parent. That's normal while catching up.

If SideSnark stopped instead (exit code 3), its last line says why, and the votes are cleared. Fix what it names, and start it again.

## 10. Stopping for good

1. Stop both units: `sudo systemctl disable --now sidesnark-watchdog sidesnark`. Make sure the watchdog is stopped too: otherwise it
   keeps putting `NONE` back.
2. SideSnark's stop cleared its votes, but it left the bundle policy at `NONE`. Set the policy you want. The enforcer's default is
   `KNOWN`:

   ```
   curl -s -H 'Content-Type: application/json' -H 'Connect-Protocol-Version: 1' \
     -d '{"policy": "WITHDRAWAL_BUNDLE_POLICY_KNOWN"}' \
     http://127.0.0.1:50051/cusf.mainchain.v1.BlockProducerService/SetWithdrawalBundlePolicy
   ```

3. If `<dir>/guard` exists, the takeover guard left the proposal setting at `NEW_SLOTS`, and the file's `pool` names the setting it
   replaced.
   - If no takeover of a slot you care about is pending, set that setting back, for example:

     ```
     curl -s -H 'Content-Type: application/json' -H 'Connect-Protocol-Version: 1' \
       -d '{"policy": "ACK_ALL_PROPOSALS_POLICY_ALL"}' \
       http://127.0.0.1:50051/cusf.mainchain.v1.BlockProducerService/SetAckAllProposals
     ```

   - The file's `added` list names takeovers of other slots that the guard acked by name, as `ALL` would. Under `ALL` they make no
     difference. Under any other setting, remove each one with `SetSidechainAck`, with
     `{"sidechainNumber": N, "descriptionSha256dHash": {"hex": "..."}, "ack": false}`.
4. Check the result with `GetBlockProducerState` (send `{}`). It shows both policies and every explicit ack.
5. You can then delete SideSnark's folder.

## 11. Your own say: the override

SideSnark backs what each sidechain's own rules say, and holds back by itself when it isn't sure. You keep the last word. The
override file lets you hold a chain, refuse a bundle, or back one that SideSnark doesn't, for example to follow a community vote. You
don't have to stop SideSnark or turn the chain off.

- **Where:** `<dir>/override.json`, in SideSnark's own folder (the program's folder with several chains). There is no file by default.
- **When:** SideSnark reads it afresh every round. A change needs no restart, and nor does removing it.
- **What:** one entry per slot, each with exactly one of `hold`, `back` or `never`, and a reason in `why`:

  ```json
  {
    "130": { "hold": true, "why": "waiting for the community vote" },
    "2":   { "back": "<bundle id>", "why": "the community vote of 5 January" },
    "98":  { "never": ["<bundle id>"], "why": "this bundle pays the wrong people" }
  }
  ```

  | Entry | What SideSnark does for that slot |
  |---|---|
  | `"hold": true` | Backs nothing. |
  | `"back": "<id>"` | Backs that bundle instead of its own choice, by ID, once eCash lists it. It never proposes it. |
  | `"never": ["<id>", ...]` | Never backs those bundles. If its own choice is one of them, it backs nothing; otherwise it backs its choice. |

  Write bundle IDs as SideSnark shows them: in its log, and as `backing` in status.json. The reason (at most 200 characters) goes into
  the log and status.json.
- **Strict:** if anything in the file is wrong, SideSnark refuses the whole file, and every chain abstains until you fix or remove it.
  That covers a file that doesn't parse, an unknown key, a slot or an ID that isn't valid, or a missing reason. It also covers a link
  or anything but a plain file, a file over 64 KiB, a file that others can write (`chmod go-w`), a folder that others can write, and
  a file that belongs to anyone but the folder's owner or root. A typo must never quietly do nothing, or something else.
- **Loud:** each change in what the override does raises an ALARM (`the operator's override: ...`). status.json's `override` shows it
  every round, and `why` says what SideSnark itself would have backed. An `info` line says when the override is gone.
- **Known mode:** while any entry (or a refused file) covers a watched chain, known mode goes down and SideSnark votes as in ack mode.
  That holds for every entry, even a `never` that changes nothing this round, so remove entries once they are settled. Known mode
  comes back by itself 6 clean eCash blocks after the override is gone, within the usual limit of 3 restores in 144 blocks
  (section 4).
- **Votes by hand still come off:** SideSnark still removes acks for its slots that it didn't set. The file is the way to overrule
  it. Acks for slots it doesn't watch are yours, as before.
- **Who can write it:** whoever can write SideSnark's folder can steer its votes. That's a narrower group than whoever can reach your
  enforcer's port today. Keep the folder writable only by its owner (SideSnark's user). Write the file as that user or root, under
  another name first and then moved into place, so that a round never reads half a file:

  ```
  sudo -u sidesnark tee <dir>/override.json.new < my-override.json > /dev/null
  sudo -u sidesnark mv <dir>/override.json.new <dir>/override.json
  ```

  To end the override, remove the file: `sudo -u sidesnark rm <dir>/override.json`.
