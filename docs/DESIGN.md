# How SideSnark works

## The problem

A BIP300 sidechain pays its withdrawals out of eCash in **bundles**. A bundle is paid only after miners have voted for it for a
long window. That window exists so that miners can check a bundle before backing it. Most miners don't run sidechain nodes, so in
practice they vote by default setting, by hand-made list, or by whatever a template server sends. None of those checks the
bundle against the sidechain's rules.

SideSnark lets a miner check, without running the sidechain's node, and vote only for what a valid chain commits to.

The miner keeps the last word. SideSnark backs what each sidechain's own rules say and holds back by itself when it isn't sure,
and the miner can hold a chain or overrule it on any bundle, for example after a community vote
([OPERATIONS.md section 11](OPERATIONS.md#11-your-own-say-the-override)).

## The parts

- **The enforcer** (the miner's own): follows eCash's BIP300/301 data and builds the miner's votes. SideSnark reads eCash through
  it and sets its votes.
- **SideSnark** (one program per miner): follows each watched sidechain's commitments on eCash, fetches its blocks, has them
  checked, and votes.
- **A rules program per sidechain:** the sidechain's own validation code, built as a separate program that judges one block at
  a time. The miner pins it by hash.
- **A data file per sidechain:** what SideSnark needs to read the sidechain's headers (field layout, what eCash commits to,
  genesis, the state's size). Also pinned.
- **Sources:** anyone who publishes the sidechain's blocks with **evidence**, the parts of the sidechain's state each block
  reads, with proofs against the parent's state fingerprint. A sidechain node can publish them; SideSnark can use several sources
  and needs only one honest one.

## Following a sidechain

1. **Commitments.** Each eCash block can carry one commitment (BMM) per sidechain, naming one sidechain block's hash. SideSnark
   reads these through its enforcer, so it sees exactly the eCash chain its miner mines on.
2. **Fetching.** For each committed hash it fetches the block and its evidence from its sources. A block whose bytes don't hash to
   the commitment is refused. Sizes are capped before anything is parsed.
3. **Re-running.** The rules program gets the block, the evidence and the parent's state fingerprint. It answers:
   - **VALID**, with the new state fingerprint and the chain's bundles;
   - **INVALID**, with a reason: the block breaks the sidechain's rules;
   - **REFUSED**: the evidence or data is bad (for example, it doesn't match the parent's fingerprint). The block isn't
     condemned, and another source may still supply good evidence;
   - **can't tell** (CANTTELL, or MISSING when the evidence lacks a part of the state): try again later.
4. **Keeping state.** SideSnark keeps each checked block's resulting state, by block hash, so a reorganisation restarts from the
   fork, not from the beginning. It never takes a state from a block, a peer or a checkpoint: the first state is the sidechain's
   empty genesis state, and each one after is the rules program's answer.
5. **Choosing the branch.** Only blocks SideSnark has checked count toward a branch. A commitment to a block nobody published is
   a dead end, and so is an invalid block. SideSnark follows the same branch the sidechain's nodes would.

## When it votes

SideSnark backs a bundle only when all of these hold:
- the bundle is the one the checked branch commits to, and a later block names it;
- that block is buried under enough later blocks (`depth`);
- no branch it can't see could be ahead. SideSnark counts eCash commitments that match no checked block and keeps, over every
  possible split point, how far the checked branch leads. If the lead falls below `min_lead`, it pauses. Withholding blocks alone
  can't stall it, but outbidding the honest sidechain for most commitments can, for as long as the attacker keeps paying.
  It counts from the eCash height where the chain begins (the data file's `start`), so a slot that held another sidechain before
  doesn't leave that chain's commitments looking like a hidden branch.

**No data, no vote.** If it can't check, it doesn't vote. Every failure on the way (a source down, a block missing, a rules
program that crashes or times out) pauses that chain's vote rather than guessing.

## How it votes

The enforcer has one bundle policy for all sidechains (`NONE`, `KNOWN`, `ALL`), plus acks by bundle ID. SideSnark offers two modes:

- **Ack mode.** SideSnark sets the policy to `NONE` and acks each checked bundle by ID. `NONE` also stops the enforcer's
  automatic votes for every other sidechain, so a miner backing other chains must list them too.
- **Known mode.** The enforcer keeps its default `KNOWN`, which backs bundles the enforcer holds. SideSnark hands it only the
  bundles it has judged valid, and reads the enforcer's own block template to check what the miner's next block would back. On
  any doubt it sets `NONE` and acks by ID until the template shows a clean state again.

Bundles are handed over only for chains whose header names the bundle.

**The takeover guard.** A proposal to take over the slot of a sidechain SideSnark watches is flagged, and SideSnark never lets the
enforcer's own policy back it.

**Tampering.** If something else changes the policy or the acks, SideSnark puts them back at the next block and raises an alarm.

**The watchdog.** A separate process clears the votes if SideSnark stops writing its heartbeat. No checker, no votes.

## The locked box

The rules program, and any proof verifier, runs in a box SideSnark sets up itself (`sidesnark box`): Landlock (no file access
beyond its own program), seccomp (a short list of system calls), no threads, no network, and caps on address space and CPU time.
It talks to SideSnark only over its standard input and output. A bad rules program can misjudge a block, but it can't reach the
miner's machine, the enforcer or another sidechain's votes. SideSnark itself, not the rules program, checks evidence against the
fingerprint and reads the bundle's ID.

## Pins and upgrades

- The rules program, the data file and any verifier are pinned by sha256 in the settings. A mismatch stops SideSnark at start.
- Each rules program has a last height. After it, SideSnark stops judging that chain until the miner pins a newer program, so an
  old program can't accept what new rules refuse.
- A new rules program pin starts that chain again from genesis by itself: its record was made by another program, so SideSnark
  drops it, re-runs every block, and raises an alarm to say so. When a sidechain release changes how its state is laid out, its
  release notes say so, so that miners expect the re-run. `--rebuild` does the same by hand, with the same pin.

## Sidechains

- **FreeBank.** Its header names its bundle, and its rules program (`fbrules`) is built from FreeBank's own source and shipped in
  FreeBank's releases. FreeBank's release notes give its worst valid block's check time, and SideSnark's CPU limit is set above it.
- **Thunder.** Its header names no bundle. So a second program, written separately from Thunder's code, keeps its own books of
  coins and bundles and must agree with the rules program on every block, byte for byte. Without the second program, SideSnark
  follows Thunder but never votes. Thunder's state is its whole coin set, so SideSnark keeps it on disk. Thunder support is off
  unless the chain's settings turn it on (`thunder_ack`), because it hasn't yet been checked against a recording from Thunder's own
  node across a reorg.

## Proofs

Each block can also come with a proof that the same rules program judged it. Proofs are hash-based STARK proofs; elliptic-curve
wraps are not used. Each proof system is a pinned verifier program, run in the same box, whose answer must match the re-run's
byte for byte.

- `re-run` (the default): proofs are ignored.
- `both`: proofs are checked and counted against the re-run, and the re-run decides.
- `proof first`: agreeing proofs let the miner vote before its own re-run, which runs in the background. Any disagreement stops
  the vote, and that verifier never decides again. A proof that says a block is invalid is re-checked by a re-run at once. It's
  refused at start until a verifier has been reviewed and is listed in the build, and each verifier must be acknowledged by the
  operator.

Before proofs alone may decide, a proof system needs: twelve months with no soundness advisory and no version change; an outside
audit of the version in use; at least 128 provable bits with a formal argument for its recursion; three months of zero mismatches
against re-runs, hostile blocks included; and no successful challenge in twelve months.

## What SideSnark doesn't do

- **A long valid branch published late.** Someone could build a valid sidechain branch in secret and publish it near the end of a
  vote. No block breaks a rule, so no checker can catch it. It costs winning most of the sidechain's commitments for that time,
  and the unmatched commitments are visible on eCash. `min_lead` sets the price.
- **Stalls.** Outbidding the honest sidechain for commitments pauses votes while the attacker pays. Stalls delay payouts; they
  don't make SideSnark back a wrong bundle.
- **A wrong rules program.** SideSnark trusts the pinned program to implement the sidechain's rules. That's why it should be built
  from the sidechain's own code, reproducibly, and why Thunder's kind needs a second program.
- **The enforcer's own limits.** One policy for all sidechains (see "How it votes").
