# FreeBank

FreeBank's block header names its withdrawal bundle, so SideSnark reads the bundle straight from each checked header and matches
it against what eCash lists.

## What a miner needs

- **The rules program, `fbrules`.** Built from FreeBank's own source and shipped, with its sha256, in each FreeBank release from
  the first one that includes it (not yet released at SideSnark 0.1.0). Anyone can rebuild it from the release's source with
  FreeBank's reproducible build and get the same file. Pin it in the settings (`rules.program`, `rules.program_sha256`) and set
  its `last_height` from the release notes. Every rule a FreeBank release knows, including rules that switch on at a later height,
  is in its `fbrules`, so a release with no known limit states `last_height` 2147483647.
- **The data file**, `freebank.json` here (mainnet's is added with FreeBank's mainnet release). Its shape:

```json
{"slot": 130, "name": "FreeBank", "genesis": "<FreeBank's genesis block hash>",
 "header": ["version", "prev", "merkle", "time", "bundle", "l1"],
 "commitment": {"hash": "sha256d", "tag": "FreeBank BMM commitment", "fields": ["version", "prev", "merkle", "bundle"]}}
```

  A chain on a slot that held another sidechain before also has `"start"`: the eCash height where its blocks begin (the guide,
  section 3). Each FreeBank network's data file has one if it needs it. Its publisher sets it no later than the first eCash block
  after both the genesis was made public and the slot's previous holder stopped committing, lower if unsure, and publishes a
  genesis only after the previous holder has stopped.

- **Sources** that publish FreeBank's blocks with evidence. FreeBank's feed build of its node, which writes them, will be published
  separately; any operator can then run one and serve the folder over HTTP. Use at least two independent sources.

## When FreeBank's state layout changes

A FreeBank release that changes how its side database is laid out changes every state fingerprint. Its release notes then say
**"SideSnark rebuild"**. Pin the new `fbrules`: SideSnark sees the new pin, drops the old record and re-runs FreeBank from genesis
by itself. Feeds reindex and republish too.
