# Reporting a security flaw

SideSnark decides which sidechain withdrawals a miner votes for. A flaw can cost people money, so please report it privately
first.

**How:** open a private report through this repository's **Security** tab ("Report a vulnerability"). Please don't use public
issues, pull requests or chat for anything that could help someone steal or block withdrawals.

**What helps:** the version or commit; the settings you used (with any secrets removed); what you expected and what happened;
and, if you have one, a recording of the jobs that show it (SideSnark can save each job it sends a rules program).

**What counts**, for example:
- SideSnark backs a bundle that the sidechain's valid chain doesn't commit to, or backs one before it has checked the blocks;
- a way past the locked box (the rules program or a verifier reaching files, the network, other processes or the enforcer);
- a way for a source, a mirror or a template server to make SideSnark read the wrong bytes as a bundle or a block;
- a proof accepted when it shouldn't be, in `both` or `proof first`;
- a way to stop an honest bundle's votes cheaply and for a long time.

A flaw in a sidechain's own rules belongs to that sidechain's project. Tell us too if it means SideSnark would back a bad bundle.

We'll acknowledge your report, agree a date for disclosure with you, and credit you unless you'd rather not be named.
