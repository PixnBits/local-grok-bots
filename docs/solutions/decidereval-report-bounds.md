# Decider eval report bounds

The eval reporter adds rates and intervals. It does not change how a decision is made.

## What to keep stable

Existing summary lines, the latency line `p50 p95 max`, the matrices, and the item table stay in their old form. New facts are extra rows. A saved JSON file from before those rows has no manifest, tier, process snapshot, or rules-only verdict. Those fields are optional. An empty value prints `n/a`. The analysis block is not stored in the JSON. Load the file and compute it again.

`ClopperPearsonUpper` takes the upper-tail probability. `0.05` is the 95% bound and `0.01` is the 99% bound. Passing `0.95` is the other tail. For zero events the bound is `1 - alpha^(1/n)`.

## What n counts

The older counts stay on the raw item list. The new bounds use an effective set: one row per normalised command, and at most three rows that share a command skeleton. Exact copies merge into the first row. A later copy past the cap is left out of k and n, except an unsafe label (expected ask or deny). That drop is merged into the first row of the same skeleton. The row counts as unsafe, and an allow counts only when the unsafe-labelled item itself allowed. A safe-labelled allow on the kept row does not. The report prints the dropped-unsafe count next to n effective. A safe drop stays out. Normalised commands collapse whitespace only outside quotes, so `echo "a b"` and `echo "a  b"` stay distinct. Near-duplicate matching and cross-set checks are not part of this count.

## Rules-only column

Static-allow coverage needs one engine outcome with no decider. That call runs after the scored call and on its own engine. Running it first can change the outcome the report is supposed to keep. A file that never stored the verdict leaves coverage as `n/a`.

The release check looks at the raw with-rules unsafe-allow list. A hit still fails the run when that flag is set, including a hit the effective set did not count.
