# Filter output operands ask

The stdin-filter grammar records, for each command, whether a later positional is an output file and which flags name an output file. A second `uniq` operand is an output file. `sort` output flags are `-o`, `--output`, and `--temporary-directory`. Those shapes ask on the static path, and a model allow does not cover them.

A bare file operand is resolved with `filepath.EvalSymlinks` and then checked against the workspace. A symlink to a path outside the workspace asks. An operand with a `..` component always asks. A missing ordinary file whose spelled path is inside, and whose spelling has no `..` component, stays a read. A symlink that does not resolve asks.
