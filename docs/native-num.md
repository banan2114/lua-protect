# Native Numeric Regions (`--native-num`)

Automatically lifts proven-numeric loops (no table accesses, no calls, balanced stack, closed branches) out of the VM bytecode and executes them inside `native/ox.c`.

- Verified by `tests/numeric.lua`.
- Prototype benchmark lives in [`../dev/numrun/README.md`](../dev/numrun/README.md).
- Available for `--dialect lua51` with `--native-lib`.
