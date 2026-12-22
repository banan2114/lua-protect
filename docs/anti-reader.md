# Anti-Reader Sensors

`--anti-reader` detects attempts to inspect or dump virtualized functions at runtime.

- Requires the VM and native module (`--dialect lua51` + `--native-lib`).
- Detects hooked debug readers, debug hooks installed inside the sandbox, `string.dump` calls on virtualized functions, and chaining wrappers installed mid-run.
- Clean hosts with ordinary introspection are not flagged.
