# Anti-Reader Sensors

`--anti-reader` detects attempts to inspect or dump virtualized functions at runtime.

- Requires the VM and native module (`--dialect lua51` + `--native-lib`).
- Detects hooked debug readers, debug hooks installed inside the sandbox, `string.dump` calls on virtualized functions, and chaining wrappers installed mid-run.
- Clean hosts with ordinary introspection are not flagged.
- Independent of `--anti-reader`: the loader refuses a Lua table in the module's place. `ffi.load` hands back a userdata whose declared functions are cdata; a stub library built from closures (the usual way to run a whole artifact against decompiled `ox_*` semantics under an emulator) is refused as a module mismatch before any key is derived.
