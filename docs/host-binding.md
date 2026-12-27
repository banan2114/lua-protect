# Host Binding

Bind payload opening to properties of the expected host environment:

- `--bind-auto`: gates the payload on the non-standard globals the script itself dereferences, scanned from the source (a script that only uses the Lua standard library has nothing to bind to — use `--bind-roots` or `--bind-probe` there).
- `--bind-probe EXPR --bind-expect V`: binds against a custom expression and expected value.
- `--anti-emulator`: rejects foreign Lua runtimes and instrumented sandboxes.
- `--precheck name,name...`: like `--bind-probe`, but the marked functions are inlined and re-evaluated at startup — their return values fold into the payload key. Secure tier, VM only. See [`docs/api.md`](api.md) (Precheck).
- `--tamper-probes name,name...`: host-behaviour probes evaluated at startup; their observed answers fold into the payload key. A probe the selected dialect cannot run is refused at build time, never silently skipped. Secure tier, VM only. See [`docs/api.md`](api.md) (Anti-tamper probes).

Run `luajit tools/hostcheck.lua` on the target host before shipping.
