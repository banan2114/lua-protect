# Host Binding

Bind payload opening to properties of the expected host environment:

- `--bind-auto`: probes the build host automatically (LuaJIT only).
- `--bind-probe EXPR --bind-expect V`: binds against a custom expression and expected value.
- `--anti-emulator`: rejects foreign Lua runtimes and instrumented sandboxes.

Run `luajit tools/hostcheck.lua` on the target host before shipping.
