# Cover Module (`--cover`)

`--cover off|light|full` prepends a benign-looking client Lua module before the VM loader so the file does not open with a raw encrypted blob.

- Enabled by default in VM builds.
- Adds roughly 1–1.6 KB depending on level.
- Purely cosmetic/heuristic; provides no cryptographic protection on its own.
