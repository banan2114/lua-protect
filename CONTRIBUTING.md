# Contributing

This repository is small and follows three rules: test, measure, and state limits honestly.

## Where a report goes

| what happened | where |
| --- | --- |
| the build produced an artifact that is wrong, crashes, or a guard fires on a clean process | *Bug report* issue |
| the build was fine and the host is the question — engine, interpreter version, executor | *Compatibility / host report* issue; [`docs/support.md`](docs/support.md) lists what is already known per host |
| a bypass, a false positive, a key leak, or a builder bug on untrusted input | [`SECURITY.md`](SECURITY.md) — private advisory, not a public issue |
| a capability that does not exist yet | *Feature request* issue, measured against [`roadmap.md`](roadmap.md) |

Pull requests start from `.github/pull_request_template.md`: the gates you ran,
the before/after numbers if anything measured moved, and the honesty checks (no
relaxed expectation, no regenerated baseline that only turns a gate green).

## Before opening a pull request

```sh
make test    # full test suite
make fuzz    # flag-matrix builds
make lint    # luacheck across libs, tools, tests, bin (must be 0/0)
make docs    # verify relative links between docs (must be 0 broken)
```

All of these run in CI (Linux, macOS, and Windows). PRs must be green before merging.
Requires LuaJIT 2.1+ (PUC Lua is not supported for the builder tools).

## The bench baseline gate

`tools/bench-baseline.lua` pins what `tools/bench.lua` measures so a protection change cannot silently drift the build: artifact sizes (hard budget, seed 7 — the bytes are deterministic, so a size may never exceed the baseline at all) and throughput (soft budget, best-of-5 — measured as the VM-to-plain ratio against the same-process interpreted plain loop, like `tools/perf.lua`: a slow runner moves both sides, so the ratio does not drift with the machine; fail above +50%, on `loop`/`calls` for `balanced`/`max` — measured jitter on a healthy tree is -21%/+26%, so +30% intermittently failed healthy runs; absolute ms print for reference but never gate, because wall times on shared runners are noise — one healthy tree swung +27%..+44% across best-of-5 processes); `load_ms` from `loadstring` is reported for every row and gates at +100% above a 0.05 ms floor — measured load jitter on a healthy tree reaches ~+45%, so a tighter window would cry wolf). Every Linux CI run executes `luajit tools/bench.lua --check`, which rebuilds all 18 rows (fast / balanced / max, plus balanced+inline, balanced+unroll and max+unroll) and prints the measured-vs-baseline table even when it passes, so drift is visible before it becomes a failure. macOS/Windows CI do not run the gate (shared-runner noise and queue pain; see `ci.yml`), and the row timings are machine-relative — they exist to catch an order-of-magnitude regression, not microseconds.

The baseline is a Lua module, not JSON, because the tools are LuaJIT-only and `require` needs no parser. Numbers are generated, never typed:

```sh
luajit tools/bench.lua --update   # rewrites tools/bench-baseline.lua from this tree
luajit tools/bench.lua --check    # what CI runs; exits 1 and names the row on any miss
```

A moved number is either a regression or a deliberate change, and the two are told apart by the PR text, not by the gate: if the movement is intentional, regenerate the baseline **in the same PR** and state the before/after sizes and the reason. Never bump the baseline alone to make a red gate green. `make bench` is unchanged; the gate lives entirely behind `--check`/`--update`.

## What is welcome

- Bug reports with a minimal reproducer: script, build command with flags and `--seed`, expected vs actual behavior.
- Tests for platform-specific paths not covered on Linux (Windows anti-debug paths, `--native-embed`).
- Items from [`roadmap.md`](roadmap.md) with before/after measurements: a protection change without measurement is not considered an improvement.
- Fixes for false positives — they are more costly than misses.

## Style

- Lua 5.1 syntax in the builder/runtime: no `goto`, no `\xNN` escapes, no integer division.
- No new runtime dependencies: `libs/*` and `tools/*` run on plain LuaJIT.
- Documentation and comments are in English, matching identifiers and CLI flags.
- Long lines are intentionally allowed in `.luacheckrc` (opcode tables); keep all other rules enabled.
- State limits honestly: if a technique is bypassed in a minute with a debugger, document that in `README`/`docs`.

## Documentation

One rule: documentation describes the **current state**, not its history. Completed work lives as a summary line in `roadmap.md` and details in `CHANGELOG.md`; measurements stay in `docs/` when they answer a recurring question.

- Run `make docs` whenever adding, moving, or removing a doc file.
- Start with the answer, not boilerplate framing.
- Say each fact once; link instead of duplicating.

## License

By contributing, you agree to license your changes under MIT (see [`LICENSE`](LICENSE)).
