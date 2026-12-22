# Contributing

This repository is small and follows three rules: test, measure, and state limits honestly.

## Before opening a pull request

```sh
make test    # full test suite
make fuzz    # flag-matrix builds
make lint    # luacheck across libs, tools, tests, bin (must be 0/0)
make docs    # verify relative links between docs (must be 0 broken)
```

All of these run in CI (Linux, macOS, and Windows). PRs must be green before merging.
Requires LuaJIT 2.1+ (PUC Lua is not supported for the builder tools).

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
