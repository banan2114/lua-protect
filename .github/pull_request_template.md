## What changed

<!-- One paragraph. What the change does, not why it matters. -->

## Gates

<!-- Tick what you ran. CI runs the same names on Linux, macOS and Windows. -->

- [ ] `make test` — smoke, VM, corpus, dialect, activation, native, host stubs
- [ ] `make fuzz` — flag-matrix builds (required for builder or VM changes)
- [ ] `make lint` — 0 warnings / 0 errors
- [ ] `make docs` — 0 broken relative links
- [ ] `luajit tools/bench.lua --check` — required if the change can move an artifact's size or speed

## Numbers

<!--
Delete this section if nothing measured moved.

If a size or timing moved: the before/after values, the reason, and the
regenerated baseline in this same PR (`luajit tools/bench.lua --update`).
Never regenerate a baseline alone to turn a red gate green.
-->

## Honesty

- [ ] No test, expectation or baseline was weakened to fit this change — a diff that relaxes `expect`, a pinned size, or a ledger entry is called out above
- [ ] Documented limits still describe what the code does (`README.md` "Honest Limits", `docs/audit.md`, `docs/support.md`)
- [ ] New behaviour is documented as it works today, not as it is meant to work
- [ ] Anything not run on a real host is labelled as such, with the same strength as the evidence

## Docs

- [ ] New or moved doc files are linked from `README.md` and `docs/support.md` where they belong
- [ ] `CHANGELOG.md` has a bullet for the change (one bullet, no marketing verbs)
