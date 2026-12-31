# Comparison: v4 evaluation scores

A v4 evaluation scored four Lua protectors against one rubric. The numbers are
below with the rubric that produced them, because a bare pair of figures — or a
single "score" — invites exactly the wrong comparison.

What is stored here is the result table, not the evaluation: this checkout holds
no harness and no raw data behind any row, so none of these numbers can be
reproduced from it. The `lua-protect` row is self-assessed (see the footnote under
the table). What this repository *can* back up is in [`audit.md`](audit.md) —
measurements, defects and dead ends — and [`support.md`](support.md), which lists
which hosts and dialects run what with the evidence level for each.

## The rubric

Seven criteria, weighted to 100:

| criterion | weight |
| --- | --- |
| protection | 25 |
| compatibility | 20 |
| maturity | 15 |
| performance and control | 10 |
| ecosystem | 10 |
| open / local | 10 |
| activation | 10 |

Two figures are reported per tool:

- **Total /100** — all seven criteria.
- **Core /80** — the five that describe the protection product itself
  (protection, compatibility, maturity, performance and control, ecosystem).
  It excludes **open / local** (10) and **activation** (10), the two criteria that
  score licensing and self-hosting rather than the artifact.

Total − Core is therefore at most 20, and it is worth reading on its own: it is
how much of a tool's standing comes from being open and self-hostable rather than
from what the artifact resists.

## v4 scores

Columns are labelled; a pair is never printed bare. Sorted by Core.

| tool | Core /80 | Total /100 | note |
| --- | --- | --- | --- |
| Luraph | 67.3 | 71.8 | |
| Prometheus | 48.0 | 58.0 | |
| lua-protect | 44.0 | 62.0 † | |
| IronBrew | 30.3 | 39.8 | no commits since Sep 2023 |

† Self-assessed by the project team from in-repo evidence (tests/corpus/docs);
not an independent run. One internal exercise recovered a small sample in ~45
minutes. Scores reflect little external soak time (active development since
November 2026). Row refreshed 2026-12-31: max defaults
--stateful-decode/--bind-digest, GLua CompileString-host support, PDB
upload/explain end to end.

## Reading the numbers

- **`lua-protect` is ahead of Prometheus on Total (62.0 vs 58.0) and behind it on
  Core (44.0 vs 48.0).** The 4.0 lead on Total comes from the 18 points outside
  Core: this project is MIT-licensed, the builder runs locally, and the activation
  server is a script in this repository (`server/`), so `open / local` and
  `activation` score near their ceiling. If you are buying protection per artifact,
  Core is the column that describes it — and there Prometheus leads by 4.0.
- **The Core gap is the honest headline.** A higher Total than Core means the
  product is easier to adopt than it is hard to break — the same thing
  [`audit.md`](audit.md) says in prose: the goal is cost and attribution, not
  mathematical unreadability.
- **Total − Core, per tool:** Luraph 4.5, Prometheus 10.0, lua-protect 18.0,
  IronBrew 9.5. A large gap is not a flaw; it says where the score comes from.
- **IronBrew's 30.3 / 39.8 is not an activity claim.** The project has had no
  commits since Sep 2023; "unmaintained" is the accurate word, and "archived" is
  not — that would assert a repository setting nobody checked.

## What the scores do not say

- **They are one rubric's v4.** A different weighting moves the order, and the
  Core/Total split is the most useful thing in the table precisely because it makes
  the weighting visible instead of hiding it inside one number.
- **The `lua-protect` row is self-assessed**, so it is not the same measurement as
  the other three, and the † is there to stop anyone reading it as one. The
  footnote says what the team could and could not claim: the ~45-minute recovery
  of a small sample, and no external soak time yet.
- **No score replaces the documented limits.** The VM is hundreds of times slower
  than LuaJIT on hot loops (`--preset fast` or `--vm selective` for hot code); a
  person with a debugger can still watch a payload run; hidden builds refuse on
  hosts whose `_G` carries no standard library. None of that is a scoring
  criterion, and all of it decides whether a build survives contact with your
  project.
- **Nothing here is reproducible from this checkout.** If a number matters to a
  decision, measure on your own artifact: `luajit tools/bench.lua` for size and
  speed, `tests/signatures.lua` and `docs/shape.md` for what static analysis sees.

## See also

- [`audit.md`](audit.md) — measurements, defects and dead ends in this tree.
- [`support.md`](support.md) — hosts, dialects and feature support, with evidence levels.
- [`anti-reader.md`](anti-reader.md), [`anti-ai.md`](anti-ai.md) — what the output does about readers and about machine-assisted reconstruction.
- [`activation.md`](activation.md) — the licensing path the `activation` criterion scores.
