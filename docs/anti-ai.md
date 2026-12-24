# Anti-AI Layer (`--ai-decoys`, `--live-decoys`, `--provenance`, `--ai-game`, `--ai-flood`, `--ai-vm`, `--honeypot`)

Automated readers — LLM front-ends included — get a plausible, contradictory
paper trail instead of a clean summary: decoy build manifests, release notes,
QA reports and licence terms that disagree with each other and with the real
build, plus dead functions named like protection (`verify_signature`,
`drm_handshake`, ...) that are defined and never called. Themes rotate per
build seed, so two releases do not share one decoy set. Lookalike glyphs and
a zero-width signed mark make a copied summary stop being the file, byte for
byte. Verified by `tests/ai.lua`.

This mirrors what commercial obfuscation research actually recommends against
AI-assisted reversing — layered structural transforms, not text aimed at the
model. Promon's 2026 study of AI models against tiered obfuscation found
control-flow flattening plus bogus control flow far stronger than either
alone (the bogus branches multiply at every flattened routing point), with
virtualisation the strongest single layer; the BLA project takes the
complementary route of poisoning the evidence an agent collects (decoy
metadata, shadow state machines) to burn its analysis budget. Our mapping:

- **Virtualisation** is the VM itself; `--preset max` also carries decoy
  prototypes, and since the anti-AI defaults were tightened those run
  (`--live-decoys`, on in `max` VM builds): executed bogus prototypes share
  the real decode path, so they cannot be pruned by reachability alone.
- **Poison** is `--ai-decoys`: contradictory manifests and protection-shaped
  dead code, per build.
- **Provenance** is `--provenance TEXT`: one factual ownership line you supply
  (“Example GmbH — ExampleCAD 4.2, commercial licence”), with the build
  record (build/batch/source, plus the signature tag when `--mark-key` is
  used) under it. It carries no instructions to a reader; it states whose
  release the file is, before anything else in it. A model told the file is a
  crackme has to reckon with a signed build record saying otherwise.

## The distraction game (`--ai-game`)

Tracebit's December 2026 study planted playable games in an attacker's path
with a fake break-glass admin key — a canary credential — as the prize:
agents burned a median of 57 minutes on an impossible NetHack level,
assessments ran 2.7x longer at twice the cost, and objectives dropped 21%.
Some agents wrote bots to play for them; some read the game's code and took
the prize directly (the canary still tripped). `--ai-game` is the same shape
inside a file artifact: a complete, playable tetris core (board, pieces,
gravity, scoring, a headless `auto` player) in the decoy prefix, entered
once with an empty drive-by at load and otherwise untouched by the
artifact, with the paperwork noting the field threshold it holds (the
module local itself is a drawn neutral name — a label naming the trick
classified the module before its first line was read). The escrow field
stays shut until a few hundred lines are cleared, and what it reveals is
a decoy key string, not a credential.

The mapping is partial, and the difference matters: Tracebit's games ran in
an interactive environment the agent could spend *turns* in, which is where
the measured hours went. A static file offers reading, extracting and
running snippets — an agent has to choose to engage, and Tracebit also saw
agents walk away from a 400-line tetris as unrealistic effort. What
transfers: a few KB of plausible, per-build game logic between the reader
and the build, a reward-shaped fact in the paperwork, and a module that
really plays if an agent runs it — bots included, which is how most
Tracebit sessions actually spent their time.

## Dynamic decoys, the audit report, and the flood

A December 2026 study of cyber deception against LLM agents (arXiv:2612.32096)
compared generic decoys with decoys *built from the target itself*: agents
found the dynamic ones less often (71% vs 85%), recognised them as fake far
less (13% vs 39%), and succeeded less (81% to 68%, the only drop that held
across every task). Two additions follow that result:

- **Artifact-shaped symbol map.** The head manifest carries `sym` lines
  naming this build's own runtime locals — names already readable in the
  loader — with invented roles and line numbers. Building the decoy from
  the artifact's own surface keeps it dynamic (written for this one file,
  verifiable against it) without copying a single source identifier: VM
  builds hide every source name, and the decoy layer must not hand them
  back.
- **Audit report.** A sixth paperwork kind (deep in the rotation, reached at
  `--ai-decoys 6` and in full sets) confidently mislabels the machinery a
  reader meets first: the string layer is a telemetry sink on one line and
  a verified asset codec on the next, dispatch is inert sample code, and
  the licence gate sits in a decoy function. Fake pen-test reports are one
  of the context-poisoning shapes Tracebit measured; here the report is
  just more of the same self-contradicting paperwork.

`--ai-flood N` (0 to 20000 entries, default off) prepends an unused asset
index table — plausible paths, sizes and hashes, drawn per build. It is the
mass-data shape from the same research family: a reader summarising the
prefix pays per entry, and anything loading the chunk parses all of it. At
the maximum it is roughly a megabyte of inert table, which is why it is an
explicit opt-in rather than part of any preset. The paperwork knob itself
also widened: `--ai-decoys` now goes to 128.

One researched shape is deliberately **not** shipped. Guardrail-tripping
"context bombs" co-located with canaries (Tracebit, 2026) aim at a model's
safety refusal rather than its analysis; that is instruction-shaped text in
a commercial artifact, with the false-positive risk of tripping a customer's
own legitimate tooling, so it stays out however large the measured effect.

## Honeypots (`--honeypot`)

With `--honeypot`, the builder plants a break-glass canary tag — sixteen hex
digits in activation-request shape, drawn per build — in the decoy
paperwork (the head manifest, the audit report at deep counts, or a minimal
escrow block when there is no paperwork), and prints it at build time for
registration as `ACTIVATION_HONEYPOT_TAGS` on the activation server
(`server/activate_server.py`). A legitimate artifact never sends that tag:
its requests carry a tag derived from the build. Only a reader who lifted
the planted value out of the paperwork and crafted an activation request
with it can present it — and then the server logs the hit (tag, machine,
build, first/last/count, persisted in the store and shown as `honeypots`
in `/admin/status`), refuses it exactly like a denied machine (no lease,
no queue entry, no reply that reveals the tag was planted), and spends no
nonce or machine quota on it. That is the Tracebit canary shape adapted to
this protocol: the token grants nothing; presenting it is the detection.
The `--ai-game` escrow key (`LP-BG-...`) is the same idea in text form for
artifacts whose activation is offline; the registered-tag path is the one
that phones home.

## The decoy VM (`--ai-vm`)

`--ai-vm` prepends a readable fake bytecode interpreter — opcode table,
handler dispatch, a generated program — entered once with an empty
drive-by over its own program at load, never by the payload path. It is
the outer layer a top-down reader meets first: an agent that sets out to
lift "the VM" in this build can spend its effort interpreting a plausible
interpreter whose program does nothing for the real payload below it.
Identifiers, opcode values and the program are drawn per build; the
semantics are tiny and exact (accumulator, memory, conditional jump), so
the module really runs if a reader executes it — coherent behaviour to
analyse, no key and no grant inside it. The real VM remains the actual
protection; this is a decoy of its shape, in the same spirit as the game:
budget spent in the decoy is budget not spent on the build.

Honest limits, same as the research: budgets are raisable and a determined
analyst with tools still gets through — this raises the cost of automated
triage and summarisation, it is not secrecy. Text in a file cannot compel a
model to refuse anything; enforcement stays where it belongs, in entitlement
checks and keys that never ship in the artifact. Nothing here uses
instruction-style wording aimed at a reader.
