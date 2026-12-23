# Anti-AI Layer (`--ai-decoys`, `--live-decoys`, `--provenance`)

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

Honest limits, same as the research: budgets are raisable and a determined
analyst with tools still gets through — this raises the cost of automated
triage and summarisation, it is not secrecy. Text in a file cannot compel a
model to refuse anything; enforcement stays where it belongs, in entitlement
checks and keys that never ship in the artifact. Nothing here uses
instruction-style wording aimed at a reader.
