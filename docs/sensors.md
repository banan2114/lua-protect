# Key-Perturbing Sensors

Instead of a single boolean check, tamper verdicts in `native/ox.c` fold into the derived key material itself.

- When clean (`g_tamper == 0`), the derived key equals the build secret (zero false positives).
- Each sensor verdict (prologue hook, text integrity, debugger, injected library, reader) shifts a distinct slice of key material.
- Mutating the fold multipliers per build via `native/ox_mut.h` (`--native-mut`) changes the arithmetic across customer modules.
