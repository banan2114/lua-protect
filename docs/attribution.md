# Build Attribution

Signed build marks let you attribute a leaked artifact to a specific build and customer.

- Enable signing with `--mark-key`.
- Optionally embed an 8-character buyer code with `--customer CODE`.
- The mark signature is computed over `(build, batch, source[, customer])` and stored both in a zero-width comment and in a runtime stamp so stripping comments does not erase it.
- Flipping any bit in a marked field invalidates verification.
