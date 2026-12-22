# Static Signatures (`tools/signatures.lua`)

Checks generated artifacts for accidental signature leaks (such as long contiguous alphanumeric runs formed when base64 runtime blocks are concatenated without a separator).

Verified by `tests/signatures.lua`.
