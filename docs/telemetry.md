# Tamper Telemetry

Builds configured with `--tamper-report URL` emit compact `LPREP1` reports when a sensor triggers.

## Format

Each report encodes the build mark, machine fingerprint, tripped sensor bitmask, and timestamp.

## Server Aggregation

`tools/telemetry.lua` parses and stores incoming reports:
- A single report flags the build/machine.
- Repeated reports across multiple machines revoke the build automatically.
- Persisted store files replay to the same verdict on restart.

See [`server.md`](server.md) for running the reference server.
