# ML-DSA-44 KES leaf measured against the Ed25519 baseline

This records what changes when the Cardano KES leaf moves from Ed25519 to
ML-DSA-44, measured not estimated. The reference is a faithful mirror of the
cardano-base sum composition, same Blake2b pairing, same seed split, same
signature layout.

## Fidelity anchor

With an Ed25519 leaf the reference serializes a Sum6 signature to exactly 448
bytes, the known Cardano figure, and verifies at every period with a tampered
header refused. Reproducing the real number proves the harness matches the chain
before any post quantum number is read from it.

## Measured, Sum6, all 64 periods

    property                    Ed25519 leaf, today    ML-DSA-44 leaf
    quantum security            none, broken by Shor   secure, FIPS 204 lattice
    forward security            yes, MMM               yes, MMM, unchanged
    tree and verify path        Sum6KES                Sum6KES, unchanged
    header KES signature        448 bytes              5364 bytes
    header verify, indicative   tens of microseconds   about 50 microseconds
    fits header limit 1100      yes                    no, needs limit raised
    size sweep 64 periods       exact, verified        exact, verified

The improvement is the quantum security row. Block production moves from a leaf
Shor breaks to a NIST standardized lattice leaf, with the tree, the forward
security proof, and the verify path unchanged. The cost is a larger header, 448
bytes to 5364, and a verify time in the same order as today. Header verification
is about 50 microseconds against a 20 second slot, so it is not a concern.

## The one governance consequence

An ML-DSA-44 header is about 6 kilobytes. Guardrail MBHS-01 caps the header at
5000 bytes and MBHS-03 requires room for the largest valid header, so this leaf
needs maxBlockHeaderSize raised to about 7000 and MBHS-01 lifted to match. That
is a bounded parameter and guardrail change, not a redesign.

## Reproduce

    cargo run --release

Prints the sweep and the sizes. The captured run is in run-output.txt. The
conformance cases are in test-vectors.json, 30 cases, 10 valid and 20 reject,
across both leaves. Timings are a single machine release build and are indicative
of relative cost, not a production costing.
