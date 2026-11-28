# cardano-pq-tooling, ML-DSA-44 KES leaf

Reference and conformance vectors for a post quantum KES leaf for Cardano block
production, supporting the CIP that answers CPS-0030.

The MMM sum composition Cardano runs is agnostic to its leaf signature. This
reference replaces the Ed25519 leaf with ML-DSA-44 under FIPS 204 and measures
the result. See BENCHMARKS.md for the numbers and the Ed25519 fidelity anchor.

    cargo run --release            runs the period sweep and prints the sizes
    cargo run --release -- vectors writes test-vectors.json

Files. src/main.rs is the reference. test-vectors.json is the conformance set.
run-output.txt is a captured run. BENCHMARKS.md is the measured comparison.
