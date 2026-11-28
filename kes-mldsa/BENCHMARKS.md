# ML-DSA-44 KES leaf measured against the Ed25519 baseline

This records what changes when the Cardano KES leaf moves from Ed25519 to
ML-DSA-44, measured not estimated. The reference is a faithful mirror of the
cardano-base sum composition, same Blake2b pairing, same seed split, same
signature layout.

## Fidelity anchor

With an Ed25519 leaf the reference serializes a Sum6 signature to exactly 448
bytes, the known Cardano figure, and verifies at every period with a tampered
header refused. The same Ed25519 leaf measures verify at about 21 microseconds,
which matches the 20.8 microseconds the cardano-base prototype in PR 1320
reports for the same leaf on comparable hardware. Reproducing both the exact
size and the baseline verify time shows the harness tracks the real
construction before any post quantum number is read from it.

## Measured, Sum6, all 64 periods

    property                    Ed25519 leaf, today    ML-DSA-44 leaf
    quantum security            none, broken by Shor   secure, FIPS 204 lattice
    forward security            yes, MMM               yes, MMM, unchanged
    tree and verify path        Sum6KES                Sum6KES, unchanged
    header KES signature        448 bytes              5364 bytes
    header verify               about 21 us            about 51 us
    full KES key generation     about 0.5 ms           about 5.8 ms
    leaf key regeneration       about 8 us             about 89 us
    per block leaf sign         about 16 us            about 211 us
    fits header limit 1100      yes                    no, needs limit raised
    size sweep 64 periods       exact, verified        exact, verified

The improvement is the quantum security row. Block production moves from a leaf
Shor breaks to a NIST standardized lattice leaf, with the tree, the forward
security proof, and the verify path unchanged. The cost is a larger header, 448
bytes to 5364, and verify, keygen and signing that stay in the microsecond to
low millisecond range against a block interval of about twenty seconds.

## Against the Falcon-512 leaf measured in PR 1320

PR 1320 adds a cardano-base prototype that puts a Falcon-512 leaf in the same
Sum6KES. Comparing that measurement with this one, on the two leaves, gives the
real scheme tradeoff.

    Sum6KES                 Falcon-512, PR 1320    ML-DSA-44, this reference
    signature               2884 bytes             5364 bytes
    verification            11.3 us                about 51 us
    full key generation     411 ms                 about 5.8 ms
    per block signing       1.85 ms                about 0.21 ms
    key evolution step       6.2 ms to 210 ms      about 0.09 ms per leaf

Both leaves exceed the 1100 byte header limit, so size is the binding
constraint either way and neither leaf avoids a header parameter change.
Falcon-512 is the smaller signature and the faster verify. ML-DSA-44 generates
the key about seventy times faster, signs about nine times faster, and
regenerates a leaf on evolution in microseconds rather than the millisecond to
hundred millisecond range.

Two facts about the Falcon figures matter. The Falcon in PR 1320 is Algorand's
deterministic Falcon-512, not FN-DSA. FN-DSA, the Falcon based signature in
draft FIPS 206, is not finalized and is not compatible with that variant, so a
Falcon KES chosen now commits to a non standard scheme and a later migration.
And because a KES leaf must be deterministic, PR 1320 uses integer emulation of
the floating point Falcon signing needs, which the published literature reports
runs substantially slower than native floating point Falcon, so the Falcon
keygen and signing figures carry that emulation penalty. ML-DSA-44 is finalized
under FIPS 204 today, is integer only by design so it needs no emulation, and
has public ACVP vectors. The size cost is real and stated plainly. The
operational cost, the standard, and the implementation safety favour ML-DSA-44.

Row notes. The Falcon key evolution figures in PR 1320 are from a real
incremental cardano-base implementation. This reference regenerates a leaf key
from its seed, which is the work an evolution step performs on the leaf, so the
comparable quantity given here is the leaf regeneration cost. Per block signing
here is the leaf sign cost, since the sibling verification keys are cached in a
running node exactly as in cardano-base.

## The one governance consequence

An ML-DSA-44 header is about 6 kilobytes. Guardrail MBHS-01 caps the header at
5000 bytes and MBHS-03 requires room for the largest valid header, so this leaf
needs maxBlockHeaderSize raised to about 7000 and MBHS-01 lifted to match. That
is a bounded parameter and guardrail change, not a redesign. A Falcon leaf at
2884 bytes clears 1100 as well, so the same header change is needed for any
lattice leaf, and this proposal scopes it rather than leaving it open.

## Reproduce

    cargo run --release

Prints the sweep, the sizes, and the keygen, sign and verify timings. The
captured run is in run-output.txt. The conformance cases are in
test-vectors.json, 30 cases, 10 valid and 20 reject, across both leaves.
Timings are a single machine release build and are indicative of relative cost,
not a production costing.
