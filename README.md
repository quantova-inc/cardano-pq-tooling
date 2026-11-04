# Quantova Cardano post quantum tooling

Tooling and conformance evidence for the Cardano CIP-0206 post quantum
signature verification builtins, the ML-DSA and SLH-DSA schemes from FIPS 204
and FIPS 205.

## verify-cip0206.py

Checks every vector in the CIP-0206 test-vectors.json against a stock OpenSSL
that ships ML-DSA and SLH-DSA, so it confirms the whole set independently of
our own code. It reads test-vectors.json from a path you pass, from the
current directory, or it fetches the copy in the CIP branch. Run it with

    python3 verify-cip0206.py path/to/test-vectors.json

It confirms that every genuine signature verifies, every tampered or
mismatched case fails, every encoding has the right layout, and every
malformed object is refused, and it exits nonzero if any case is wrong. A
clean run reports thirty two passed and zero failed. OpenSSL 3.5 or newer is
needed for the post quantum algorithms.

## acvp

The official NIST ACVP known answer vectors for the four schemes CIP-0206
covers, ML-DSA-44, ML-DSA-65, ML-DSA-87 and SLH-DSA-SHA2-128s, taken from
usnistgov/ACVP-Server, with verify-acvp.py confirming the verification
behaviour case for case against a stock OpenSSL. This is the standards
conformance evidence cited by the CIP.
