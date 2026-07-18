# pqc-api-misuse-codeql

**The CryptoLint successor for post-quantum APIs.** A misuse taxonomy for the
post-quantum cryptographic APIs now shipping in JDK 24 and BouncyCastle
(ML-KEM / ML-DSA / SLH-DSA), encoded as a CodeQL query pack and validated
against a labeled Java corpus.

## Why

A decade of research (CryptoLint, CogniCrypt, CryptoGuard, MASC) showed that
most Java crypto vulnerabilities are *misuse* of correct libraries. Post-quantum
APIs are now in the hands of ordinary developers and bring failure modes with no
classical analogue: a KEM is not a public-key cipher, its shared secret is
keying material rather than a key, hybrid constructions can silently drop their
post-quantum half, and a wave of pre-standardization "Kyber"/"Dilithium" code is
now deprecated. This project characterizes those misuse classes and ships
queries that detect them.

## The taxonomy (8 patterns)

| id | pattern | severity |
|---|---|---|
| PQC-KEM-01 | public KEM ciphertext used as a secret key | critical |
| PQC-KEM-02 | raw KEM shared secret used as a key with no KDF | warning |
| PQC-KEM-03 | KEM shared secret truncated instead of KDF-expanded | warning |
| PQC-KEM-04 | static / reused ML-KEM key pair (no forward secrecy) | warning |
| PQC-SIG-01 | signature verify() result ignored | critical |
| PQC-SIG-02 | predictable RNG drives PQC key generation | critical |
| PQC-HYB-01 | hybrid exchange silently downgrades to classical | critical |
| PQC-API-01 | deprecated pre-standardization Kyber/Dilithium API | warning |

Five are genuinely new to post-quantum APIs; three are classic misuse classes
that recur unchanged. Details and severities: [docs/EXPERIMENT-DESIGN.md](docs/EXPERIMENT-DESIGN.md).

## Validation result

On a labeled corpus of 24 sites (14 positive, 10 negative, including hard
positives and hard negatives that break naive queries), the pack achieves
**precision 1.000, recall 1.000, F1 1.000** ([results/precision-recall.csv](results/precision-recall.csv),
[results/FINDINGS.md](results/FINDINGS.md)). The corpus is not trivial — e.g. a
KEM ciphertext hashed before misuse (a hard positive the query follows taint to
catch) and a shared secret run through an HMAC KDF (a hard negative the query
correctly spares).

This is a *validation* result: 1.0 on a corpus authored with the queries shows
they correctly separate the intended patterns, not that they generalize.
At-scale mining of independent open-source code is the stated next step.

## What's here

```
queries/     CodeQL query pack (8 .ql + PqcApi.qll + qlpack.yml)
corpus/      labeled Java corpus (bad*/good* methods) + build.sh
scripts/     analyze.sh (build DB, run pack, score) + score.py
results/     alerts.csv, precision-recall.csv, FINDINGS.md
```

## Run it

Requires the [CodeQL CLI](https://github.com/github/codeql-action/releases)
(codeql-bundle) on PATH, JDK 24, and BouncyCastle 1.85 in the local Maven repo.

```bash
./scripts/analyze.sh
```

This builds a CodeQL database over the corpus (`--build-mode=none`), runs the
query pack, and prints the precision/recall table.

## Related work in this series

- [pqc-provider-differential](https://github.com/Arpan0995/pqc-provider-differential) —
  differential conformance of the same FIPS 203/204/205 providers
- [pqc-decode-fuzzing](https://github.com/Arpan0995/pqc-decode-fuzzing) —
  decode/verify robustness fuzzing of the PQC providers
- [pqc-jose-token-limits](https://github.com/Arpan0995/pqc-jose-token-limits) —
  PQ signatures vs the token plumbing of web backends
- [pqc-hbs-state-management](https://github.com/Arpan0995/pqc-hbs-state-management) —
  XMSS/LMS state management under faults

## License

Apache-2.0
