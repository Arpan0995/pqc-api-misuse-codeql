# Findings - A CodeQL Misuse Taxonomy for Post-Quantum Java APIs

Run: July 2026, CodeQL 2.26.1, JDK 24, BouncyCastle 1.85. Raw data:
`alerts.csv`, `precision-recall.csv`.

## The taxonomy and query pack

Eight statically detectable misuse classes for post-quantum Java APIs, each
implemented as a CodeQL query and validated against a labeled corpus:

| id | pattern | severity | novel to PQ? |
|---|---|---|---|
| PQC-KEM-01 | public KEM ciphertext used as a secret key | critical | yes |
| PQC-KEM-02 | raw KEM shared secret used as a key with no KDF | warning | yes |
| PQC-KEM-03 | KEM shared secret truncated, not KDF-expanded | warning | yes |
| PQC-KEM-04 | static/reused ML-KEM key pair (no forward secrecy) | warning | recurs |
| PQC-SIG-01 | signature verify() result ignored | critical | recurs |
| PQC-SIG-02 | predictable RNG drives PQC key generation | critical | recurs |
| PQC-HYB-01 | hybrid exchange silently downgrades to classical | critical | yes |
| PQC-API-01 | deprecated pre-standardization Kyber/Dilithium API | warning | yes |

Five patterns are genuinely new - they exist only because a KEM's outputs are
not a cipher's (KEM-01/02/03), because hybrids can drop their PQ half (HYB-01),
or because of the FIPS standardization churn (API-01). Three are classic misuse
classes (ignored verify, predictable RNG, non-ephemeral keys) that recur
unchanged on the new APIs.

## Validation accuracy

On the labeled corpus (24 sites: 14 positive, 10 negative), the query pack
achieves **precision 1.000, recall 1.000, F1 1.000**:

| pattern | positives | negatives | TP | FP | FN | precision | recall |
|---|---|---|---|---|---|---|---|
| PQC-KEM-01 | 2 | 1 | 2 | 0 | 0 | 1.000 | 1.000 |
| PQC-KEM-02 | 2 | 2 | 2 | 0 | 0 | 1.000 | 1.000 |
| PQC-KEM-03 | 2 | 1 | 2 | 0 | 0 | 1.000 | 1.000 |
| PQC-KEM-04 | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 |
| PQC-SIG-01 | 2 | 2 | 2 | 0 | 0 | 1.000 | 1.000 |
| PQC-SIG-02 | 2 | 1 | 2 | 0 | 0 | 1.000 | 1.000 |
| PQC-HYB-01 | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 |
| PQC-API-01 | 2 | 1 | 2 | 0 | 0 | 1.000 | 1.000 |
| **OVERALL** | **14** | **10** | **14** | **0** | **0** | **1.000** | **1.000** |

The corpus is not trivial: it includes hard positives and hard negatives that
break naive queries.

- **Hard positive (KEM-01):** a ciphertext *hashed* before use as a key. A naive
  value-flow query misses it; the query follows taint through
  `MessageDigest.digest` because a hash of a public value is still public. (An
  earlier version of the query did miss this case - it was the one false
  negative before the taint step was added.)
- **Hard negative (SIG-01):** a `verify()` result *returned* to the caller. It is
  used, not ignored, so the query correctly does not fire.
- **Hard negative (KEM-02):** a shared secret expanded through an HMAC-based KDF.
  Because a KDF changes the value, the value-preserving "no-KDF" query does not
  reach the key sink and correctly does not fire.

## What the queries key on

Two dataflow techniques do most of the work:

1. **Value-preserving `localFlow` as a KDF detector.** For KEM-02, the query
   fires only when the raw secret bytes reach the `SecretKeySpec` unchanged. Any
   KDF on the path (digest, HMAC, HKDF) changes the value, so the flow stops and
   the correct code is spared -- no allow-list of KDF names required.
2. **Taint with an explicit hash step** for KEM-01, so obfuscating the public
   ciphertext through a hash does not evade detection.

The remaining patterns are structural: an ignored `verify()` is a call whose
result is neither branched on, returned, thrown, nor asserted (SIG-01); a silent
downgrade is a classical `KeyAgreement`/`Cipher` inside a `catch` around a KEM
op (HYB-01); a deprecated API is a reference to a `pqc.jcajce.spec` Kyber/
Dilithium type or a `getInstance("Kyber"|"Dilithium"|...)` string (API-01).

## Honest scope

Precision/recall of 1.0 on a corpus authored alongside the queries shows the
queries correctly separate the *intended* patterns, including the hard cases --
it is a validation result, not a generalization claim. The natural and stated
next step is an at-scale mining campaign against independent open-source Java
(GitHub / Maven Central) to measure real-world prevalence and precision, and to
responsibly disclose confirmed critical findings (KEM-01, SIG-01, HYB-01).

## Follow-up work

- At-scale mining: run the pack over the top-N Java repositories and Maven
  artifacts that import ML-KEM/ML-DSA/SLH-DSA APIs; report prevalence and
  manually validated precision.
- Inter-procedural dataflow for wrapper-hidden misuse.
- Additional patterns: missing ML-KEM encapsulation-key validation, SLH-DSA
  context-string domain-separation errors, and nonce/context reuse.
- Contribute the pack to the CodeQL community query set.
