# Experiment Design — A CodeQL Misuse Taxonomy for Post-Quantum Java APIs

## Motivation

A decade of research (CryptoLint, CogniCrypt, CryptoGuard, MASC) established that
most cryptographic vulnerabilities in Java are *misuse* of correct libraries, not
defects in the libraries themselves. With JDK 24 and BouncyCastle now exposing
ML-KEM, ML-DSA, and SLH-DSA to ordinary developers, a new misuse era is
beginning — and it introduces failure modes with no classical analogue: a KEM is
not a public-key cipher, its shared secret is keying material rather than a key,
hybrid constructions can silently drop their post-quantum half, and a wave of
pre-standardization "Kyber"/"Dilithium" code is now deprecated. This project
defines the first misuse taxonomy for post-quantum Java APIs, encodes each class
as a CodeQL query, and validates the query pack against a labeled corpus.

## Research questions

- **RQ1 (taxonomy):** What are the recurring, statically detectable misuse
  classes specific to post-quantum KEM and signature APIs in Java?
- **RQ2 (detection):** Can each class be expressed as a CodeQL query that
  distinguishes real misuse from its correct counterpart?
- **RQ3 (accuracy):** What precision and recall does the query pack achieve on a
  labeled validation corpus that includes hard positives and hard negatives?

## The taxonomy (8 patterns)

| id | pattern | severity | class |
|---|---|---|---|
| PQC-KEM-01 | public KEM ciphertext used as secret key material | critical | KEM confusion |
| PQC-KEM-02 | raw KEM shared secret used as a key without a KDF | weakness | key derivation |
| PQC-KEM-03 | KEM shared secret truncated instead of KDF-expanded | weakness | key derivation |
| PQC-KEM-04 | static (reused) ML-KEM key pair, no ephemerality | weakness | forward secrecy |
| PQC-SIG-01 | signature verification result ignored | critical | authentication |
| PQC-SIG-02 | predictable RNG drives PQC key generation | critical | randomness |
| PQC-HYB-01 | hybrid exchange silently downgrades to classical | critical | downgrade |
| PQC-API-01 | deprecated pre-standardization "Kyber"/"Dilithium" API | maintainability | migration |

Several have no classical analogue (KEM-01/02/03 arise only because a KEM's
outputs differ from a cipher's; HYB-01 is specific to PQ/classical hybrids;
API-01 to the FIPS standardization churn); the rest (SIG-01/02, KEM-04) are
classical misuse classes that recur, unchanged in shape, on the new APIs.

## The corpus

For each pattern the corpus provides `bad*` methods (true-positive sites that
should be flagged) and `good*` methods (true-negative sites that must not be).
Ground truth is encoded in the method-name prefix, so scoring is fully
automatic. The corpus deliberately includes:

- **hard positives** that evade a naive query — e.g. a KEM ciphertext *hashed*
  before use as a key (hashing a public value does not make it secret), which
  requires the query to follow taint through `MessageDigest.digest`;
- **hard negatives** that superficially resemble misuse but are correct — e.g. a
  verification result *returned* to the caller (used, not ignored), and a shared
  secret expanded through an HMAC-based KDF (value changes, so a
  value-preserving "no-KDF" query must not fire).

The corpus is 8 files / 24 labeled sites (14 positive, 10 negative), compiled
against BouncyCastle 1.85 and JDK 24.

## Method

CodeQL 2.26 builds a database from the corpus (`--build-mode=none`). The query
pack runs, emitting CSV alerts; `scripts/score.py` attributes each alert to its
enclosing method by line number, labels it from the method-name prefix, and
computes per-pattern and overall precision, recall, and F1.

The queries are name- and dataflow-based. Two techniques recur: value-preserving
`DataFlow::localFlow` distinguishes "used directly" from "transformed by a KDF"
(a KDF changes the value, so the flow does not reach the sink), and
`TaintTracking::localTaint` with an explicit `digest` step catches the
hash-obfuscated ciphertext-as-key case.

## Threats to validity

- **Self-built corpus.** Precision/recall of 1.0 on a corpus authored alongside
  the queries demonstrates that the queries correctly separate the *intended*
  good/bad patterns (including the hard cases), not that they generalize to
  arbitrary code. This is a validation suite in the CryptoBench/MASC tradition;
  measuring precision on independent, at-scale open-source code is the explicit
  next step and requires a large mining campaign.
- **Static-analysis limits.** Inter-procedural and reflective misuse, and misuse
  hidden behind wrappers, are out of scope for the local-dataflow queries here;
  the hash-obfuscation hard positive shows the queries can be extended per known
  evasion, but adversarial obfuscation is unbounded.
- **Library specificity.** API-01 targets BouncyCastle's deprecated names; other
  providers' deprecated surfaces would need their own patterns. The KEM/SIG
  patterns are JCA-level and provider-independent.
- **Severity/precision framing.** KDF-related patterns (KEM-02) reflect current
  best practice (NIST SP 800-227 ipd); a project that deliberately uses the raw
  ML-KEM secret where the spec permits it would be a benign match, so KEM-02 is
  a warning, not an error.
