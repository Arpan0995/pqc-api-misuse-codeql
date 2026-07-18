/**
 * Shared helpers for identifying post-quantum cryptographic API usage in the
 * JCA (java.security / javax.crypto) and BouncyCastle.
 */

import java

/** A call to `KEM.Encapsulated.encapsulation()` -- the public ciphertext. */
predicate kemCiphertextCall(MethodCall ma) {
  ma.getMethod().hasName("encapsulation") and
  ma.getMethod().getDeclaringType().getName() = "Encapsulated"
}

/** A call that yields the KEM shared secret: `Encapsulated.key()` or `Decapsulator.decapsulate()`. */
predicate kemSecretCall(MethodCall ma) {
  (
    ma.getMethod().hasName("key") and
    ma.getMethod().getDeclaringType().getName() = "Encapsulated"
  )
  or
  ma.getMethod().hasName("decapsulate")
}

/** `new SecretKeySpec(key, ...)`: the first argument is the raw key material. */
predicate secretKeySpecKeyArg(Expr keyArg) {
  exists(ClassInstanceExpr cie |
    cie.getConstructedType().getName() = "SecretKeySpec" and
    keyArg = cie.getArgument(0)
  )
}

/** A key-derivation / hashing step whose output legitimately expands keying material. */
predicate kdfCall(MethodCall ma) {
  ma.getMethod().hasName(["digest", "deriveKey", "deriveData", "generateSecret"]) or
  (ma.getMethod().hasName("doFinal") and
   ma.getMethod().getDeclaringType().getName() = "Mac")
}

/** A JCA `Signature` object obtained for a post-quantum algorithm. */
predicate pqcSignatureGetInstance(MethodCall ma) {
  ma.getMethod().hasName("getInstance") and
  ma.getMethod().getDeclaringType().hasQualifiedName("java.security", "Signature") and
  exists(StringLiteral s |
    s = ma.getArgument(0) and
    s.getValue().regexpMatch("(?i)(ML-DSA|SLH-DSA|Dilithium|SPHINCS).*")
  )
}

/** A `getInstance`/algorithm string naming a post-quantum KEM or signature. */
predicate pqcAlgorithmString(StringLiteral s) {
  s.getValue().regexpMatch("(?i)(ML-KEM|ML-DSA|SLH-DSA).*")
}

/** A deprecated pre-standardization BouncyCastle PQC algorithm name. */
predicate deprecatedPqcAlgorithmString(StringLiteral s) {
  s.getValue().regexpMatch("(?i)(Kyber|Dilithium|SPHINCS\\+?|SPHINCSPlus|Falcon).*")
}

/** A reference to a deprecated BouncyCastle pqc.jcajce parameter-spec type. */
predicate deprecatedPqcSpecType(RefType t) {
  t.getPackage().getName() = "org.bouncycastle.pqc.jcajce.spec" and
  t.getName().regexpMatch("(?i)(Kyber|Dilithium|SPHINCS).*")
}
