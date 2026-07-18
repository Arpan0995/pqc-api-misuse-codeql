/**
 * @name PQC-KEM-02: KEM shared secret used as a key without a KDF
 * @description The raw ML-KEM shared secret is used directly as a symmetric key
 *              without passing through a key-derivation function, forfeiting
 *              domain separation and safe key expansion.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.0
 * @id pqc/kem-secret-without-kdf
 * @tags security post-quantum kem
 */

import java
import PqcApi
import semmle.code.java.dataflow.DataFlow

/** `getEncoded()` invoked on a KEM shared-secret SecretKey. */
predicate kemSecretBytes(MethodCall getEnc) {
  getEnc.getMethod().hasName("getEncoded") and
  exists(MethodCall secretCall |
    kemSecretCall(secretCall) and
    DataFlow::localFlow(DataFlow::exprNode(secretCall),
      DataFlow::exprNode(getEnc.getQualifier()))
  )
}

from MethodCall secretBytes, Expr keyArg
where
  kemSecretBytes(secretBytes) and
  secretKeySpecKeyArg(keyArg) and
  // value-preserving: a KDF on the path would change the value and not match
  DataFlow::localFlow(DataFlow::exprNode(secretBytes), DataFlow::exprNode(keyArg))
select keyArg,
  "PQC-KEM-02: the raw KEM shared secret (from $@) is used as a key with no KDF.",
  secretBytes, "getEncoded()"
