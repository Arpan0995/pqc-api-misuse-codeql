/**
 * @name PQC-KEM-01: KEM ciphertext used as a secret key
 * @description The public KEM encapsulation (ciphertext) flows into secret key
 *              material. The ciphertext is transmitted in the clear; using it as
 *              a key discloses the key to any observer.
 * @kind problem
 * @problem.severity error
 * @security-severity 9.1
 * @id pqc/kem-ciphertext-as-key
 * @tags security post-quantum kem
 */

import java
import PqcApi
import semmle.code.java.dataflow.TaintTracking

/** The ciphertext reaches the key argument directly, or via a hash of it
 *  (hashing a public value does not make it secret). */
predicate ciphertextReachesKey(MethodCall ct, Expr keyArg) {
  kemCiphertextCall(ct) and
  secretKeySpecKeyArg(keyArg) and
  (
    TaintTracking::localTaint(DataFlow::exprNode(ct), DataFlow::exprNode(keyArg))
    or
    // ct -> digest(...) -> key
    exists(MethodCall dg |
      dg.getMethod().hasName("digest") and
      TaintTracking::localTaint(DataFlow::exprNode(ct), DataFlow::exprNode(dg.getAnArgument())) and
      DataFlow::localFlow(DataFlow::exprNode(dg), DataFlow::exprNode(keyArg))
    )
  )
}

from MethodCall ct, Expr keyArg
where ciphertextReachesKey(ct, keyArg)
select keyArg,
  "PQC-KEM-01: the public KEM ciphertext (from $@) is used as secret key material.",
  ct, "encapsulation()"
