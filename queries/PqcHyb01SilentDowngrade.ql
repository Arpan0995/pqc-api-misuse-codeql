/**
 * @name PQC-HYB-01: hybrid key exchange silently downgrades to classical
 * @description A post-quantum KEM operation is wrapped in a catch clause whose
 *              handler proceeds with a classical key agreement alone, so a forced
 *              PQ failure silently drops the connection to classical-only security.
 * @kind problem
 * @problem.severity error
 * @security-severity 7.4
 * @id pqc/hybrid-silent-downgrade
 * @tags security post-quantum hybrid downgrade
 */

import java
import PqcApi

/** A KEM operation (encapsulate/decapsulate/newEncapsulator) inside the try block. */
predicate pqcOpInTry(TryStmt t) {
  exists(MethodCall ma |
    ma.getMethod().hasName(["encapsulate", "decapsulate", "newEncapsulator", "newDecapsulator"]) and
    ma.getEnclosingStmt().getEnclosingStmt*() = t.getBlock()
  )
}

/** A classical key-agreement / cipher used inside a catch handler. */
predicate classicalFallbackInCatch(CatchClause c) {
  exists(MethodCall ma |
    ma.getMethod().hasName("getInstance") and
    ma.getMethod().getDeclaringType().hasName(["KeyAgreement", "Cipher"]) and
    ma.getArgument(0).(StringLiteral).getValue().regexpMatch("(?i)(ECDH|DH|ECDSA|RSA|X25519|X448).*") and
    ma.getEnclosingStmt().getEnclosingStmt*() = c.getBlock()
  )
}

from TryStmt t, CatchClause c
where
  pqcOpInTry(t) and
  c = t.getACatchClause() and
  classicalFallbackInCatch(c)
select c,
  "PQC-HYB-01: a post-quantum KEM failure is caught and handled with a classical key agreement, a silent downgrade."
