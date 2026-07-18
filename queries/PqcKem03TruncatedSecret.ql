/**
 * @name PQC-KEM-03: KEM shared secret truncated
 * @description The ML-KEM shared secret is truncated with Arrays.copyOf /
 *              copyOfRange rather than expanded through a KDF, discarding secret
 *              material and breaking hybrid-combiner security arguments.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.0
 * @id pqc/kem-secret-truncated
 * @tags security post-quantum kem
 */

import java
import PqcApi
import semmle.code.java.dataflow.DataFlow

from MethodCall trunc
where
  trunc.getMethod().hasName(["copyOf", "copyOfRange"]) and
  trunc.getMethod().getDeclaringType().hasQualifiedName("java.util", "Arrays") and
  exists(MethodCall secretCall, MethodCall getEnc |
    kemSecretCall(secretCall) and
    getEnc.getMethod().hasName("getEncoded") and
    DataFlow::localFlow(DataFlow::exprNode(secretCall),
      DataFlow::exprNode(getEnc.getQualifier())) and
    DataFlow::localFlow(DataFlow::exprNode(getEnc),
      DataFlow::exprNode(trunc.getArgument(0)))
  )
select trunc,
  "PQC-KEM-03: the KEM shared secret is truncated here instead of expanded via a KDF."
