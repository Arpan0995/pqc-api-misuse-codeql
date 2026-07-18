/**
 * @name PQC-KEM-04: static (reused) ML-KEM key pair
 * @description An ML-KEM key pair stored in a static field is reused across
 *              exchanges, forfeiting forward secrecy. The alert marks the
 *              encapsulation/decapsulation that consumes the long-term key; KEM
 *              key pairs used for key establishment should be ephemeral.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.0
 * @id pqc/kem-static-keypair
 * @tags security post-quantum kem forward-secrecy
 */

import java
import PqcApi
import semmle.code.java.dataflow.DataFlow

/** A static field whose initializer (directly or via a factory) generates an ML-KEM key pair. */
predicate mlkemStaticKeyField(Field f) {
  f.isStatic() and
  f.getType().hasName(["KeyPair", "PrivateKey", "PublicKey"]) and
  (
    mlkemKeyGenInInitializer(f.getInitializer())
    or
    exists(MethodCall factory, Method m |
      factory = f.getInitializer() and
      m = factory.getMethod() and
      exists(MethodCall gen |
        mlkemKeyGenInInitializer(gen) and gen.getEnclosingCallable() = m
      )
    )
  )
}

/** A `generateKeyPair()` on a KeyPairGenerator obtained for ML-KEM. */
predicate mlkemKeyGenInInitializer(MethodCall gen) {
  gen.getMethod().hasName("generateKeyPair") and
  exists(MethodCall getInst |
    getInst.getMethod().hasName("getInstance") and
    getInst.getMethod().getDeclaringType().hasName("KeyPairGenerator") and
    getInst.getArgument(0).(StringLiteral).getValue().regexpMatch("(?i)ML-KEM.*") and
    DataFlow::localFlow(DataFlow::exprNode(getInst), DataFlow::exprNode(gen.getQualifier()))
  )
}

from MethodCall use, Field f
where
  use.getMethod().hasName(["newEncapsulator", "newDecapsulator"]) and
  mlkemStaticKeyField(f) and
  exists(VarAccess va | va.getVariable() = f and va.getParent*() = use.getArgument(0))
select use,
  "PQC-KEM-04: this KEM operation reuses a static ML-KEM key pair ($@); use ephemeral keys.",
  f, f.getName()
