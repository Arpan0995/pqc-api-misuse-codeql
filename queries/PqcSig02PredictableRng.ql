/**
 * @name PQC-SIG-02: predictable randomness for PQC key generation
 * @description A SecureRandom pinned to a fixed seed (constructor seed or
 *              setSeed) drives post-quantum key generation, making the private
 *              key predictable.
 * @kind problem
 * @problem.severity error
 * @security-severity 8.1
 * @id pqc/predictable-rng
 * @tags security post-quantum randomness
 */

import java
import PqcApi
import semmle.code.java.dataflow.DataFlow

/** A SecureRandom whose stream is pinned by a fixed seed. */
predicate seededSecureRandom(Expr randomSource) {
  // new SecureRandom(seedBytes)
  exists(ClassInstanceExpr cie |
    cie.getConstructedType().hasName("SecureRandom") and
    cie.getNumArgument() = 1 and
    randomSource = cie
  )
  or
  // r.setSeed(constant): the receiver becomes pinned
  exists(MethodCall set |
    set.getMethod().hasName("setSeed") and
    set.getMethod().getDeclaringType().hasName("SecureRandom") and
    randomSource.(VarAccess).getVariable() = set.getQualifier().(VarAccess).getVariable()
  )
}

/** A KeyPairGenerator.initialize(..., random) for a PQC algorithm. */
predicate pqcKeygenWithRandom(MethodCall init, Expr randomArg) {
  init.getMethod().hasName("initialize") and
  init.getMethod().getDeclaringType().hasName("KeyPairGenerator") and
  randomArg = init.getArgument(init.getNumArgument() - 1) and
  exists(MethodCall getInst |
    getInst.getMethod().hasName("getInstance") and
    getInst.getMethod().getDeclaringType().hasName("KeyPairGenerator") and
    getInst.getArgument(0).(StringLiteral).getValue().regexpMatch("(?i)(ML-KEM|ML-DSA|SLH-DSA).*") and
    DataFlow::localFlow(DataFlow::exprNode(getInst), DataFlow::exprNode(init.getQualifier()))
  )
}

from MethodCall init, Expr randomArg, Expr seeded
where
  pqcKeygenWithRandom(init, randomArg) and
  seededSecureRandom(seeded) and
  DataFlow::localFlow(DataFlow::exprNode(seeded), DataFlow::exprNode(randomArg))
select init,
  "PQC-SIG-02: post-quantum key generation is driven by a fixed-seed random source ($@).",
  seeded, "predictable SecureRandom"
