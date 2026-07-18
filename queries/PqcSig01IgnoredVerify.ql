/**
 * @name PQC-SIG-01: signature verification result ignored
 * @description The boolean returned by Signature.verify() for a post-quantum
 *              signature is discarded or never used in a security decision, so an
 *              invalid signature is silently accepted.
 * @kind problem
 * @problem.severity error
 * @security-severity 9.3
 * @id pqc/sig-verify-result-ignored
 * @tags security post-quantum signature authentication
 */

import java
import PqcApi
import semmle.code.java.dataflow.DataFlow

/** A `verify(...)` call on a Signature object obtained for a post-quantum algorithm. */
predicate signatureVerifyCall(MethodCall ma) {
  ma.getMethod().hasName("verify") and
  ma.getMethod().getDeclaringType().hasQualifiedName("java.security", "Signature") and
  exists(MethodCall getInst |
    pqcSignatureGetInstance(getInst) and
    DataFlow::localFlow(DataFlow::exprNode(getInst), DataFlow::exprNode(ma.getQualifier()))
  )
}

/** The verify result is used in a branch, throw, or return that gates behaviour. */
predicate resultUsedForDecision(MethodCall verify) {
  // used directly as a statement -> not used at all (the bad, discarded case is the negation)
  exists(Expr e | e = verify and controlsDecision(e))
  or
  exists(Variable v, VarAccess use |
    verify = v.getAnAssignedValue() and
    use = v.getAnAccess() and
    controlsDecision(use)
  )
}

/** Whether an expression is consumed by a condition, negation, return, or throw. */
predicate controlsDecision(Expr e) {
  exists(IfStmt s | s.getCondition() = e.getParent*())
  or
  exists(ConditionalExpr c | c.getCondition() = e.getParent*())
  or
  exists(ReturnStmt r | r.getExpr() = e.getParent*())
  or
  exists(ThrowStmt t | t.getExpr() = e.getParent*())
  or
  exists(LogNotExpr n | n.getExpr() = e.getParent*())
  or
  exists(WhileStmt w | w.getCondition() = e.getParent*())
  or
  exists(AssertStmt a | a.getExpr() = e.getParent*())
}

from MethodCall verify
where
  signatureVerifyCall(verify) and
  not resultUsedForDecision(verify)
select verify,
  "PQC-SIG-01: the result of this post-quantum signature verify() is ignored; forgeries are accepted."
