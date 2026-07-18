/**
 * @name PQC-API-01: deprecated pre-standardization PQC API
 * @description Code uses the deprecated BouncyCastle "Kyber"/"Dilithium" names
 *              or their pqc.jcajce parameter specs instead of the FIPS-standard
 *              ML-KEM/ML-DSA algorithms. The round-3 code paths are not FIPS
 *              203/204 conformant and are a migration liability.
 * @kind problem
 * @problem.severity warning
 * @security-severity 3.7
 * @id pqc/deprecated-api
 * @tags security post-quantum maintainability migration
 */

import java
import PqcApi

predicate deprecatedUse(Expr e, string what) {
  // reference to a deprecated pqc.jcajce parameter-spec type
  exists(TypeAccess ta |
    deprecatedPqcSpecType(ta.getType()) and
    e = ta and
    what = ta.getType().getName()
  )
  or
  // getInstance("Kyber"/"Dilithium"/...) with a deprecated algorithm name
  exists(MethodCall ma, StringLiteral s |
    ma.getMethod().hasName("getInstance") and
    s = ma.getArgument(0) and
    deprecatedPqcAlgorithmString(s) and
    e = s and
    what = s.getValue()
  )
}

from Expr e, string what
where deprecatedUse(e, what)
select e,
  "PQC-API-01: deprecated pre-standardization PQC API '" + what +
    "'; migrate to the FIPS-standard ML-KEM/ML-DSA on the unified provider."
