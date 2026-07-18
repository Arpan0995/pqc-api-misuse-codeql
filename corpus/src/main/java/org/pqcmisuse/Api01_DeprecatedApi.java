package org.pqcmisuse;

import org.bouncycastle.pqc.jcajce.spec.DilithiumParameterSpec;
import org.bouncycastle.pqc.jcajce.spec.KyberParameterSpec;

import java.security.KeyPair;
import java.security.KeyPairGenerator;

/**
 * PQC-API-01: the deprecated pre-standardization BouncyCastle API (the "Kyber"
 * and "Dilithium" names and their pqc.jcajce parameter specs) is used instead
 * of the FIPS-standardized "ML-KEM"/"ML-DSA" algorithms on the unified provider.
 * The deprecated round-3 code paths are not FIPS 203/204 conformant and will be
 * removed; code on them is both non-conformant and a migration liability.
 */
public class Api01_DeprecatedApi {

    /** BAD: deprecated KyberParameterSpec / "Kyber" algorithm. */
    public KeyPair badKyberSpec() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Kyber", "BCPQC");
        kpg.initialize(KyberParameterSpec.kyber768);
        return kpg.generateKeyPair();
    }

    /** BAD: deprecated DilithiumParameterSpec / "Dilithium" algorithm. */
    public KeyPair badDilithiumSpec() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Dilithium", "BCPQC");
        kpg.initialize(DilithiumParameterSpec.dilithium3);
        return kpg.generateKeyPair();
    }

    /** GOOD: the FIPS-standard ML-KEM name on the unified provider. */
    public KeyPair goodStandardName() throws Exception {
        return KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
    }
}
