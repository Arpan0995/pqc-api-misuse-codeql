package org.pqcmisuse;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;

/**
 * PQC-SIG-02: a predictable random source (a seeded SecureRandom or
 * java.util.Random) drives post-quantum key generation. A predictable seed
 * makes the generated ML-DSA / ML-KEM private key predictable, defeating the
 * scheme entirely.
 */
public class Sig02_PredictableRng {

    /** BAD: SecureRandom constructed with a fixed seed drives ML-DSA keygen. */
    public KeyPair badSeededSecureRandom() throws Exception {
        SecureRandom rng = new SecureRandom(new byte[]{1, 2, 3, 4});
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-DSA-65");
        kpg.initialize(null, rng);
        return kpg.generateKeyPair();
    }

    /** BAD: a SecureRandom pinned to a fixed seed drives ML-KEM keygen. */
    public KeyPair badFixedSeed() throws Exception {
        SecureRandom rng = new SecureRandom();
        rng.setSeed(42L);                       // fixed seed -> predictable stream
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-KEM-768");
        kpg.initialize(null, rng);
        return kpg.generateKeyPair();
    }

    /** GOOD: a default, properly seeded SecureRandom is used. */
    public KeyPair goodDefaultSecureRandom() throws Exception {
        SecureRandom rng = new SecureRandom();
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-DSA-65");
        kpg.initialize(null, rng);
        return kpg.generateKeyPair();
    }
}
