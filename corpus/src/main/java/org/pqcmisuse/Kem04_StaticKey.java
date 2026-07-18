package org.pqcmisuse;

import javax.crypto.KEM;
import java.security.KeyPair;
import java.security.KeyPairGenerator;

/**
 * PQC-KEM-04: a long-term (static) ML-KEM key pair is reused for every key
 * exchange. Reusing the decapsulation key across sessions forfeits forward
 * secrecy -- compromise of the single key exposes all past sessions. Ephemeral
 * KEM key pairs should be generated per exchange.
 */
public class Kem04_StaticKey {

    /** BAD: static field holds a reused ML-KEM key pair. */
    private static final KeyPair STATIC_KP = generate();

    private static KeyPair generate() {
        try {
            return KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** BAD: encapsulates against the reused static public key. */
    public byte[] badReuseStaticKey() throws Exception {
        KEM kem = KEM.getInstance("ML-KEM-768");
        return kem.newEncapsulator(STATIC_KP.getPublic()).encapsulate().encapsulation();
    }

    /** GOOD: a fresh ephemeral key pair is generated for this exchange. */
    public byte[] goodEphemeralKey() throws Exception {
        KeyPair ephemeral = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        KEM kem = KEM.getInstance("ML-KEM-768");
        return kem.newEncapsulator(ephemeral.getPublic()).encapsulate().encapsulation();
    }
}
