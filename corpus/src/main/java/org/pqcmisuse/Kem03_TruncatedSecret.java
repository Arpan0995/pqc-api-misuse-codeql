package org.pqcmisuse;

import javax.crypto.KEM;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.util.Arrays;

/**
 * PQC-KEM-03: the ML-KEM shared secret is truncated (rather than expanded via a
 * KDF) to fit a key size. Truncation discards secret material and, in hybrid
 * combiners, breaks the security proof that assumes the full secret.
 */
public class Kem03_TruncatedSecret {

    /** BAD: copyOf truncates the 32-byte secret to 16 bytes for AES-128. */
    public SecretKey badTruncatedSecret() throws Exception {
        KEM kem = KEM.getInstance("ML-KEM-768");
        KeyPair kp = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        KEM.Encapsulated e = kem.newEncapsulator(kp.getPublic()).encapsulate();
        byte[] secret = e.key().getEncoded();
        byte[] truncated = Arrays.copyOf(secret, 16);
        return new SecretKeySpec(truncated, "AES");
    }

    /** BAD: copyOfRange takes a slice of the secret as the key. */
    public SecretKey badSlicedSecret() throws Exception {
        KEM kem = KEM.getInstance("ML-KEM-768");
        KeyPair kp = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        KEM.Encapsulated e = kem.newEncapsulator(kp.getPublic()).encapsulate();
        byte[] secret = e.key().getEncoded();
        byte[] half = Arrays.copyOfRange(secret, 0, 16);
        return new SecretKeySpec(half, "AES");
    }

    /** GOOD: KDF expands the full secret to the required length. */
    public SecretKey goodKdfExpandedKey() throws Exception {
        KEM kem = KEM.getInstance("ML-KEM-768");
        KeyPair kp = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        KEM.Encapsulated e = kem.newEncapsulator(kp.getPublic()).encapsulate();
        byte[] full = MessageDigest.getInstance("SHA-256").digest(e.key().getEncoded());
        return new SecretKeySpec(full, 0, 16, "AES");
    }
}
