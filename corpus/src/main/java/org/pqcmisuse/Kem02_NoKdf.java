package org.pqcmisuse;

import javax.crypto.KEM;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;

/**
 * PQC-KEM-02: the raw ML-KEM shared secret is used directly as a symmetric key
 * without passing through a key-derivation function. NIST SP 800-227 and hybrid
 * constructions require a KDF over the shared secret; skipping it forfeits
 * domain separation and safe key expansion.
 */
public class Kem02_NoKdf {

    /** BAD: shared secret fed straight into a SecretKeySpec, no KDF. */
    public SecretKey badRawSecretAsKey() throws Exception {
        KEM kem = KEM.getInstance("ML-KEM-768");
        KeyPair kp = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        KEM.Encapsulated e = kem.newEncapsulator(kp.getPublic()).encapsulate();
        byte[] secret = e.key().getEncoded();
        return new SecretKeySpec(secret, "AES");
    }

    /** BAD: decapsulated raw secret used directly as a MAC key, no KDF. */
    public SecretKey badRawDecapsSecretAsKey(byte[] ciphertext, java.security.PrivateKey sk)
            throws Exception {
        KEM kem = KEM.getInstance("ML-KEM-768");
        SecretKey secret = kem.newDecapsulator(sk).decapsulate(ciphertext);
        return new SecretKeySpec(secret.getEncoded(), "HmacSHA256");
    }

    /** GOOD: shared secret run through a KDF (SHA-256 here) before use. */
    public SecretKey goodKdfDerivedKey() throws Exception {
        KEM kem = KEM.getInstance("ML-KEM-768");
        KeyPair kp = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        KEM.Encapsulated e = kem.newEncapsulator(kp.getPublic()).encapsulate();
        byte[] derived = MessageDigest.getInstance("SHA-256").digest(e.key().getEncoded());
        return new SecretKeySpec(derived, "AES");
    }

    /** GOOD (hard negative): secret expanded through an HMAC-based KDF step. */
    public SecretKey goodHmacKdf() throws Exception {
        KEM kem = KEM.getInstance("ML-KEM-768");
        KeyPair kp = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        KEM.Encapsulated e = kem.newEncapsulator(kp.getPublic()).encapsulate();
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec("kdf-salt".getBytes(), "HmacSHA256"));
        byte[] derived = mac.doFinal(e.key().getEncoded());
        return new SecretKeySpec(derived, "AES");
    }
}
