package org.pqcmisuse;

import javax.crypto.KEM;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;

/**
 * PQC-KEM-01: the public encapsulation (ciphertext) is used as secret key
 * material. The ciphertext is transmitted in the clear; using it as a key is a
 * catastrophic confusion of the public and secret KEM outputs.
 */
public class Kem01_CiphertextAsKey {

    /** BAD: SecretKeySpec built from encapsulation() -- the public ciphertext. */
    public SecretKey badCiphertextAsAesKey() throws Exception {
        KEM kem = KEM.getInstance("ML-KEM-768");
        KeyPair kp = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        KEM.Encapsulated e = kem.newEncapsulator(kp.getPublic()).encapsulate();
        byte[] ciphertext = e.encapsulation();
        return new SecretKeySpec(ciphertext, "AES");
    }

    /** BAD: ciphertext hashed then used as key -- still the public value. */
    public SecretKey badHashedCiphertextAsKey() throws Exception {
        KEM kem = KEM.getInstance("ML-KEM-768");
        KeyPair kp = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        KEM.Encapsulated e = kem.newEncapsulator(kp.getPublic()).encapsulate();
        byte[] material = MessageDigest.getInstance("SHA-256").digest(e.encapsulation());
        return new SecretKeySpec(material, "AES");
    }

    /** GOOD: the shared secret key() is used; the ciphertext is only transmitted. */
    public SecretKey goodSecretAsKey() throws Exception {
        KEM kem = KEM.getInstance("ML-KEM-768");
        KeyPair kp = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        KEM.Encapsulated e = kem.newEncapsulator(kp.getPublic()).encapsulate();
        transmit(e.encapsulation());   // ciphertext goes on the wire
        byte[] material = MessageDigest.getInstance("SHA-256").digest(e.key().getEncoded());
        return new SecretKeySpec(material, "AES");
    }

    private void transmit(byte[] wire) {
        // send ciphertext to the peer
    }
}
