package org.pqcmisuse;

import javax.crypto.KEM;
import javax.crypto.KeyAgreement;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;

/**
 * PQC-HYB-01: a hybrid key exchange catches a failure in the post-quantum branch
 * and silently continues with the classical branch alone. The connection then
 * offers only classical security while appearing to be hybrid -- a silent
 * downgrade that a network attacker can force by disrupting the PQ exchange.
 */
public class Hyb01_SilentDowngrade {

    /** BAD: ML-KEM failure is swallowed; code proceeds with ECDH only. */
    public byte[] badSilentDowngrade(PublicKey kemPub, KeyPair ecKp, PublicKey peerEc) {
        try {
            KEM kem = KEM.getInstance("ML-KEM-768");
            return kem.newEncapsulator(kemPub).encapsulate().encapsulation();
        } catch (Exception pqFailed) {
            // fall back to classical-only -- silent downgrade
            try {
                KeyAgreement ka = KeyAgreement.getInstance("ECDH");
                ka.init(ecKp.getPrivate());
                ka.doPhase(peerEc, true);
                return ka.generateSecret();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }
    }

    /** GOOD: both secrets are always combined; no branch can drop the PQ half. */
    public byte[] goodHybridCombine(PublicKey kemPub, KeyPair ecKp, PublicKey peerEc)
            throws Exception {
        KEM kem = KEM.getInstance("ML-KEM-768");
        byte[] pqSecret = kem.newEncapsulator(kemPub).encapsulate().key().getEncoded();

        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(ecKp.getPrivate());
        ka.doPhase(peerEc, true);
        byte[] classicalSecret = ka.generateSecret();

        byte[] combined = new byte[pqSecret.length + classicalSecret.length];
        System.arraycopy(pqSecret, 0, combined, 0, pqSecret.length);
        System.arraycopy(classicalSecret, 0, combined, pqSecret.length, classicalSecret.length);
        return combined;
    }

    private KeyPair ecKeyPair() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        return kpg.generateKeyPair();
    }
}
