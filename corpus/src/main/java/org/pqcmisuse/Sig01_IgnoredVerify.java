package org.pqcmisuse;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Signature;

/**
 * PQC-SIG-01: the boolean result of Signature.verify() is discarded, so an
 * invalid ML-DSA / SLH-DSA signature is silently treated as valid. The most
 * dangerous authentication bug there is, and identical in shape to the classic
 * ECDSA/RSA version -- but now on post-quantum verifiers.
 */
public class Sig01_IgnoredVerify {

    /** BAD: verify() called as a statement; return value ignored. */
    public void badIgnoredVerify(PublicKey pk, byte[] msg, byte[] sig) throws Exception {
        Signature v = Signature.getInstance("ML-DSA-65");
        v.initVerify(pk);
        v.update(msg);
        v.verify(sig);            // result discarded -- forgery accepted
        process(msg);
    }

    /** BAD: verify() result assigned but never checked. */
    public void badUncheckedResult(PublicKey pk, byte[] msg, byte[] sig) throws Exception {
        Signature v = Signature.getInstance("SLH-DSA-SHA2-128S");
        v.initVerify(pk);
        v.update(msg);
        boolean ok = v.verify(sig);
        process(msg);             // 'ok' never influences control flow
    }

    /** GOOD: verify() result gates the security decision. */
    public void goodCheckedVerify(PublicKey pk, byte[] msg, byte[] sig) throws Exception {
        Signature v = Signature.getInstance("ML-DSA-65");
        v.initVerify(pk);
        v.update(msg);
        if (!v.verify(sig)) {
            throw new SecurityException("invalid signature");
        }
        process(msg);
    }

    /** GOOD (hard negative): result is returned to the caller, i.e. used. */
    public boolean goodReturnedResult(PublicKey pk, byte[] msg, byte[] sig) throws Exception {
        Signature v = Signature.getInstance("ML-DSA-65");
        v.initVerify(pk);
        v.update(msg);
        return v.verify(sig);
    }

    private void process(byte[] msg) {
        // act on the authenticated message
    }
}
