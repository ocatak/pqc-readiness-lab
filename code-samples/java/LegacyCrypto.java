// Planted findings for code scanners (see code-ground-truth.yaml).
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import javax.crypto.KeyAgreement;

public class LegacyCrypto {
    // JAVA-RSA: RSA key pair generation
    static KeyPair rsaKeys() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(3072);
        return kpg.generateKeyPair();
    }

    // JAVA-ECDSA: ECDSA signature
    static byte[] ecdsaSign(KeyPair kp, byte[] data) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(kp.getPrivate());
        s.update(data);
        return s.sign();
    }

    // JAVA-DH: finite-field Diffie-Hellman key agreement
    static KeyAgreement dh() throws Exception {
        return KeyAgreement.getInstance("DH");
    }
}
