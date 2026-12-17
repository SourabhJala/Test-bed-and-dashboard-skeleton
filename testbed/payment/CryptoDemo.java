package payment;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

/**
 * CryptoDemo - Intentionally Vulnerable Payment Cryptography Testbed
 *
 * SECURITY WARNING:
 * This class is part of the CryptoBOM-Guard local testbed and intentionally uses
 * deprecated, cryptographically weak algorithms (DES and 1024-bit RSA) so that
 * Member 1's AST/source-code scanner can detect and inventory them.
 * NEVER use DES or 1024-bit RSA in production payment systems.
 */
public class CryptoDemo {

    // Intentionally weak cipher transformation: DES (56-bit effective key) in ECB mode.
    private static final String WEAK_DES_ALGORITHM = "DES";
    private static final String WEAK_DES_TRANSFORMATION = "DES/ECB/PKCS5Padding";

    // Intentionally weak asymmetric key size: 1024-bit RSA (NIST requires >= 2048 bits).
    private static final String WEAK_RSA_ALGORITHM = "RSA";
    private static final String WEAK_RSA_TRANSFORMATION = "RSA/ECB/PKCS1Padding";
    private static final int WEAK_RSA_KEY_SIZE = 1024;

    public static void main(String[] args) throws Exception {
        System.out.println("=== CryptoBOM-Guard: Payment Service Weak Crypto Testbed ===");
        System.out.println("WARNING: Local security testing only. Do not deploy to production.\n");

        demonstrateDesEncryption();
        System.out.println();
        demonstrateWeakRsa1024();
    }

    /**
     * Demonstrates intentionally weak DES symmetric encryption.
     * Why weak: DES has a 56-bit effective key size (vulnerable to brute-force attacks)
     * and ECB mode leaks patterns across identical plaintext blocks.
     */
    public static void demonstrateDesEncryption() throws Exception {
        String samplePaymentPayload = "TXN-90421|CARD-TEST-4111|AMT-149.99|USD";

        // Detectable JCA call: KeyGenerator.getInstance("DES")
        KeyGenerator desKeyGen = KeyGenerator.getInstance("DES");
        desKeyGen.init(56);
        SecretKey desKey = desKeyGen.generateKey();

        // Detectable JCA call: Cipher.getInstance("DES/ECB/PKCS5Padding")
        Cipher desEncryptCipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        desEncryptCipher.init(Cipher.ENCRYPT_MODE, desKey);
        byte[] encryptedBytes = desEncryptCipher.doFinal(samplePaymentPayload.getBytes(StandardCharsets.UTF_8));

        Cipher desDecryptCipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        desDecryptCipher.init(Cipher.DECRYPT_MODE, desKey);
        byte[] decryptedBytes = desDecryptCipher.doFinal(encryptedBytes);

        System.out.println("[1] Weak Symmetric Cipher: " + WEAK_DES_ALGORITHM + " (56-bit key, ECB mode)");
        System.out.println("    Plaintext : " + samplePaymentPayload);
        System.out.println("    Ciphertext: " + Base64.getEncoder().encodeToString(encryptedBytes));
        System.out.println("    Decrypted : " + new String(decryptedBytes, StandardCharsets.UTF_8));
    }

    /**
     * Demonstrates intentionally weak 1024-bit RSA asymmetric encryption.
     * Why weak: 1024-bit RSA moduli fall below NIST SP 800-57 recommendations (min 2048 bits)
     * and PKCS#1 v1.5 padding is susceptible to Bleichenbacher-style padding oracle attacks.
     */
    public static void demonstrateWeakRsa1024() throws Exception {
        String sampleSessionSecret = "PAY_SESSION_KEY_DEMO_ONLY";

        // Detectable JCA call: KeyPairGenerator.getInstance("RSA") with 1024-bit modulus
        KeyPairGenerator rsaKeyPairGen = KeyPairGenerator.getInstance("RSA");
        rsaKeyPairGen.initialize(1024);
        KeyPair keyPair = rsaKeyPairGen.generateKeyPair();

        PublicKey publicKey = keyPair.getPublic();
        PrivateKey privateKey = keyPair.getPrivate();

        // Detectable JCA call: Cipher.getInstance("RSA/ECB/PKCS1Padding")
        Cipher rsaEncryptCipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        rsaEncryptCipher.init(Cipher.ENCRYPT_MODE, publicKey);
        byte[] encryptedToken = rsaEncryptCipher.doFinal(sampleSessionSecret.getBytes(StandardCharsets.UTF_8));

        Cipher rsaDecryptCipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        rsaDecryptCipher.init(Cipher.DECRYPT_MODE, privateKey);
        byte[] decryptedToken = rsaDecryptCipher.doFinal(encryptedToken);

        System.out.println("[2] Weak Asymmetric Cipher: " + WEAK_RSA_ALGORITHM + " (" + WEAK_RSA_KEY_SIZE + "-bit key)");
        System.out.println("    Plaintext : " + sampleSessionSecret);
        System.out.println("    Ciphertext: " + Base64.getEncoder().encodeToString(encryptedToken));
        System.out.println("    Decrypted : " + new String(decryptedToken, StandardCharsets.UTF_8));
    }
}
