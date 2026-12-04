package com.example.crypto;

import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import javax.security.auth.DestroyFailedException;

/**
 * 40 static-analysis fixtures for java.security.PrivateKey.
 *
 * PrivateKey is an interface, not a concrete factory class.
 * These are scanner fixtures, not a runnable JUnit suite.
 * DO NOT use intentionally insecure cases in production.
 *
 * Expectations target Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * The inspected PrivateKey rule models:
 * - ORDER: GetEnc*
 * - REQUIRES: generatedPrivkey[this]
 * - ENSURES: preparedKeyMaterial[keyMaterial] after getEncoded()
 *
 * Consequently:
 * - Exporting zero times or repeatedly is allowed.
 * - No initialization, finalization, or destruction event is required.
 * - getAlgorithm(), getFormat(), destroy(), and isDestroyed() are not modeled.
 * - The rule does not independently validate algorithms, key sizes, DER
 *   contents, logging, or use of exported bytes as another kind of key.
 *
 * Related KeyPairGenerator, KeyPair, Key, KeyFactory, Signature, Cipher, and
 * SecretKeySpec rules are exercised where appropriate.
 *
 * The pinned JCA rules directory has no PKCS8EncodedKeySpec rule. Therefore,
 * constructing that specification does not establish the speccedKey
 * predicate required by KeyFactory.generatePrivate(), even when its bytes
 * came from an approved private key.
 *
 * Assumptions:
 * - Generated-key cases use standard OpenJDK RSA, EC, and DSA providers.
 * - Generated keys are exportable and return non-null PKCS#8 encodings.
 * - External arguments are non-null and runtime-compatible unless stated.
 * - External keys deliberately lack analyzer provenance. This is not proof
 *   that those keys are cryptographically weak.
 *
 * "NO ISSUE" means no finding expected under the inspected rules, not that
 * an entire operation is production-ready.
 *
 * CC annotations identify inferred primary diagnostics. Compilation and
 * scanning were not performed. Additional findings, inherited-interface
 * reporting, predicate propagation, and path precision require validation.
 */
public class PrivateKeyTests {

    // =========================================================================
    // SECTION 1: BASE CASES AND INTERFACE BEHAVIOR
    // =========================================================================

    /** 01. Export a generated 3072-bit RSA private key - NO ISSUE. */
    public byte[] test01GeneratedRsa3072Encoding()
            throws GeneralSecurityException {
        PrivateKey privateKey = newRsaPrivateKey();
        return privateKey.getEncoded();
    }

    /** 02. Export a generated 4096-bit RSA private key - NO ISSUE. */
    public byte[] test02GeneratedRsa4096Encoding()
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(4096);

        KeyPair pair = generator.generateKeyPair();
        PrivateKey privateKey = pair.getPrivate();
        return privateKey.getEncoded();
    }

    /** 03. Export a generated 256-bit EC private key - NO ISSUE. */
    public byte[] test03GeneratedEcEncoding()
            throws GeneralSecurityException {
        KeyPair pair = newEcKeyPair();
        PrivateKey privateKey = pair.getPrivate();
        return privateKey.getEncoded();
    }

    /** 04. Export a generated 3072-bit DSA private key - NO ISSUE. */
    public byte[] test04GeneratedDsaEncoding()
            throws GeneralSecurityException {
        KeyPair pair = newDsaKeyPair();
        PrivateKey privateKey = pair.getPrivate();
        return privateKey.getEncoded();
    }

    /**
     * 05. Metadata-only access to an external key - NO ISSUE.
     * Neither getter is a modeled GetEnc event.
     */
    public String test05ExternalKeyMetadataOnly(PrivateKey externalKey) {
        return externalKey.getAlgorithm() + ":" + externalKey.getFormat();
    }

    /**
     * 06. Repeated encoding of the same generated key - NO ISSUE.
     * GetEnc* permits consecutive getEncoded() calls.
     */
    public boolean test06RepeatedEncoding()
            throws GeneralSecurityException {
        PrivateKey privateKey = newRsaPrivateKey();

        byte[] first = privateKey.getEncoded();
        byte[] second = privateKey.getEncoded();
        return Arrays.equals(first, second);
    }

    /** 07. Export through a PrivateKey alias - NO ISSUE. */
    public boolean test07PrivateKeyAlias()
            throws GeneralSecurityException {
        PrivateKey original = newRsaPrivateKey();
        PrivateKey alias = original;

        byte[] throughAlias = alias.getEncoded();
        byte[] throughOriginal = original.getEncoded();
        return Arrays.equals(throughAlias, throughOriginal);
    }

    /**
     * 08. Export through the parent Key interface - NO ISSUE.
     * Key.crysl accepts generatedPrivkey as approved provenance.
     */
    public byte[] test08ParentKeyInterfaceAlias()
            throws GeneralSecurityException {
        PrivateKey privateKey = newRsaPrivateKey();
        Key alias = privateKey;
        return alias.getEncoded();
    }

    /**
     * 09. Export through the specialized RSA interface - NO ISSUE.
     * The cast does not create a different key.
     */
    public boolean test09RsaPrivateKeySubtype()
            throws GeneralSecurityException {
        PrivateKey privateKey = newRsaPrivateKey();
        RSAPrivateKey rsaPrivateKey = (RSAPrivateKey) privateKey;

        byte[] encoding = rsaPrivateKey.getEncoded();
        return rsaPrivateKey.getModulus().bitLength() == 3072
                && encoding.length > 0;
    }

    // =========================================================================
    // SECTION 2: INTERPROCEDURAL AND DOWNSTREAM VALID CASES
    // =========================================================================

    /** 10. Private key returned by a helper and exported by caller - NO ISSUE. */
    public byte[] test10PrivateKeyReturnedByHelper()
            throws GeneralSecurityException {
        PrivateKey privateKey = createGeneratedPrivateKey();
        return privateKey.getEncoded();
    }

    /** 11. Generated key exported inside a helper - NO ISSUE. */
    public byte[] test11EncodingPerformedByHelper()
            throws GeneralSecurityException {
        PrivateKey privateKey = newRsaPrivateKey();
        return encodeGeneratedPrivateKey(privateKey);
    }

    /**
     * 12. Field-stored key exported through another helper - NO ISSUE.
     * The holder is local to this fixture invocation.
     */
    public byte[] test12FieldStoredGeneratedKey()
            throws GeneralSecurityException {
        PrivateKeyHolder holder = new PrivateKeyHolder();
        holder.privateKey = newRsaPrivateKey();

        return encodeStoredGeneratedKey(holder);
    }

    /**
     * 13. Reconstruct a KeyPair from approved components - NO ISSUE.
     * Both supplied components originate from the same generated pair.
     */
    public byte[] test13ReconstructedKeyPair()
            throws GeneralSecurityException {
        KeyPair original = newRsaKeyPair();

        KeyPair reconstructed =
                new KeyPair(original.getPublic(), original.getPrivate());

        PrivateKey privateKey = reconstructed.getPrivate();
        return privateKey.getEncoded();
    }

    /**
     * 14. RSA signing and verification without exporting the private key -
     * NO ISSUE. getEncoded() is not required before signing.
     */
    public boolean test14RsaSigningWithoutExport(byte[] message)
            throws GeneralSecurityException {
        KeyPair pair = newRsaKeyPair();
        PrivateKey privateKey = pair.getPrivate();

        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(privateKey);
        signer.update(message);
        byte[] encodedSignature = signer.sign();

        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(pair.getPublic());
        verifier.update(message);
        return verifier.verify(encodedSignature);
    }

    /**
     * 15. ECDSA signing of an empty message - NO ISSUE.
     * The explicit empty-array update satisfies Signature's Update+ order.
     */
    public byte[] test15EcdsaEmptyMessageWithoutExport()
            throws GeneralSecurityException {
        KeyPair pair = newEcKeyPair();
        PrivateKey privateKey = pair.getPrivate();

        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(privateKey);
        signer.update(new byte[0]);
        return signer.sign();
    }

    /**
     * 16. RSA-OAEP round trip using the private key for decryption - NO ISSUE.
     * SHA-256 is explicitly selected for both OAEP and MGF1.
     */
    public boolean test16RsaOaepDecryptionWithoutExport()
            throws GeneralSecurityException {
        KeyPair pair = newRsaKeyPair();
        PrivateKey privateKey = pair.getPrivate();
        OAEPParameterSpec parameters = oaepSha256Parameters();
        byte[] plaintext = new byte[] {1, 2, 3, 4};

        Cipher encryptor =
                Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        encryptor.init(Cipher.ENCRYPT_MODE, pair.getPublic(), parameters);
        byte[] ciphertext = encryptor.doFinal(plaintext);

        Cipher decryptor =
                Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        decryptor.init(Cipher.DECRYPT_MODE, privateKey, parameters);

        return Arrays.equals(plaintext, decryptor.doFinal(ciphertext));
    }

    // =========================================================================
    // SECTION 3: VALID CONTROL FLOW AND EDGE CASES
    // =========================================================================

    /**
     * 17. Both branches supply approved private keys - NO ISSUE.
     * PrivateKey's rule imposes no algorithm constraint on getEncoded().
     */
    public byte[] test17BothBranchesGenerated(boolean useRsa)
            throws GeneralSecurityException {
        PrivateKey privateKey;

        if (useRsa) {
            privateKey = newRsaPrivateKey();
        } else {
            privateKey = newEcKeyPair().getPrivate();
        }

        return privateKey.getEncoded();
    }

    /**
     * 18. Export loop may execute zero times - NO ISSUE.
     * Unlike a finalization-based API, PrivateKey permits zero GetEnc events.
     */
    public byte[][] test18OptionalEncodingLoop(int exports)
            throws GeneralSecurityException {
        if (exports < 0) {
            throw new IllegalArgumentException("exports must not be negative");
        }

        PrivateKey privateKey = newRsaPrivateKey();
        byte[][] encodings = new byte[exports][];

        for (int i = 0; i < exports; i++) {
            encodings[i] = privateKey.getEncoded();
        }

        return encodings;
    }

    /**
     * 19. Generated keys stored in an array and exported in a loop - NO ISSUE.
     * Exercises array-element provenance across different key algorithms.
     */
    public byte[][] test19GeneratedKeyArray()
            throws GeneralSecurityException {
        PrivateKey[] privateKeys = {
                newRsaPrivateKey(),
                newEcKeyPair().getPrivate(),
                newDsaKeyPair().getPrivate()
        };

        byte[][] encodings = new byte[privateKeys.length][];

        for (int i = 0; i < privateKeys.length; i++) {
            encodings[i] = privateKeys[i].getEncoded();
        }

        return encodings;
    }

    /**
     * 20. Replace an unexported generated key with another generated key -
     * NO ISSUE. Abandoning the first key is not an incomplete GetEnc lifecycle.
     */
    public byte[] test20ReplaceGeneratedKeyBeforeExport()
            throws GeneralSecurityException {
        PrivateKey privateKey = newRsaPrivateKey();
        privateKey = newEcKeyPair().getPrivate();

        return privateKey.getEncoded();
    }

    /**
     * 21. Wipe the exported byte array in finally - NO ISSUE.
     * This wipes that array, not the provider's private-key object.
     */
    public int test21WipeExportedBytesInFinally()
            throws GeneralSecurityException {
        PrivateKey privateKey = newRsaPrivateKey();
        byte[] encoding = privateKey.getEncoded();

        try {
            return encoding.length;
        } finally {
            Arrays.fill(encoding, (byte) 0);
        }
    }

    /**
     * 22. Attempt provider-supported destruction without exporting - NO ISSUE.
     * Destruction is not modeled by the pinned PrivateKey rule.
     * Implementations may retain the default unsupported destroy behavior.
     */
    public boolean test22AttemptProviderSupportedDestruction()
            throws GeneralSecurityException {
        PrivateKey privateKey = newRsaPrivateKey();

        try {
            privateKey.destroy();
            return privateKey.isDestroyed();
        } catch (DestroyFailedException unsupportedDestruction) {
            return false;
        }
    }

    // =========================================================================
    // SECTION 4: MISSING PROVENANCE AND KEY-GENERATION POLICY FINDINGS
    // =========================================================================

    /**
     * 23. External private key without generatedPrivkey evidence.
     * Missing provenance is not proof of weak key material.
     */
    public byte[] test23UnprovenExternalPrivateKey(PrivateKey unprovenKey) {
        return unprovenKey.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 24. Widening an unproven private key to Key does not approve it.
     * The inherited Key rule also requires approved key provenance.
     */
    public byte[] test24UnprovenKeyThroughParentInterface(
            PrivateKey unprovenKey) {
        Key alias = unprovenKey;
        return alias.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 25. Extracting a private key from an unproven external KeyPair.
     * Missing generatedKeypair prevents establishment of generatedPrivkey.
     */
    public byte[] test25UnprovenExternalKeyPair(KeyPair unprovenPair) {
        PrivateKey privateKey = unprovenPair.getPrivate(); // CC: KEY_MATERIAL/ImproperGenerated
        return privateKey.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 26. Unproven private key passed directly to Signature.
     * The finding belongs to initSign(), even without a getEncoded() call.
     */
    public byte[] test26SigningWithUnprovenPrivateKey(
            PrivateKey unprovenKey, byte[] message)
            throws GeneralSecurityException {
        Signature signer = Signature.getInstance("SHA256withRSA");

        signer.initSign(unprovenKey); // CC: KEY_MATERIAL/ImproperGenerated
        signer.update(message);
        return signer.sign();
    }

    /**
     * 27. Unproven private key used for RSA-OAEP decryption.
     * Assume ciphertext and key are compatible at runtime.
     */
    public byte[] test27DecryptionWithUnprovenPrivateKey(
            PrivateKey unprovenKey, byte[] ciphertext)
            throws GeneralSecurityException {
        Cipher decryptor =
                Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");

        decryptor.init(Cipher.DECRYPT_MODE, unprovenKey, oaepSha256Parameters()); // CC: KEY_MATERIAL/ImproperGenerated
        return decryptor.doFinal(ciphertext);
    }

    /**
     * 28. Generate a 1024-bit RSA key.
     * The size violates the generator policy; failed provenance propagates
     * through private-key extraction and encoding.
     */
    public byte[] test28Rsa1024PrivateKey()
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(1024); // CC: KEY_MATERIAL/InvalidValue "1024"

        KeyPair pair = generator.generateKeyPair();
        PrivateKey privateKey = pair.getPrivate(); // CC: KEY_MATERIAL/ImproperGenerated
        return privateKey.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 29. Generate a 2048-bit RSA key - PINNED POLICY FINDING.
     * The inspected rule allows only 3072 and 4096 bits for RSA.
     * This is not a claim that all 2048-bit RSA usage is inherently broken.
     */
    public byte[] test29Rsa2048ExcludedByPinnedPolicy()
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048); // CC: KEY_MATERIAL/InvalidValue "2048"

        KeyPair pair = generator.generateKeyPair();
        PrivateKey privateKey = pair.getPrivate(); // CC: KEY_MATERIAL/ImproperGenerated
        return privateKey.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 30. Import externally supplied, valid RSA PKCS#8 bytes.
     * Legal JCA, but the pinned rules do not establish speccedKey for
     * PKCS8EncodedKeySpec. The resulting key lacks approved provenance.
     */
    public byte[] test30ExternalPkcs8Import(byte[] encodedPkcs8)
            throws GeneralSecurityException {
        PKCS8EncodedKeySpec specification =
                new PKCS8EncodedKeySpec(encodedPkcs8);

        KeyFactory factory = KeyFactory.getInstance("RSA");
        PrivateKey imported = factory.generatePrivate(specification); // CC: KEY_MATERIAL/ImproperGenerated

        return imported.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 31. Export an approved key, then reimport its encoding.
     * preparedKeyMaterial on the bytes is not a replacement for the
     * missing PKCS8EncodedKeySpec speccedKey predicate.
     */
    public byte[] test31GeneratedKeyPkcs8RoundTrip()
            throws GeneralSecurityException {
        PrivateKey original = newRsaPrivateKey();
        byte[] encoding = original.getEncoded();

        PKCS8EncodedKeySpec specification =
                new PKCS8EncodedKeySpec(encoding);

        KeyFactory factory = KeyFactory.getInstance("RSA");
        PrivateKey restored = factory.generatePrivate(specification); // CC: KEY_MATERIAL/ImproperGenerated

        return restored.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    // =========================================================================
    // SECTION 5: COMPLEX PROVENANCE FAILURES
    // =========================================================================

    /**
     * 32. Approved key versus unproven fallback on separate branches.
     * The finding is expected on the external-key path.
     */
    public byte[] test32ConditionalKeyProvenance(
            PrivateKey unprovenFallback, boolean useFallback)
            throws GeneralSecurityException {
        PrivateKey privateKey;

        if (useFallback) {
            privateKey = unprovenFallback;
        } else {
            privateKey = newRsaPrivateKey();
        }

        return privateKey.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 33. Conditionally overwrite an approved reference with an unproven key.
     * Earlier generation does not approve the replacement object.
     */
    public byte[] test33ConditionalReplacementWithUnprovenKey(
            PrivateKey unprovenReplacement, boolean replace)
            throws GeneralSecurityException {
        PrivateKey privateKey = newRsaPrivateKey();

        if (replace) {
            privateKey = unprovenReplacement;
        }

        return privateKey.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 34. Select from an array containing approved and unproven keys.
     * Findings are expected when the unproven element is selected.
     */
    public byte[] test34MixedProvenanceArray(
            PrivateKey unprovenKey, boolean selectExternal)
            throws GeneralSecurityException {
        PrivateKey[] privateKeys = {
                newRsaPrivateKey(),
                unprovenKey
        };

        PrivateKey selected = privateKeys[selectExternal ? 1 : 0];
        return selected.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /** 35. Field storage does not establish missing private-key provenance. */
    public byte[] test35UnprovenKeyStoredInField(PrivateKey unprovenKey) {
        PrivateKeyHolder holder = new PrivateKeyHolder();
        holder.privateKey = unprovenKey;

        return holder.privateKey.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 36. Unproven key passed through a helper.
     * The annotation is inside encodeUnprovenPrivateKey(), on the actual
     * JCA invocation rather than this helper call.
     */
    public byte[] test36UnprovenKeyEncodedByHelper(PrivateKey unprovenKey) {
        return encodeUnprovenPrivateKey(unprovenKey);
    }

    /**
     * 37. A non-exportable external key may legally return null.
     * Null is not itself a PrivateKey rule violation; the annotation targets
     * the deliberately missing generatedPrivkey predicate.
     */
    public boolean test37NonExportableExternalKey(PrivateKey opaqueKey) {
        byte[] encoding = opaqueKey.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
        return encoding == null;
    }

    // =========================================================================
    // SECTION 6: SECURITY LOGIC AND COVERAGE GAPS
    // =========================================================================

    /**
     * 38. Log a generated private key's encoding -
     * SECURITY BUG, NO CRYSL FINDING EXPECTED.
     * Approved provenance does not make disclosure of private bytes safe.
     */
    public void test38LogPrivateKeyEncoding()
            throws GeneralSecurityException {
        PrivateKey privateKey = newRsaPrivateKey();
        byte[] encoding = privateKey.getEncoded();

        System.out.println(Base64.getEncoder().encodeToString(encoding)); // SECURITY BUG: private-key material disclosed; no CC finding expected.
    }

    /**
     * 39. Wiping an exported copy leaves the provider's key intact -
     * NO CRYSL FINDING EXPECTED.
     * This verifies standard OpenJDK defensive-copy behavior; it is not
     * evidence that the private-key object has been destroyed.
     */
    public boolean test39WipingExportDoesNotDestroyPrivateKey()
            throws GeneralSecurityException {
        PrivateKey privateKey = newRsaPrivateKey();

        byte[] exported = privateKey.getEncoded();
        byte[] expected = exported.clone();
        Arrays.fill(exported, (byte) 0);

        byte[] freshExport = privateKey.getEncoded();
        try {
            return Arrays.equals(expected, freshExport);
        } finally {
            Arrays.fill(expected, (byte) 0);
            Arrays.fill(freshExport, (byte) 0);
        }
    }

    /**
     * 40. Treat a private key's DER prefix as an AES key -
     * SECURITY BUG, NO CRYSL FINDING EXPECTED.
     *
     * PrivateKey.getEncoded() establishes preparedKeyMaterial, which satisfies
     * SecretKeySpec's origin requirement. The inspected rules do not require
     * a KDF or understand predictable ASN.1 structure in the selected prefix.
     *
     * Selecting 32 bytes makes a runtime-compatible AES-256 SecretKeySpec;
     * it does not make this a sound or independent AES key derivation.
     */
    public SecretKeySpec test40PrivateKeyDerPrefixUsedAsAesKey()
            throws GeneralSecurityException {
        PrivateKey privateKey = newRsaPrivateKey();
        byte[] encoding = privateKey.getEncoded();

        return new SecretKeySpec(encoding, 0, 32, "AES"); // SECURITY BUG: DER prefix is not independently generated AES key material; no CC finding expected.
    }

    // =========================================================================
    // HELPERS: NOT ADDITIONAL NUMBERED FIXTURES
    // =========================================================================

    private static KeyPair newRsaKeyPair()
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        return generator.generateKeyPair();
    }

    private static KeyPair newEcKeyPair()
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        return generator.generateKeyPair();
    }

    private static KeyPair newDsaKeyPair()
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("DSA");
        generator.initialize(3072);
        return generator.generateKeyPair();
    }

    private static PrivateKey newRsaPrivateKey()
            throws GeneralSecurityException {
        KeyPair pair = newRsaKeyPair();
        return pair.getPrivate();
    }

    private static PrivateKey createGeneratedPrivateKey()
            throws GeneralSecurityException {
        return newRsaPrivateKey();
    }

    /** Called only with an approved generated key by fixture 11. */
    private static byte[] encodeGeneratedPrivateKey(PrivateKey privateKey) {
        return privateKey.getEncoded();
    }

    /** Called only with an approved generated key by fixture 12. */
    private static byte[] encodeStoredGeneratedKey(PrivateKeyHolder holder) {
        return holder.privateKey.getEncoded();
    }

    /** Called with an unproven external key by fixture 36. */
    private static byte[] encodeUnprovenPrivateKey(PrivateKey unprovenKey) {
        return unprovenKey.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    private static OAEPParameterSpec oaepSha256Parameters() {
        return new OAEPParameterSpec(
                "SHA-256",
                "MGF1",
                new MGF1ParameterSpec("SHA-256"),
                new PSource.PSpecified(new byte[0]));
    }

    private static final class PrivateKeyHolder {
        private PrivateKey privateKey;
    }
}