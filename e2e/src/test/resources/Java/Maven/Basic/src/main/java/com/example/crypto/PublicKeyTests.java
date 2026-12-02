package com.example.crypto;

import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

/**
 * Static-analysis source fixtures for JCA java.security.PublicKey.
 *
 * These are scanner fixtures, not a runnable JUnit suite.
 * Some cases deliberately violate rules or fail at runtime.
 * Do not use the intentionally invalid examples in production.
 *
 * Expectations target Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * PublicKey is an interface, with no constructor or initialization method.
 * Its getAlgorithm(), getFormat(), and getEncoded() methods come from Key.
 *
 * The pinned PublicKey rule:
 * - Models only getEncoded(), with the order GetEnc*.
 * - Allows zero, one, or repeated encoding calls.
 * - Requires generatedPubkey[this] for modeled encoding calls.
 * - Establishes preparedKeyMaterial for the returned encoding.
 * - Does not model metadata getters, algorithm compatibility, peer identity,
 *   certificate trust, DER validation, or mutation of encoding bytes.
 * - Does not require a terminal operation or cleanup.
 *
 * Provenance is normally obtained through an approved KeyPair.getPublic()
 * or KeyFactory.generatePublic() path. The latter also requires a speccedKey;
 * X509EncodedKeySpec requires preparedKeyMaterial for its input bytes.
 *
 * Generation helpers follow the pinned KeyPairGenerator size policy:
 * RSA: 3072 or 4096 bits; EC: 256 bits; DSA: 3072 bits.
 * Each helper uses a new generator for one generation operation.
 *
 * Unless a fixture says otherwise, external keys, signature arrays, and
 * encoded key parameters are non-null and runtime-compatible where used,
 * but deliberately lack analyzer-proven generation/material provenance.
 * Messages are non-null. Null and corrupted-encoding cases are explicit.
 * Standard OpenJDK providers supporting these algorithms are assumed.
 *
 * "NO ISSUE" means no intended diagnostic from the inspected pinned rules,
 * not a guarantee of application security, authenticity, or provider support.
 * Missing provenance does not prove that a key is weak or attacker-controlled.
 * Exporting public-key bytes alone is not disclosure of private key material.
 *
 * CC comments mark intended diagnostic locations, not executed assertions.
 * These fixtures have not been compiled or scanned. Cascaded findings may
 * be suppressed or reported elsewhere. Entry-point handling, interface
 * dispatch, helper, field, container, and path tracking need verification
 * against the repository's scanner. Other enabled rules may add findings.
 */
public class PublicKeyTests {

    // =========================================================================
    // SECTION 1: VALID BASE CASES AND INHERITED GETTERS
    // =========================================================================

    /** 01. Encode a generated RSA public key - NO ISSUE. */
    public byte[] test01GeneratedRsaEncoding()
            throws GeneralSecurityException {
        PublicKey key = newRsaKeyPair().getPublic();

        return key.getEncoded();
    }

    /** 02. Encode a generated EC public key - NO ISSUE. */
    public byte[] test02GeneratedEcEncoding()
            throws GeneralSecurityException {
        PublicKey key = newEcKeyPair().getPublic();

        return key.getEncoded();
    }

    /** 03. Encode a generated DSA public key - NO ISSUE. */
    public byte[] test03GeneratedDsaEncoding()
            throws GeneralSecurityException {
        PublicKey key = newDsaKeyPair().getPublic();

        return key.getEncoded();
    }

    /** 04. Encode allowlisted RSA-4096 material - NO ISSUE. */
    public byte[] test04GeneratedRsa4096Encoding()
            throws GeneralSecurityException {
        PublicKey key = newRsa4096KeyPair().getPublic();

        return key.getEncoded();
    }

    /**
     * 05. Use the genKeyPair() alias - NO ISSUE.
     * Both generation method names are modeled by the pinned generator rule.
     */
    public byte[] test05GeneratorAliasMethod()
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        KeyPair pair = generator.genKeyPair();
        PublicKey key = pair.getPublic();

        return key.getEncoded();
    }

    /**
     * 06. Read only inherited metadata getters - NO ISSUE.
     * PublicKey does not require an eventual getEncoded() call.
     */
    public String[] test06MetadataWithoutEncoding()
            throws GeneralSecurityException {
        PublicKey key = newRsaKeyPair().getPublic();

        return new String[] {
                key.getAlgorithm(),
                key.getFormat()
        };
    }

    /**
     * 07. Obtain a key from an explicitly reconstructed holder - NO ISSUE.
     * Both constructor components have the required generation evidence.
     */
    public byte[] test07EncodingFromReassembledPair()
            throws GeneralSecurityException {
        KeyPair generated = newRsaKeyPair();
        KeyPair reconstructed = new KeyPair(
                generated.getPublic(),
                generated.getPrivate());
        PublicKey key = reconstructed.getPublic();

        return key.getEncoded();
    }

    /**
     * 08. Repeat getEncoded() - NO ISSUE.
     * Compare contents; the PublicKey interface does not promise array identity.
     */
    public boolean test08RepeatedEncodings()
            throws GeneralSecurityException {
        PublicKey key = newRsaKeyPair().getPublic();
        byte[] first = key.getEncoded();
        byte[] second = key.getEncoded();
        byte[] third = key.getEncoded();

        return Arrays.equals(first, second)
                && Arrays.equals(second, third);
    }

    /**
     * 09. Interleave metadata and encoding getters - NO ISSUE.
     * Metadata getters introduce no modeled ordering restriction.
     */
    public byte[] test09InterleavedGetterOrder()
            throws GeneralSecurityException {
        PublicKey key = newEcKeyPair().getPublic();
        key.getFormat();
        byte[] encoded = key.getEncoded();
        key.getAlgorithm();
        key.getFormat();

        return encoded;
    }

    /**
     * 10. Inspect an RSA-specific interface without encoding - NO ISSUE.
     * Reading the modulus does not create an unfinished PublicKey lifecycle.
     */
    public int test10RsaSubtypeInspection()
            throws GeneralSecurityException {
        PublicKey key = newRsaKeyPair().getPublic();
        RSAPublicKey rsa = (RSAPublicKey) key;
        rsa.getPublicExponent();

        return rsa.getModulus().bitLength();
    }

    // =========================================================================
    // SECTION 2: VALID ALIASING, CONTROL FLOW AND INTERPROCEDURAL CASES
    // =========================================================================

    /** 11. Encode through a local alias - NO ISSUE. */
    public byte[] test11LocalAlias()
            throws GeneralSecurityException {
        PublicKey original = newRsaKeyPair().getPublic();
        PublicKey alias = original;

        return alias.getEncoded();
    }

    /**
     * 12. Encode through the Key superinterface - NO ISSUE.
     * Exercises inherited-method dispatch and underlying PublicKey tracking.
     */
    public byte[] test12KeySuperinterfaceAlias()
            throws GeneralSecurityException {
        PublicKey publicKey = newRsaKeyPair().getPublic();
        Key keyAlias = publicKey;

        return keyAlias.getEncoded();
    }

    /** 13. Recover a generated key from an Object alias - NO ISSUE. */
    public byte[] test13ObjectAliasAndCast()
            throws GeneralSecurityException {
        PublicKey original = newEcKeyPair().getPublic();
        Object objectAlias = original;
        PublicKey recovered = (PublicKey) objectAlias;

        return recovered.getEncoded();
    }

    /**
     * 14. Pass a proven key into an encoding helper - NO ISSUE.
     * The actual modeled getEncoded() call is inside encodeProvenKey().
     */
    public byte[] test14EncodingInHelper()
            throws GeneralSecurityException {
        PublicKey key = newRsaKeyPair().getPublic();

        return encodeProvenKey(key);
    }

    /** 15. Encode a public key returned by a factory helper - NO ISSUE. */
    public byte[] test15PublicKeyReturnedByHelper()
            throws GeneralSecurityException {
        PublicKey key = newGeneratedRsaPublicKey();

        return key.getEncoded();
    }

    /**
     * 16. Pass a field-stored key to another helper - NO ISSUE.
     * Each invocation creates its own holder.
     */
    public byte[] test16FieldAndHelperDataflow()
            throws GeneralSecurityException {
        PublicKeyHolder holder = new PublicKeyHolder();
        holder.key = newRsaKeyPair().getPublic();

        return encodeStoredProvenKey(holder);
    }

    /** 17. Select a generated key from an array - NO ISSUE. */
    public byte[] test17ArrayStoredPublicKeys(boolean selectEc)
            throws GeneralSecurityException {
        PublicKey[] keys = new PublicKey[] {
                newRsaKeyPair().getPublic(),
                newEcKeyPair().getPublic()
        };
        PublicKey selected = keys[selectEc ? 1 : 0];

        return selected.getEncoded();
    }

    /**
     * 18. Select a generated key from a map - NO ISSUE.
     * Exercises container-sensitive provenance tracking.
     */
    public byte[] test18MapStoredPublicKeys(boolean selectEc)
            throws GeneralSecurityException {
        Map<String, PublicKey> keys = new HashMap<>();
        keys.put("rsa", newRsaKeyPair().getPublic());
        keys.put("ec", newEcKeyPair().getPublic());
        PublicKey selected = keys.get(selectEc ? "ec" : "rsa");

        return selected.getEncoded();
    }

    /** 19. Both branches produce an approved public key - NO ISSUE. */
    public byte[] test19BothBranchesHaveProvenance(boolean selectEc)
            throws GeneralSecurityException {
        PublicKey selected;

        if (selectEc) {
            selected = newEcKeyPair().getPublic();
        } else {
            selected = newRsaKeyPair().getPublic();
        }

        return selected.getEncoded();
    }

    /**
     * 20. Encode a key zero or more times in a loop - NO ISSUE.
     * An empty loop does not violate a terminal-operation requirement.
     */
    public byte[][] test20RepeatedEncodingLoop(int count)
            throws GeneralSecurityException {
        if (count < 0) {
            throw new IllegalArgumentException("count must be nonnegative");
        }

        PublicKey key = newRsaKeyPair().getPublic();
        byte[][] encodings = new byte[count][];

        for (int i = 0; i < count; i++) {
            encodings[i] = key.getEncoded();
        }

        return encodings;
    }

    /**
     * 21. Return before encoding on one path - NO ISSUE.
     * A null return means export was intentionally skipped, not a null key.
     */
    public byte[] test21EarlyReturnWithoutEncoding(boolean export)
            throws GeneralSecurityException {
        PublicKey key = newRsaKeyPair().getPublic();

        if (!export) {
            return null;
        }

        return key.getEncoded();
    }

    /**
     * 22. Export and reimport an approved RSA key - NO ISSUE.
     * Tests PublicKey -> preparedKeyMaterial -> X509EncodedKeySpec ->
     * speccedKey -> KeyFactory -> generatedPubkey -> PublicKey encoding.
     */
    public byte[] test22RsaX509EncodingRoundTrip()
            throws GeneralSecurityException {
        PublicKey original = newRsaKeyPair().getPublic();
        byte[] encoded = original.getEncoded();
        X509EncodedKeySpec spec = new X509EncodedKeySpec(encoded);
        KeyFactory factory = KeyFactory.getInstance("RSA");
        PublicKey imported = factory.generatePublic(spec);

        return imported.getEncoded();
    }

    /**
     * 23. Reimport an approved EC encoding in another helper - NO ISSUE.
     * Exercises spec and generated-key predicates across a call boundary.
     */
    public byte[] test23EcImportInHelper()
            throws GeneralSecurityException {
        PublicKey original = newEcKeyPair().getPublic();
        byte[] encoded = original.getEncoded();
        X509EncodedKeySpec spec = new X509EncodedKeySpec(encoded);
        PublicKey imported = importProvenEcKey(spec);

        return imported.getEncoded();
    }

    // =========================================================================
    // SECTION 3: MISSING PROVENANCE AND GENERATION-POLICY FINDINGS
    // =========================================================================

    /**
     * 24. Encode an externally supplied key without generatedPubkey evidence.
     * This is a missing-provenance finding, not proof of weak key material.
     */
    public byte[] test24ExternalPublicKeyEncoding(PublicKey unprovenKey) {
        return unprovenKey.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 25. Read metadata from an unproven key - NO ISSUE from PublicKey.crysl.
     * These getters are not modeled encoding events. Their results do not
     * establish generation provenance or authenticate the key's owner.
     */
    public String[] test25ExternalMetadataOnly(PublicKey unprovenKey) {
        return new String[] {
                unprovenKey.getAlgorithm(),
                unprovenKey.getFormat()
        };
    }

    /**
     * 26. Upcasting an unproven PublicKey to Key must not approve it.
     * The finding tests whether the scanner tracks the underlying key type.
     */
    public byte[] test26UnprovenKeySuperinterfaceAlias(PublicKey unprovenKey) {
        Key alias = unprovenKey;

        return alias.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 27. Pass an unproven key through a helper.
     * The diagnostic annotation is on getEncoded() in encodeUnprovenKey(),
     * not on this ordinary helper invocation.
     */
    public byte[] test27UnprovenEncodingThroughHelper(PublicKey unprovenKey) {
        return encodeUnprovenKey(unprovenKey);
    }

    /**
     * 28. Only the external-key branch lacks generatedPubkey.
     * The intended finding is path-dependent at the common encoding call.
     */
    public byte[] test28ConditionalKeyProvenance(
            PublicKey unprovenKey,
            boolean useExternal)
            throws GeneralSecurityException {
        PublicKey selected;

        if (useExternal) {
            selected = unprovenKey;
        } else {
            selected = newRsaKeyPair().getPublic();
        }

        return selected.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /** 29. Storing an external key in a field does not establish provenance. */
    public byte[] test29FieldStoredUnprovenKey(PublicKey unprovenKey) {
        PublicKeyHolder holder = new PublicKeyHolder();
        holder.key = unprovenKey;

        return holder.key.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 30. RSA-1024 violates the pinned generator size policy.
     * The initialize() finding is primary. Getter and encoding annotations
     * probe downstream predicate failures; scanners may suppress cascades.
     */
    public byte[] test30WeakRsaGenerationPropagation()
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(1024); // CC: KEY_MATERIAL/InvalidValue "1024"
        KeyPair pair = generator.generateKeyPair();
        PublicKey key = pair.getPublic(); // CC: KEY_MATERIAL/ImproperGenerated

        return key.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 31. RSA-2048 is excluded by this revision's 3072/4096 allowlist.
     * This is a pinned-policy finding, not a claim that RSA-2048 is broken.
     * Downstream annotations are expected provenance cascades to validate.
     */
    public byte[] test31Rsa2048ExcludedByPinnedRule()
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048); // CC: KEY_MATERIAL/InvalidValue "2048"
        KeyPair pair = generator.generateKeyPair();
        PublicKey key = pair.getPublic(); // CC: KEY_MATERIAL/ImproperGenerated

        return key.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 32. Import structurally valid external RSA SubjectPublicKeyInfo bytes
     * without preparedKeyMaterial evidence.
     * The X509EncodedKeySpec constructor is the primary diagnostic location;
     * later annotations probe propagated missing predicates.
     * External import is not inherently unsafe; this is the pinned rule's
     * provenance restriction, not certificate or peer-trust validation.
     */
    public byte[] test32UnpreparedExternalX509Encoding(byte[] subjectPublicKeyInfo)
            throws GeneralSecurityException {
        X509EncodedKeySpec spec = new X509EncodedKeySpec(subjectPublicKeyInfo); // CC: KEY_MATERIAL/ImproperGenerated
        KeyFactory factory = KeyFactory.getInstance("RSA");
        PublicKey imported = factory.generatePublic(spec); // CC: KEY_MATERIAL/ImproperGenerated

        return imported.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 33. A custom implementation claims RSA and X.509 metadata.
     * Implementing PublicKey and returning plausible strings does not satisfy
     * generatedPubkey. The stub is not a production key implementation.
     */
    public byte[] test33CustomPublicKeyWithoutProvenance(byte[] subjectPublicKeyInfo) {
        PublicKey unprovenKey = new EncodedPublicKeyStub(subjectPublicKeyInfo);
        unprovenKey.getAlgorithm();
        unprovenKey.getFormat();

        return unprovenKey.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 34. Guard both a null key and an unsupported/null encoding.
     * Key.getEncoded() is allowed to return null. Null handling is separate
     * from the missing generation predicate on the non-null-key path.
     */
    public byte[] test34NullHandlingDoesNotAddProvenance(PublicKey unprovenKey) {
        if (unprovenKey == null) {
            return new byte[0];
        }

        byte[] encoded = unprovenKey.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated

        return encoded == null ? new byte[0] : encoded;
    }

    // =========================================================================
    // SECTION 4: CONSUMERS, API DISTINCTIONS AND RULE COVERAGE GAPS
    // =========================================================================

    /**
     * 35. Use an approved public key for RSA verification - NO ISSUE.
     * A Signature consumer can use generatedPubkey without getEncoded().
     */
    public boolean test35GeneratedRsaSignatureVerification(byte[] message)
            throws GeneralSecurityException {
        KeyPair pair = newRsaKeyPair();
        PublicKey verificationKey = pair.getPublic();
        byte[] encodedSignature = signWithProvenRsaKey(pair.getPrivate(), message);

        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(verificationKey);
        verifier.update(message);

        return verifier.verify(encodedSignature);
    }

    /**
     * 36. An unproven public key reaches Signature.initVerify().
     * This is the Signature rule's generatedPubkey requirement, not a
     * PublicKey lifecycle error or a requirement to call getEncoded().
     */
    public boolean test36UnprovenVerificationKey(
            PublicKey unprovenKey,
            byte[] message,
            byte[] encodedSignature)
            throws GeneralSecurityException {
        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(unprovenKey); // CC: KEY_MATERIAL/ImproperGenerated
        verifier.update(message);

        return verifier.verify(encodedSignature);
    }

    /**
     * 37. Verify with a different independently generated RSA key - NO ISSUE
     * from the inspected provenance rules. Verification is expected to fail.
     * Generation evidence does not relate the verification key to the signer
     * or authenticate which key the application should have selected.
     */
    public boolean test37DifferentGeneratedVerificationKey(byte[] message)
            throws GeneralSecurityException {
        KeyPair signingPair = newRsaKeyPair();
        KeyPair unrelatedPair = newRsaKeyPair();
        byte[] encodedSignature = signWithProvenRsaKey(
                signingPair.getPrivate(), message);
        PublicKey unrelatedKey = unrelatedPair.getPublic();

        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(unrelatedKey); // COVERAGE GAP: signer/key relationship is not modeled; no CC expected.
        verifier.update(message);

        return verifier.verify(encodedSignature);
    }

    /**
     * 38. Corrupt an encoding after obtaining preparedKeyMaterial.
     * No diagnostic is intended from the inspected provenance predicates:
     * they do not express DER integrity or byte-array mutation invalidation.
     * This deliberately invalid import probes a coverage gap, not a safe
     * import pattern. Standard OpenJDK RSA providers reject the corrupted DER.
     */
    public byte[] test38CorruptedEncodingIsOutsideProvenanceModel()
            throws GeneralSecurityException {
        PublicKey original = newRsaKeyPair().getPublic();
        byte[] encoded = original.getEncoded();
        encoded[0] = 0; // API ONLY: destroys the SubjectPublicKeyInfo SEQUENCE tag.
        X509EncodedKeySpec spec = new X509EncodedKeySpec(encoded);
        KeyFactory factory = KeyFactory.getInstance("RSA");
        PublicKey imported = factory.generatePublic(spec); // API ONLY: throws InvalidKeySpecException; no CC expected from these predicates.

        return imported.getEncoded();
    }

    /**
     * 39. Supply an approved EC public key to an RSA Signature verifier.
     * No algorithm-compatibility finding is intended from the pinned rules:
     * generatedPubkey is not parameterized by the signature algorithm.
     * The runtime provider rejects the key; this is not valid application code.
     */
    public boolean test39GeneratedKeyAlgorithmMismatch(
            byte[] message,
            byte[] encodedSignature)
            throws GeneralSecurityException {
        PublicKey ecKey = newEcKeyPair().getPublic();
        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(ecKey); // API ONLY: throws InvalidKeyException; no algorithm-compatibility CC expected.
        verifier.update(message);

        return verifier.verify(encodedSignature);
    }

    /**
     * 40. Base64-export only the public component - NO ISSUE.
     * Public-key publication alone is not private-key disclosure. The encoding
     * still does not prove peer identity or constitute an X.509 certificate.
     */
    public String test40PublicEncodingCanBePublished()
            throws GeneralSecurityException {
        PublicKey key = newRsaKeyPair().getPublic();
        byte[] encoded = key.getEncoded();

        return Base64.getEncoder().encodeToString(encoded);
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

    private static KeyPair newRsa4096KeyPair()
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(4096);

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

    private static PublicKey newGeneratedRsaPublicKey()
            throws GeneralSecurityException {
        return newRsaKeyPair().getPublic();
    }

    /** Called only with a proven key by fixture 14. */
    private static byte[] encodeProvenKey(PublicKey key) {
        return key.getEncoded();
    }

    /** Called with an unproven key by fixture 27. */
    private static byte[] encodeUnprovenKey(PublicKey key) {
        return key.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /** Called only with a proven field-stored key by fixture 16. */
    private static byte[] encodeStoredProvenKey(PublicKeyHolder holder) {
        return holder.key.getEncoded();
    }

    /** Called only with a proven specification by fixture 23. */
    private static PublicKey importProvenEcKey(X509EncodedKeySpec spec)
            throws GeneralSecurityException {
        KeyFactory factory = KeyFactory.getInstance("EC");

        return factory.generatePublic(spec);
    }

    /** Called only with approved RSA private keys by fixtures 35 and 37. */
    private static byte[] signWithProvenRsaKey(PrivateKey key, byte[] message)
            throws GeneralSecurityException {
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(key);
        signer.update(message);

        return signer.sign();
    }

    private static final class PublicKeyHolder {
        private PublicKey key;
    }

    /**
     * Minimal custom implementation for fixture 33; not a production key.
     * Metadata and copied bytes alone provide no generatedPubkey evidence.
     */
    private static final class EncodedPublicKeyStub implements PublicKey {
        private static final long serialVersionUID = 1L;
        private final byte[] encoded;

        private EncodedPublicKeyStub(byte[] encoded) {
            this.encoded = encoded.clone();
        }

        @Override
        public String getAlgorithm() {
            return "RSA";
        }

        @Override
        public String getFormat() {
            return "X.509";
        }

        @Override
        public byte[] getEncoded() {
            return encoded.clone();
        }
    }
}
