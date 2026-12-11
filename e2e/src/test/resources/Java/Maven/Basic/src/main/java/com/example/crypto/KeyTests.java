package com.example.crypto;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.X509EncodedKeySpec;
import java.util.Random;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

/**
 * 36 static-analysis source fixtures for java.security.Key.
 *
 * These are source fixtures, not a runnable JUnit suite.
 * Target: Java 17.
 * DO NOT use deliberately insecure cases in production.
 *
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Inspected Key rule:
 * - Models getEncoded().
 * - ORDER: GetEnc*.
 * - REQUIRES one of:
 *   generatedKey[this, _],
 *   generatedPubkey[this],
 *   generatedPrivkey[this].
 * - ENSURES preparedKeyMaterial[keyMaterial] after GetEnc.
 * - Does not model getAlgorithm() or getFormat().
 * - Has no algorithm, format, key-size, or encoding-length constraints.
 * - Requires no initialization, terminal operation, or cleanup.
 *
 * All export calls use receivers statically typed as java.security.Key.
 * Related producer and consumer rules are included where their violations
 * or predicate propagation are relevant.
 *
 * Interpretation:
 * - ISSUE means an intended finding under the relevant pinned rules.
 * - NO ISSUE means no intended relevant CC finding.
 * - Neither label is a general security or runtime guarantee.
 * - Key.getEncoded() and getFormat() may legally return null.
 * - Approved provenance does not establish confidentiality, suitable
 *   encoding, algorithm compatibility, or secure handling of exported bytes.
 *
 * Analysis assumptions:
 * - Numbered methods are independent fixture entry points.
 * - Private helpers are analyzed in their callers' contexts.
 * - External key arguments are non-null but lack analyzer-proven generation
 *   provenance. Fixture 35 additionally assumes a valid raw AES encoding.
 * - Standard OpenJDK 17 providers support the generation operations used.
 * - JDK and provider implementation bodies are treated as library code.
 * - Labels concern source-level calls on normal-return paths.
 *
 * Conditional findings apply only to the stated violating path.
 * CC annotations mark intended finding locations, not promised diagnostic
 * counts. Exact locations, overlapping subtype-rule selection, exception
 * modeling, and helper/field/branch precision require scanner validation.
 *
 * Compilation, execution, and scanner validation were not performed.
 */
public class KeyTests {

    private static final String HARDCODED_AES_KEY = "0123456789abcdef";

    private static final byte[] FIXED_AES_KEY = {
            0, 1, 2, 3, 4, 5, 6, 7,
            8, 9, 10, 11, 12, 13, 14, 15
    };

    // =========================================================================
    // SECTION 1: BASIC CASES AND APPROVED PROVENANCE
    // =========================================================================

    /** 01. Generated AES-128 key exported through Key - NO ISSUE. */
    public byte[] test01Aes128Encoding()
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(128);

        Key key = generator.generateKey();
        return key.getEncoded();
    }

    /** 02. Generated AES-192 key exported through Key - NO ISSUE. */
    public byte[] test02Aes192Encoding()
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(192);

        Key key = generator.generateKey();
        return key.getEncoded();
    }

    /** 03. Generated AES-256 key supplies generatedKey provenance - NO ISSUE. */
    public byte[] test03Aes256Encoding()
            throws GeneralSecurityException {
        Key key = newAesKey();
        return key.getEncoded();
    }

    /** 04. Generated HmacSHA256 key exported through Key - NO ISSUE. */
    public byte[] test04HmacSha256Encoding()
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("HmacSHA256");
        generator.init(256);

        Key key = generator.generateKey();
        return key.getEncoded();
    }

    /**
     * 05. Generated RSA public key supplies generatedPubkey - NO ISSUE.
     * The public-key encoding is public data, not a secret.
     */
    public byte[] test05RsaPublicKeyEncoding()
            throws GeneralSecurityException {
        KeyPair pair = newRsaKeyPair();
        Key key = pair.getPublic();

        return key.getEncoded();
    }

    /**
     * 06. Generated RSA private key supplies generatedPrivkey - NO ISSUE.
     * Exported private-key bytes remain security-sensitive.
     */
    public byte[] test06RsaPrivateKeyEncoding()
            throws GeneralSecurityException {
        KeyPair pair = newRsaKeyPair();
        Key key = pair.getPrivate();

        return key.getEncoded();
    }

    /** 07. Generated EC public key exported through Key - NO ISSUE. */
    public byte[] test07EcPublicKeyEncoding()
            throws GeneralSecurityException {
        KeyPair pair = newEcKeyPair();
        Key key = pair.getPublic();

        return key.getEncoded();
    }

    /** 08. Generated EC private key exported through Key - NO ISSUE. */
    public byte[] test08EcPrivateKeyEncoding()
            throws GeneralSecurityException {
        KeyPair pair = newEcKeyPair();
        Key key = pair.getPrivate();

        return key.getEncoded();
    }

    /**
     * 09. Both generated DSA components exported through Key - NO ISSUE.
     * Each component independently satisfies an alternative requirement.
     */
    public byte[][] test09DsaPublicAndPrivateEncodings()
            throws GeneralSecurityException {
        KeyPair pair = newDsaKeyPair();
        Key publicKey = pair.getPublic();
        Key privateKey = pair.getPrivate();

        return new byte[][] {
                publicKey.getEncoded(),
                privateKey.getEncoded()
        };
    }

    /**
     * 10. Repeated exports interleaved with metadata getters - NO ISSUE.
     * GetEnc* permits repetition. Metadata calls do not advance the order.
     */
    public byte[][] test10RepeatedEncodingAndMetadata()
            throws GeneralSecurityException {
        Key key = newAesKey();

        key.getAlgorithm();
        byte[] firstEncoding = key.getEncoded();

        key.getFormat();
        byte[] secondEncoding = key.getEncoded();

        key.getAlgorithm();

        return new byte[][] {
                firstEncoding,
                secondEncoding
        };
    }

    // =========================================================================
    // SECTION 2: OPTIONAL EVENTS, EXTERNAL KEYS, AND API EDGE CASES
    // =========================================================================

    /**
     * 11. Generate a key without exporting it - NO ISSUE.
     * GetEnc* permits zero exports; no Key terminal call is required.
     * The KeyGenerator lifecycle is nevertheless completed.
     */
    public void test11NoEncodingOrCleanupRequired()
            throws GeneralSecurityException {
        Key key = newAesKey();
        key.getAlgorithm();
    }

    /**
     * 12. Inspect metadata on an unproven external key - NO ISSUE.
     * Neither getter is a modeled Key event. This does not validate the key.
     */
    public String[] test12ExternalKeyMetadataOnly(Key externalKey) {
        return new String[] {
                externalKey.getAlgorithm(),
                externalKey.getFormat()
        };
    }

    /**
     * 13. Export an external Key without any generation evidence - ISSUE.
     * Missing analyzer provenance is not proof that the key is insecure.
     */
    public byte[] test13UnprovenExternalKey(Key externalKey) {
        return externalKey.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 14. Widen an external SecretKey to Key and export it - ISSUE.
     * An interface conversion does not establish generatedKey.
     */
    public byte[] test14UnprovenExternalSecretKey(SecretKey externalKey) {
        Key key = externalKey;
        return key.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 15. Widen an external PublicKey to Key and export it - ISSUE.
     * generatedPubkey is unavailable at the export.
     */
    public byte[] test15UnprovenExternalPublicKey(PublicKey externalKey) {
        Key key = externalKey;
        return key.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 16. Widen an external PrivateKey to Key and export it - ISSUE.
     * generatedPrivkey is unavailable at the export.
     */
    public byte[] test16UnprovenExternalPrivateKey(PrivateKey externalKey) {
        Key key = externalKey;
        return key.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 17. Guard a possibly absent generated key - NO ISSUE.
     * The null path performs no export. The other path has valid provenance.
     */
    public byte[] test17GuardedNullReference(boolean absent)
            throws GeneralSecurityException {
        Key key = absent ? null : newAesKey();

        if (key == null) {
            return null;
        }

        return key.getEncoded();
    }

    /**
     * 18. Export a synthetic non-encodable key - ISSUE.
     * Returning null is permitted by the Key contract.
     * The finding is missing generation provenance, not a null encoding
     * or the stand-in's DES algorithm metadata.
     */
    public byte[] test18NonEncodableKeyWithoutProvenance() {
        Key key = new NonEncodableKey();
        return key.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 19. Inspect a synthetic non-encodable key - NO ISSUE.
     * getFormat() may return null. Key has no algorithm allowlist, so the
     * stand-in's DES metadata is not a Key value-constraint finding.
     * No cryptographic operation is performed.
     */
    public String[] test19NonEncodableKeyMetadataOnly() {
        Key key = new NonEncodableKey();

        return new String[] {
                key.getAlgorithm(),
                key.getFormat()
        };
    }

    /**
     * 20. Construct an AES key from SecureRandom-produced bytes - NO ISSUE.
     * randomized[material] satisfies SecretKeySpec's constructor requirement.
     * Its generatedKey predicate then satisfies Key.getEncoded().
     */
    public byte[] test20SecureRandomMaterialEncoding() {
        byte[] material = new byte[32];
        new SecureRandom().nextBytes(material);

        Key key = new SecretKeySpec(material, "AES");
        return key.getEncoded();
    }

    // =========================================================================
    // SECTION 3: INVALID ORIGIN AND UPSTREAM POLICY FINDINGS
    // =========================================================================

    /**
     * 21. Hardcoded String key material - ISSUE.
     * The SecretKeySpec constructor violates the String-origin restriction
     * and lacks approved material provenance. Failure propagates to export.
     */
    public byte[] test21HardcodedStringKeyEncoding() {
        Key key = new SecretKeySpec(HARDCODED_AES_KEY.getBytes(StandardCharsets.UTF_8), "AES"); // CC: KEY_MATERIAL/ForbiddenType "java.lang.String", KEY_MATERIAL/ImproperGenerated

        return key.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 22. Hardcoded byte-array key material without a String origin - ISSUE.
     * No ForbiddenType finding is intended: the failure is provenance.
     * Sixteen bytes are a runtime-valid AES key length.
     */
    public byte[] test22HardcodedByteArrayKeyEncoding() {
        Key key = new SecretKeySpec(FIXED_AES_KEY, "AES"); // CC: KEY_MATERIAL/ImproperGenerated

        return key.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 23. java.util.Random-produced key material - ISSUE.
     * Random.nextBytes does not establish approved randomized provenance.
     * The Random call itself is not annotated as a CC finding.
     */
    public byte[] test23WeakRandomMaterialEncoding() {
        byte[] material = new byte[32];
        new Random().nextBytes(material);

        Key key = new SecretKeySpec(material, "AES"); // CC: KEY_MATERIAL/ImproperGenerated

        return key.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 24. RSA-2048 generation excluded by the pinned policy - ISSUE.
     * The generator rule allows RSA sizes 3072 and 4096, not 2048.
     * Missing approved pair provenance propagates through getPublic()
     * and then through Key.getEncoded().
     * This is not a claim that RSA-2048 is cryptographically broken.
     */
    public byte[] test24Rsa2048ExcludedByPinnedRule()
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");

        generator.initialize(2048); // CC: KEY_MATERIAL/InvalidValue "2048"
        KeyPair pair = generator.generateKeyPair();

        Key key = pair.getPublic(); // CC: KEY_MATERIAL/ImproperGenerated
        return key.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    // =========================================================================
    // SECTION 4: COMPLEX DATA FLOW AND PREDICATE PROPAGATION
    // =========================================================================

    /**
     * 25. Export through local and Object aliases - NO ISSUE.
     * All references identify the same proven key.
     */
    public byte[][] test25LocalAndObjectAliases()
            throws GeneralSecurityException {
        Key original = newAesKey();
        Key alias = original;
        Object objectAlias = alias;
        Key recovered = (Key) objectAlias;

        return new byte[][] {
                original.getEncoded(),
                alias.getEncoded(),
                recovered.getEncoded()
        };
    }

    /**
     * 26. Proven key exported inside a helper - NO ISSUE.
     * The generation predicate must flow from caller to helper.
     */
    public byte[] test26ProvenKeyExportedInHelper()
            throws GeneralSecurityException {
        Key key = newAesKey();
        return encodeProvenKey(key);
    }

    /**
     * 27. Unproven external key exported inside a helper - ISSUE.
     * The CC annotation is on the actual getEncoded() inside the helper,
     * not on this ordinary helper invocation.
     */
    public byte[] test27UnprovenKeyExportedInHelper(Key externalKey) {
        return encodeUnprovenKey(externalKey);
    }

    /**
     * 28. Proven key stored in a fresh holder field - NO ISSUE.
     * Field storage preserves the identity and provenance of the key.
     */
    public byte[] test28FieldStoredProvenKey()
            throws GeneralSecurityException {
        KeyHolder holder = new KeyHolder();
        holder.key = newAesKey();

        return holder.key.getEncoded();
    }

    /**
     * 29. Unproven key stored in a holder field - ISSUE.
     * Assignment to a field is not a generation-predicate producer.
     */
    public byte[] test29FieldStoredUnprovenKey(Key externalKey) {
        KeyHolder holder = new KeyHolder();
        holder.key = externalKey;

        return holder.key.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 30. Branches select all three accepted provenance categories - NO ISSUE.
     * Symmetric, public, and private keys each satisfy the Key disjunction.
     * Key does not require all three predicates simultaneously.
     */
    public byte[] test30AllGenerationAlternatives(
            boolean useSymmetric,
            boolean usePrivate)
            throws GeneralSecurityException {
        Key key;

        if (useSymmetric) {
            key = newAesKey();
        } else {
            KeyPair pair = newRsaKeyPair();
            key = usePrivate ? pair.getPrivate() : pair.getPublic();
        }

        return key.getEncoded();
    }

    /**
     * 31. Conditional generated versus external key source - ISSUE.
     * The finding applies only when useExternal is true.
     * The generated-key path, considered alone, has NO ISSUE.
     */
    public byte[] test31ConditionalGenerationProvenance(
            Key externalKey,
            boolean useExternal)
            throws GeneralSecurityException {
        Key key = useExternal ? externalKey : newAesKey();

        return key.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 32. Export a proven key zero or more times in a loop - NO ISSUE.
     * Zero iterations satisfy GetEnc*. Repetition also satisfies GetEnc*.
     * No missing finalization or cleanup finding is intended.
     */
    public byte[][] test32OptionalEncodingLoop(int count)
            throws GeneralSecurityException {
        if (count < 0) {
            throw new IllegalArgumentException("count must be nonnegative");
        }

        Key key = newAesKey();
        byte[][] encodings = new byte[count][];

        for (int i = 0; i < count; i++) {
            encodings[i] = key.getEncoded();
        }

        return encodings;
    }

    /**
     * 33. Reconstruct an AES key from an approved export - NO ISSUE.
     * Key.getEncoded() establishes preparedKeyMaterial[encoded].
     * SecretKeySpec accepts that predicate without fresh randomization.
     * Its generatedKey predicate approves the reconstructed key's export.
     */
    public byte[] test33PreparedMaterialSecretKeyRoundTrip()
            throws GeneralSecurityException {
        Key original = newAesKey();
        byte[] encoded = original.getEncoded();

        Key reconstructed = new SecretKeySpec(encoded, "AES");
        return reconstructed.getEncoded();
    }

    /**
     * 34. Public-key export, X509EncodedKeySpec, and KeyFactory - NO ISSUE.
     * Exercises the chain:
     * generatedPubkey -> preparedKeyMaterial -> speccedKey
     * -> generatedPubkey -> preparedKeyMaterial.
     */
    public byte[] test34PublicKeyFactoryRoundTrip()
            throws GeneralSecurityException {
        Key original = newRsaKeyPair().getPublic();
        byte[] encoded = original.getEncoded();

        X509EncodedKeySpec specification = new X509EncodedKeySpec(encoded);
        KeyFactory factory = KeyFactory.getInstance("RSA");

        Key reconstructed = factory.generatePublic(specification);
        return reconstructed.getEncoded();
    }

    /**
     * 35. Unproven export consumed by SecretKeySpec - ISSUE.
     * Assume externalKey is an exportable AES key with a valid, non-null
     * raw encoding; this fixture isolates analyzer provenance.
     *
     * Missing Key provenance prevents approved preparedKeyMaterial.
     * Repackaging the bytes must not approve the reconstructed key.
     */
    public byte[] test35UnprovenExportPropagation(Key externalKey) {
        byte[] encoded = externalKey.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated

        Key reconstructed = new SecretKeySpec(encoded, "AES"); // CC: KEY_MATERIAL/ImproperGenerated
        return reconstructed.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 36. Mislabel RSA public-key encoding as an AES key - NO ISSUE
     * under the pinned rules; SECURITY/API COVERAGE GAP.
     *
     * Public-key export supplies preparedKeyMaterial, which SecretKeySpec
     * accepts without distinguishing public from secret material.
     * SecretKeySpec also does not enforce AES key lengths in this rule.
     *
     * The constructor accepts these bytes, but the RSA public encoding is
     * public data and is not a valid AES key length. No Cipher is invoked.
     * This is not a working or secure AES key-generation recipe.
     */
    public byte[] test36PublicMaterialMislabeledAsAes()
            throws GeneralSecurityException {
        Key publicKey = newRsaKeyPair().getPublic();
        byte[] publicEncoding = publicKey.getEncoded();

        Key mislabeled = new SecretKeySpec(publicEncoding, "AES"); // COVERAGE GAP: public material and invalid AES length; no CC finding expected.
        return mislabeled.getEncoded();
    }

    // =========================================================================
    // HELPERS: NOT ADDITIONAL NUMBERED FIXTURES
    // =========================================================================

    private static Key newAesKey()
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);

        return generator.generateKey();
    }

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

    /** Called only by fixture 26 with a proven generated key - NO ISSUE. */
    private static byte[] encodeProvenKey(Key key) {
        return key.getEncoded();
    }

    /** Actual finding location for fixture 27 - ISSUE. */
    private static byte[] encodeUnprovenKey(Key key) {
        return key.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    private static final class KeyHolder {
        private Key key;
    }

    /**
     * Synthetic non-encodable Key stand-in, not a production implementation.
     * The legacy algorithm name is metadata only; no encryption is performed.
     */
    private static final class NonEncodableKey implements Key {

        private static final long serialVersionUID = 1L;

        @Override
        public String getAlgorithm() {
            return "DES";
        }

        @Override
        public String getFormat() {
            return null;
        }

        @Override
        public byte[] getEncoded() {
            return null;
        }
    }
}