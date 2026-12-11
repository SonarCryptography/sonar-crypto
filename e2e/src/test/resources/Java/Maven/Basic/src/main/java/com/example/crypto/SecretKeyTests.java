package com.example.crypto;

import java.security.Key;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import javax.security.auth.Destroyable;
import javax.security.auth.DestroyFailedException;

/**
 * 30 static-analysis source fixtures for javax.crypto.SecretKey.
 *
 * These are source fixtures, not a runnable JUnit suite.
 * Target: Java 17.
 * DO NOT use deliberately noncompliant cases in production.
 *
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Inspected SecretKey rule:
 * - GetEnc: keyMaterial = getEncoded().
 * - Destroy: destroy().
 * - ORDER: GetEnc*, Destroy?
 * - REQUIRES: generatedKey[this, _].
 * - ENSURES: preparedKeyMaterial[keyMaterial] after GetEnc.
 * - NEGATES: generatedKey[this, _] after Destroy.
 *
 * Consequences:
 * - No encoding operation is required.
 * - Destruction is optional, not mandatory cleanup.
 * - Repeated encoding is permitted before destruction.
 * - Destruction may occur without any preceding encoding.
 * - A second destruction or an encoding after destruction violates ORDER.
 * - The SecretKey rule has no algorithm or key-size value constraints.
 * - getAlgorithm(), getFormat(), and isDestroyed() are not modeled events.
 * - Metadata queries neither establish generatedKey nor restore it.
 *
 * Supporting rules inspected at the same revision:
 * - KeyGenerator: Get, Init?, GenKey; compliant generation supplies
 *   generatedKey[key, algorithm]. Each generator below generates once.
 * - SecretKeySpec: Con; compliant construction supplies generatedKey.
 *   Its material requires preparedKeyMaterial OR randomized provenance.
 * - SecureRandom: default construction followed by nextBytes(material)
 *   supplies randomized[material].
 *
 * Intended diagnostic classification:
 * - Missing generatedKey -> KEY_MATERIAL/ImproperGenerated.
 * - Missing preparedKeyMaterial/randomized in SecretKeySpec construction
 *   -> KEY_MATERIAL/ImproperGenerated.
 * - Invalid modeled operation ordering -> API_MISUSE/UnexpectedCall.
 *
 * JCA distinctions:
 * - SecretKey is an interface, not directly constructible.
 * - getEncoded() may return null for a key that does not support encoding.
 * - Destroyable's default destroy() throws DestroyFailedException.
 * - Provider implementations need not support successful destruction.
 * - Post-destruction fixtures describe normal-return paths only.
 * - CrySL predicate negation is not proof of actual memory zeroization.
 * - Destroy negates generatedKey for the original key; it does not negate
 *   preparedKeyMaterial already established for an exported byte array.
 *
 * Analysis assumptions:
 * - Numbered methods are independent fixture entry points.
 * - Private helpers are analyzed in their callers' contexts.
 * - External keys are non-null and lack supplied generatedKey provenance.
 * - Aliases and fresh holder fields preserve object identity.
 * - JDK implementation bodies are library code, not extra fixtures.
 *
 * ISSUE and NO ISSUE refer to the relevant inspected rules, not general
 * runtime correctness, confidentiality, or production-security guarantees.
 * Conditional findings apply only to the identified violating paths.
 * CC annotations identify intended primary findings, not exact counts.
 * Cascading findings, inherited-method dispatch, and helper/field/branch
 * precision require scanner validation.
 *
 * Compilation, execution, and scanner validation were not performed.
 */
public class SecretKeyTests {

    // =========================================================================
    // SECTION 1: COMPLIANT KEY SOURCES AND OPTIONAL OPERATIONS
    // =========================================================================

    /** 01. Approved AES-128 generation followed by encoding - NO ISSUE. */
    public byte[] test01Aes128Encoding() throws NoSuchAlgorithmException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(128);

        SecretKey key = generator.generateKey();
        return key.getEncoded();
    }

    /** 02. Approved AES-192 generation followed by encoding - NO ISSUE. */
    public byte[] test02Aes192Encoding() throws NoSuchAlgorithmException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(192);

        SecretKey key = generator.generateKey();
        return key.getEncoded();
    }

    /** 03. Approved AES-256 generation followed by encoding - NO ISSUE. */
    public byte[] test03Aes256Encoding() throws NoSuchAlgorithmException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);

        SecretKey key = generator.generateKey();
        return key.getEncoded();
    }

    /**
     * 04. Approved HMAC key with provider-default initialization - NO ISSUE.
     * KeyGenerator Init is optional. SecretKey's required algorithm argument
     * is a wildcard, so the generated key need not be an AES key.
     */
    public byte[] test04HmacEncoding() throws NoSuchAlgorithmException {
        KeyGenerator generator = KeyGenerator.getInstance("HmacSHA256");

        SecretKey key = generator.generateKey();
        return key.getEncoded();
    }

    /**
     * 05. Return a generated key without encoding or destruction - NO ISSUE.
     * The empty SecretKey event trace is accepted by GetEnc*, Destroy?.
     */
    public SecretKey test05NoSecretKeyEvents()
            throws NoSuchAlgorithmException {
        return freshAesKey();
    }

    /**
     * 06. Encode the same generated key repeatedly - NO ISSUE.
     * There is no single-use restriction on GetEnc.
     */
    public byte[][] test06RepeatedEncoding()
            throws NoSuchAlgorithmException {
        SecretKey key = freshAesKey();

        byte[] first = key.getEncoded();
        byte[] second = key.getEncoded();

        return new byte[][] {first, second};
    }

    /**
     * 07. SecretKeySpec backed by cryptographically randomized material -
     * NO ISSUE.
     * Compliant SecretKeySpec construction supplies generatedKey.
     */
    public byte[] test07RandomizedSpecificationEncoding() {
        byte[] material = new byte[16];

        SecureRandom random = new SecureRandom();
        random.nextBytes(material);

        SecretKey key = new SecretKeySpec(material, "AES");
        return key.getEncoded();
    }

    /**
     * 08. Metadata queries on a generated key - NO ISSUE.
     * None of these methods is a SecretKey event in the inspected rule.
     */
    public String[] test08MetadataQueries()
            throws NoSuchAlgorithmException {
        SecretKey key = freshAesKey();

        return new String[] {
                key.getAlgorithm(),
                key.getFormat(),
                Boolean.toString(key.isDestroyed())
        };
    }

    // =========================================================================
    // SECTION 2: COMPLIANT DESTRUCTION AND PROVENANCE PROPAGATION
    // =========================================================================

    /**
     * 09. Destroy without first exporting key material - NO ISSUE.
     * Zero GetEnc events followed by one Destroy event is permitted.
     */
    public void test09DestroyWithoutEncoding()
            throws NoSuchAlgorithmException, DestroyFailedException {
        SecretKey key = freshAesKey();
        key.destroy();
    }

    /** 10. Encode once, then destroy - NO ISSUE. */
    public byte[] test10EncodeThenDestroy()
            throws NoSuchAlgorithmException, DestroyFailedException {
        SecretKey key = freshAesKey();

        byte[] encoded = key.getEncoded();
        key.destroy();

        return encoded;
    }

    /** 11. Encode repeatedly, then destroy once - NO ISSUE. */
    public byte[][] test11RepeatedEncodingThenDestroy()
            throws NoSuchAlgorithmException, DestroyFailedException {
        SecretKey key = freshAesKey();

        byte[] first = key.getEncoded();
        byte[] second = key.getEncoded();
        key.destroy();

        return new byte[][] {first, second};
    }

    /**
     * 12. Query isDestroyed() after the modeled Destroy - NO ISSUE.
     * This unmodeled query does not restore generatedKey.
     * The label does not guarantee successful provider-level destruction.
     */
    public boolean test12DestructionStatusQuery()
            throws NoSuchAlgorithmException, DestroyFailedException {
        SecretKey key = freshAesKey();

        key.destroy();
        return key.isDestroyed();
    }

    /**
     * 13. Encode through a SecretKey alias, then destroy the original -
     * NO ISSUE.
     * Both references denote the same generated object.
     */
    public byte[] test13SecretKeyAliasLifecycle()
            throws NoSuchAlgorithmException, DestroyFailedException {
        SecretKey original = freshAesKey();
        SecretKey alias = original;

        byte[] encoded = alias.getEncoded();
        original.destroy();

        return encoded;
    }

    /**
     * 14. Key and Destroyable aliases preserve the valid lifecycle -
     * NO ISSUE.
     * The inherited operations still act on the same SecretKey object.
     */
    public byte[] test14SuperinterfaceAliases()
            throws NoSuchAlgorithmException, DestroyFailedException {
        SecretKey key = freshAesKey();

        Key encodingAlias = key;
        Destroyable destructionAlias = key;

        byte[] encoded = encodingAlias.getEncoded();
        destructionAlias.destroy();

        return encoded;
    }

    /**
     * 15. Pass a generated key to an encoding-and-destruction helper -
     * NO ISSUE.
     * The helper receives the caller's generatedKey provenance.
     */
    public byte[] test15LifecycleInHelper()
            throws NoSuchAlgorithmException, DestroyFailedException {
        SecretKey key = freshAesKey();
        return encodeThenDestroy(key);
    }

    /**
     * 16. Store a generated key in a fresh holder field - NO ISSUE.
     * The field reference preserves the key's identity and provenance.
     */
    public byte[] test16FieldStoredKey()
            throws NoSuchAlgorithmException, DestroyFailedException {
        KeyHolder holder = new KeyHolder();
        holder.key = freshAesKey();

        byte[] encoded = holder.key.getEncoded();
        holder.key.destroy();

        return encoded;
    }

    /**
     * 17. Both branches produce approved AES keys - NO ISSUE.
     * Every path reaching getEncoded() has generatedKey provenance.
     */
    public byte[] test17BothBranchesGenerated(boolean useAes256)
            throws NoSuchAlgorithmException {
        SecretKey key;

        if (useAes256) {
            KeyGenerator generator = KeyGenerator.getInstance("AES");
            generator.init(256);
            key = generator.generateKey();
        } else {
            key = freshAesKey();
        }

        return key.getEncoded();
    }

    /**
     * 18. Optional encoding loop followed by one destruction - NO ISSUE.
     * Zero iterations are valid; ignored encoding results are also valid.
     */
    public void test18OptionalEncodingLoop(int readCount)
            throws NoSuchAlgorithmException, DestroyFailedException {
        SecretKey key = freshAesKey();

        for (int i = 0; i < readCount; i++) {
            key.getEncoded();
        }

        key.destroy();
    }

    // =========================================================================
    // SECTION 3: ORDER VIOLATIONS
    // =========================================================================

    /**
     * 19. Encode after destruction - ISSUE.
     * GetEnc is not permitted after the terminal Destroy event.
     */
    public byte[] test19EncodingAfterDestroy()
            throws NoSuchAlgorithmException, DestroyFailedException {
        SecretKey key = freshAesKey();

        key.destroy();
        return key.getEncoded(); // CC: API_MISUSE/UnexpectedCall
    }

    /**
     * 20. Destroy the same key twice - ISSUE.
     * Destroy? permits at most one modeled destruction.
     */
    public void test20RepeatedDestroy()
            throws NoSuchAlgorithmException, DestroyFailedException {
        SecretKey key = freshAesKey();

        key.destroy();
        key.destroy(); // CC: API_MISUSE/UnexpectedCall
    }

    /**
     * 21. Encode through an alias after destroying the original - ISSUE.
     * An alias does not refer to a fresh, undestroyed key.
     */
    public byte[] test21AliasEncodingAfterDestroy()
            throws NoSuchAlgorithmException, DestroyFailedException {
        SecretKey original = freshAesKey();
        SecretKey alias = original;

        original.destroy();
        return alias.getEncoded(); // CC: API_MISUSE/UnexpectedCall
    }

    /**
     * 22. Destroy again through a Destroyable alias - ISSUE.
     * Changing the reference's interface type does not reset the lifecycle.
     */
    public void test22RepeatedDestroyThroughAlias()
            throws NoSuchAlgorithmException, DestroyFailedException {
        SecretKey key = freshAesKey();
        Destroyable alias = key;

        key.destroy();
        alias.destroy(); // CC: API_MISUSE/UnexpectedCall
    }

    /**
     * 23. Conditional destruction before encoding - ISSUE when destroyFirst
     * is true and destroy() returns normally.
     * The false branch, considered alone, has NO ISSUE.
     */
    public byte[] test23ConditionalDestroyThenEncoding(
            boolean destroyFirst)
            throws NoSuchAlgorithmException, DestroyFailedException {
        SecretKey key = freshAesKey();

        if (destroyFirst) {
            key.destroy();
        }

        return key.getEncoded(); // CC: API_MISUSE/UnexpectedCall
    }

    /**
     * 24. Encoding loop after destruction - ISSUE.
     * Entering a loop does not make GetEnc valid again.
     */
    public void test24EncodingLoopAfterDestroy()
            throws NoSuchAlgorithmException, DestroyFailedException {
        SecretKey key = freshAesKey();
        key.destroy();

        for (int i = 0; i < 2; i++) {
            key.getEncoded(); // CC: API_MISUSE/UnexpectedCall
        }
    }

    // =========================================================================
    // SECTION 4: MISSING generatedKey PROVENANCE
    // =========================================================================

    /**
     * 25. Encode an external key without proven generation - ISSUE.
     * The operation is ordering-valid; generatedKey[this, _] is missing.
     * This does not prove that the external key is actually insecure.
     */
    public byte[] test25UnprovenExternalKeyEncoding(
            SecretKey externalKey) {
        return externalKey.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 26. Destroy an external key without proven generation - ISSUE.
     * A first Destroy is ordering-valid, but the required predicate is
     * still missing under the stated external-key assumptions.
     */
    public void test26UnprovenExternalKeyDestroy(
            SecretKey externalKey) throws DestroyFailedException {
        externalKey.destroy(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 27. Build a key from a zero-filled array, then encode it - ISSUE.
     *
     * The SecretKeySpec constructor lacks preparedKeyMaterial/randomized
     * provenance. Consequently, it does not establish compliant
     * generatedKey provenance for the subsequent SecretKey operation.
     * There is no String-derived-material violation in this fixture.
     */
    public byte[] test27ZeroFilledKeyMaterial() {
        SecretKey key =
                new SecretKeySpec(new byte[16], "AES"); // CC: KEY_MATERIAL/ImproperGenerated

        return key.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 28. Select a generated key or an unproven external key - ISSUE on the
     * external-key path.
     * The locally generated alternative, considered alone, has NO ISSUE.
     */
    public byte[] test28ConditionalKeyProvenance(
            SecretKey externalKey,
            boolean useExternal) throws NoSuchAlgorithmException {
        SecretKey key = useExternal ? externalKey : freshAesKey();

        return key.getEncoded(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    // =========================================================================
    // SECTION 5: preparedKeyMaterial AND ITS SCOPE
    // =========================================================================

    /**
     * 29. Use a valid exported encoding to construct another specification -
     * NO ISSUE.
     * GetEnc establishes the preparedKeyMaterial required by SecretKeySpec.
     */
    public SecretKey test29PreparedMaterialForSpecification()
            throws NoSuchAlgorithmException {
        SecretKey original = freshAesKey();
        byte[] encoded = original.getEncoded();

        if (encoded == null) {
            throw new IllegalStateException("Key does not support encoding");
        }

        return new SecretKeySpec(encoded, "AES");
    }

    /**
     * 30. Capture an encoding, destroy the original, then construct and encode
     * a different key object - NO ISSUE under the inspected rules.
     *
     * Destroy negates generatedKey for the original object, not the
     * preparedKeyMaterial predicate on its previously exported array.
     * Compliant SecretKeySpec construction establishes generatedKey for
     * the new object. No GetEnc occurs on the destroyed original.
     *
     * This is a predicate-scope fixture, not a recommendation to recreate
     * destroyed secrets or a guarantee about how a provider clears memory.
     */
    public byte[] test30CapturedMaterialAfterOriginalDestroy()
            throws NoSuchAlgorithmException, DestroyFailedException {
        SecretKey original = freshAesKey();
        byte[] encoded = original.getEncoded();

        if (encoded == null) {
            throw new IllegalStateException("Key does not support encoding");
        }

        original.destroy();

        SecretKey reconstructed = new SecretKeySpec(encoded, "AES");
        return reconstructed.getEncoded();
    }

    // =========================================================================
    // HELPERS: NOT ADDITIONAL NUMBERED FIXTURES
    // =========================================================================

    /**
     * Produces a fresh approved AES key - NO ISSUE.
     * Every invocation uses a new generator with exactly one GenKey event.
     */
    private static SecretKey freshAesKey()
            throws NoSuchAlgorithmException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(128);
        return generator.generateKey();
    }

    /**
     * Helper for fixture 15 - NO ISSUE in that caller's context.
     * Its key argument carries the caller's generatedKey provenance.
     */
    private static byte[] encodeThenDestroy(SecretKey key)
            throws DestroyFailedException {
        byte[] encoded = key.getEncoded();
        key.destroy();
        return encoded;
    }

    private static final class KeyHolder {
        private SecretKey key;
    }
}