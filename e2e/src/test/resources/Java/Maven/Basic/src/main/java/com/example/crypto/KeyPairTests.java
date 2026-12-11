package com.example.crypto;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectOutputStream;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.List;

/**
 * Static-analysis fixtures for java.security.KeyPair.
 *
 * These are source fixtures, not a runnable JUnit suite.
 * DO NOT use intentionally insecure or runtime-error cases in production.
 *
 * Expectations target Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * KeyPair rule:
 * - Explicit construction requires generatedPubkey for the public key
 *   and generatedPrivkey for the private key.
 * - Without an explicit constructor call, generatedKeypair provenance
 *   is required, normally supplied by KeyPairGenerator.
 * - Successful getters establish provenance for the returned key.
 * - Construction alone completes the modeled lifecycle.
 * - Getters are optional and may be repeated in any order.
 * - No initialization, finalization, or cleanup method is required.
 * - Mathematical key matching and algorithm compatibility are not checked.
 *
 * Generation helpers satisfy the pinned KeyPairGenerator rule:
 * - RSA: 3072 or 4096 bits.
 * - EC: 256 bits.
 * - DSA: 3072 bits.
 * - A new generator is used for each generation operation.
 *
 * General assumptions:
 * - Message arrays are non-null.
 * - External KeyPair arguments are non-null holders.
 * - External keys are runtime-compatible where used by Signature, but
 *   deliberately have no analyzer-proven generation provenance.
 * - Null-component fixtures intentionally violate those key assumptions.
 * - Standard OpenJDK providers support the algorithms used here.
 *
 * "NO ISSUE" means no intended violation of the inspected CrySL rules.
 * It does not guarantee a secure application protocol.
 *
 * CC annotations mark intended primary diagnostic locations.
 * Additional findings, null handling, collection tracking, and
 * interprocedural provenance propagation require scanner verification.
 */
public class KeyPairTests {

    // =========================================================================
    // SECTION 1: VALID BASE CASES AND GETTER BEHAVIOR
    // =========================================================================

    /**
     * 01. Generated RSA pair supplies both signing and verification keys -
     * NO ISSUE. Tests propagation through both KeyPair getters.
     */
    public boolean test01GeneratedRsaSignatureRoundTrip(byte[] message)
            throws GeneralSecurityException {
        KeyPair pair = newRsaKeyPair();

        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(pair.getPrivate());
        signer.update(message);
        byte[] encodedSignature = signer.sign();

        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(pair.getPublic());
        verifier.update(message);

        return verifier.verify(encodedSignature);
    }

    /**
     * 02. Generated EC pair used for ECDSA signing and verification -
     * NO ISSUE.
     */
    public boolean test02GeneratedEcSignatureRoundTrip(byte[] message)
            throws GeneralSecurityException {
        KeyPair pair = newEcKeyPair();

        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(pair.getPrivate());
        signer.update(message);
        byte[] encodedSignature = signer.sign();

        Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(pair.getPublic());
        verifier.update(message);

        return verifier.verify(encodedSignature);
    }

    /** 03. Generated DSA pair with both getters - NO ISSUE. */
    public Key[] test03GeneratedDsaKeys()
            throws GeneralSecurityException {
        KeyPair pair = newDsaKeyPair();

        return new Key[] {
                pair.getPublic(),
                pair.getPrivate()
        };
    }

    /**
     * 04. Allowlisted 4096-bit RSA generation and public-key metadata -
     * NO ISSUE. Accessing the private key is not required.
     */
    public int test04Rsa4096PublicKeySize()
            throws GeneralSecurityException {
        KeyPair pair = newRsa4096KeyPair();
        RSAPublicKey publicKey = (RSAPublicKey) pair.getPublic();

        return publicKey.getModulus().bitLength();
    }

    /**
     * 05. Explicit constructor receives matching, proven key components -
     * NO ISSUE.
     */
    public KeyPair test05ReassembleGeneratedPair()
            throws GeneralSecurityException {
        KeyPair generated = newRsaKeyPair();

        return new KeyPair(
                generated.getPublic(),
                generated.getPrivate());
    }

    /**
     * 06. Explicit construction without subsequent getters - NO ISSUE.
     * Unlike cryptographic computation objects, KeyPair needs no terminal call.
     */
    public void test06ConstructorOnly()
            throws GeneralSecurityException {
        KeyPair generated = newRsaKeyPair();

        KeyPair unusedHolder = new KeyPair(
                generated.getPublic(),
                generated.getPrivate());
    }

    /** 07. Retrieve only the public key - NO ISSUE. */
    public PublicKey test07PublicGetterOnly()
            throws GeneralSecurityException {
        KeyPair pair = newRsaKeyPair();

        return pair.getPublic();
    }

    /** 08. Retrieve only the private key - NO ISSUE. */
    public PrivateKey test08PrivateGetterOnly()
            throws GeneralSecurityException {
        KeyPair pair = newRsaKeyPair();

        return pair.getPrivate();
    }

    /**
     * 09. Repeated and interleaved getters - NO ISSUE.
     * KeyPair returns the stored key references; getters do not consume them.
     */
    public boolean test09RepeatedGettersPreserveIdentity()
            throws GeneralSecurityException {
        KeyPair pair = newRsaKeyPair();

        PublicKey firstPublic = pair.getPublic();
        PrivateKey firstPrivate = pair.getPrivate();
        PrivateKey secondPrivate = pair.getPrivate();
        PublicKey secondPublic = pair.getPublic();

        return firstPublic == secondPublic
                && firstPrivate == secondPrivate
                && pair.getPublic() == firstPublic
                && pair.getPrivate() == firstPrivate;
    }

    /**
     * 10. KeyPair accessed through local and Object aliases - NO ISSUE.
     * Every reference identifies the same generated holder.
     */
    public Key[] test10LocalAndObjectAliases()
            throws GeneralSecurityException {
        KeyPair original = newRsaKeyPair();
        KeyPair alias = original;
        Object objectAlias = alias;
        KeyPair recovered = (KeyPair) objectAlias;

        return new Key[] {
                alias.getPublic(),
                recovered.getPrivate()
        };
    }

    // =========================================================================
    // SECTION 2: VALID INTERPROCEDURAL AND CONTROL-FLOW CASES
    // =========================================================================

    /**
     * 11. Proven key components passed to a constructor helper - NO ISSUE.
     * The helper's constructor must receive both generation predicates.
     */
    public PrivateKey test11ConstructionInHelper()
            throws GeneralSecurityException {
        KeyPair generated = newRsaKeyPair();

        KeyPair reconstructed = assembleProvenKeys(
                generated.getPublic(),
                generated.getPrivate());

        return reconstructed.getPrivate();
    }

    /**
     * 12. Reconstructed holder created in a factory helper, read by caller -
     * NO ISSUE.
     */
    public Key[] test12ReconstructedPairReturnedByHelper()
            throws GeneralSecurityException {
        KeyPair pair = newReconstructedRsaKeyPair();

        return new Key[] {
                pair.getPublic(),
                pair.getPrivate()
        };
    }

    /**
     * 13. Field-stored holder read by another helper - NO ISSUE.
     * The holder is local to this fixture invocation.
     */
    public PrivateKey test13FieldAndHelperDataflow()
            throws GeneralSecurityException {
        KeyPair generated = newRsaKeyPair();
        PairHolder holder = new PairHolder();

        holder.pair = new KeyPair(
                generated.getPublic(),
                generated.getPrivate());

        return readStoredPrivateKey(holder);
    }

    /**
     * 14. Both branches select generated pairs - NO ISSUE.
     * The generatedKeypair requirement accepts either allowed algorithm.
     */
    public Key[] test14BothBranchesHaveProvenance(boolean selectEc)
            throws GeneralSecurityException {
        KeyPair selected;

        if (selectEc) {
            selected = newEcKeyPair();
        } else {
            selected = newRsaKeyPair();
        }

        return new Key[] {
                selected.getPublic(),
                selected.getPrivate()
        };
    }

    /**
     * 15. Generate and reconstruct a batch of pairs - NO ISSUE.
     * An empty batch creates no pair. Every generator performs one Gen event.
     */
    public KeyPair[] test15BatchReconstruction(int count)
            throws GeneralSecurityException {
        if (count < 0) {
            throw new IllegalArgumentException("count must be nonnegative");
        }

        KeyPair[] result = new KeyPair[count];

        for (int i = 0; i < count; i++) {
            KeyPair generated = newRsaKeyPair();

            result[i] = new KeyPair(
                    generated.getPublic(),
                    generated.getPrivate());
        }

        return result;
    }

    /**
     * 16. Generated holders pass through a collection - NO ISSUE.
     * Exercises container and branch-sensitive provenance tracking.
     */
    public PublicKey test16CollectionStoredPairs(boolean selectEc)
            throws GeneralSecurityException {
        List<KeyPair> pairs = new ArrayList<>();
        pairs.add(newRsaKeyPair());
        pairs.add(newEcKeyPair());

        KeyPair selected = pairs.get(selectEc ? 1 : 0);

        return selected.getPublic();
    }

    /**
     * 17. Early return before getters - NO ISSUE.
     * The explicit constructor already completes the holder's lifecycle.
     */
    public KeyPair test17EarlyReturnWithoutInspection(boolean skipInspection)
            throws GeneralSecurityException {
        KeyPair generated = newRsaKeyPair();
        KeyPair pair = new KeyPair(
                generated.getPublic(),
                generated.getPrivate());

        if (skipInspection) {
            return pair;
        }

        pair.getPublic();
        pair.getPrivate();

        return pair;
    }

    /**
     * 18. Overwrite a constructed holder without reading it - NO ISSUE.
     * The discarded holder has no unfinished operation.
     */
    public PublicKey test18OverwriteHolderWithoutGetters()
            throws GeneralSecurityException {
        KeyPair generated = newRsaKeyPair();

        KeyPair pair = new KeyPair(
                generated.getPublic(),
                generated.getPrivate());

        pair = newEcKeyPair();

        return pair.getPublic();
    }

    // =========================================================================
    // SECTION 3: CONSTRUCTOR KEY-PROVENANCE FINDINGS
    // =========================================================================

    /**
     * 19. Both constructor arguments lack generation evidence.
     * Missing provenance is not proof that either key is intrinsically weak.
     */
    public KeyPair test19BothComponentsUnproven(
            PublicKey unprovenPublic,
            PrivateKey unprovenPrivate) {
        return new KeyPair(unprovenPublic, unprovenPrivate); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 20. Only the public component lacks generatedPubkey.
     * The private component comes from an allowed generator.
     */
    public KeyPair test20UnprovenPublicComponent(PublicKey unprovenPublic)
            throws GeneralSecurityException {
        KeyPair generated = newRsaKeyPair();
        PrivateKey privateKey = generated.getPrivate();

        return new KeyPair(unprovenPublic, privateKey); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 21. Only the private component lacks generatedPrivkey.
     * The public component comes from an allowed generator.
     */
    public KeyPair test21UnprovenPrivateComponent(PrivateKey unprovenPrivate)
            throws GeneralSecurityException {
        KeyPair generated = newRsaKeyPair();
        PublicKey publicKey = generated.getPublic();

        return new KeyPair(publicKey, unprovenPrivate); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 22. Null public component.
     * JCA accepts this holder, but null cannot establish generatedPubkey.
     */
    public KeyPair test22NullPublicComponent()
            throws GeneralSecurityException {
        KeyPair generated = newRsaKeyPair();

        return new KeyPair(null, generated.getPrivate()); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 23. Null private component.
     * JCA accepts this holder, but null cannot establish generatedPrivkey.
     */
    public KeyPair test23NullPrivateComponent()
            throws GeneralSecurityException {
        KeyPair generated = newRsaKeyPair();

        return new KeyPair(generated.getPublic(), null); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 24. Conditional public-key source.
     * The finding is expected on the externally supplied component path.
     */
    public KeyPair test24ConditionalPublicKeySource(
            PublicKey unprovenPublic,
            boolean useExternal)
            throws GeneralSecurityException {
        KeyPair generated = newRsaKeyPair();

        PublicKey publicKey = useExternal
                ? unprovenPublic
                : generated.getPublic();

        PrivateKey privateKey = generated.getPrivate();

        return new KeyPair(publicKey, privateKey); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 25. Unproven private component stored in a field.
     * Assignment to a field does not establish generation provenance.
     */
    public KeyPair test25FieldStoredUnprovenComponent(
            PrivateKey unprovenPrivate)
            throws GeneralSecurityException {
        KeyPair generated = newRsaKeyPair();
        KeyComponentHolder holder = new KeyComponentHolder();

        holder.publicKey = generated.getPublic();
        holder.privateKey = unprovenPrivate;

        return new KeyPair(holder.publicKey, holder.privateKey); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 26. Unproven components passed through a helper.
     * The annotation is inside assembleUnprovenKeys(), on the constructor,
     * rather than on this ordinary helper invocation.
     */
    public KeyPair test26UnprovenComponentsThroughHelper(
            PublicKey unprovenPublic,
            PrivateKey unprovenPrivate) {
        return assembleUnprovenKeys(unprovenPublic, unprovenPrivate);
    }

    // =========================================================================
    // SECTION 4: HOLDER PROVENANCE AND DOWNSTREAM PROPAGATION
    // =========================================================================

    /**
     * 27. Public getter on an externally supplied holder.
     * No constructor or generatedKeypair evidence is available.
     */
    public PublicKey test27UnprovenHolderPublicGetter(KeyPair unprovenPair) {
        return unprovenPair.getPublic(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 28. Private getter on an externally supplied holder.
     * Runtime-valid keys may still lack the rule's required provenance.
     */
    public PrivateKey test28UnprovenHolderPrivateGetter(KeyPair unprovenPair) {
        return unprovenPair.getPrivate(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 29. Weak RSA size prevents approved generatedKeypair provenance.
     * The size finding belongs to KeyPairGenerator.initialize().
     * The returned holder subsequently lacks the getter's requirement.
     */
    public PrivateKey test29WeakRsaGenerationPropagatesToGetter()
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");

        generator.initialize(1024); // CC: KEY_MATERIAL/InvalidValue "1024"
        KeyPair pair = generator.generateKeyPair();

        return pair.getPrivate(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 30. RSA-2048 is excluded by the pinned size allowlist.
     * This is a rule-policy finding, not a claim that RSA-2048 is broken.
     */
    public PublicKey test30Rsa2048ExcludedByPinnedRule()
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");

        generator.initialize(2048); // CC: KEY_MATERIAL/InvalidValue "2048"
        KeyPair pair = generator.generateKeyPair();

        return pair.getPublic(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 31. One branch selects a generated holder; another selects an
     * externally supplied holder without provenance.
     */
    public PrivateKey test31ConditionalHolderProvenance(
            KeyPair unprovenPair,
            boolean useExternal)
            throws GeneralSecurityException {
        KeyPair selected;

        if (useExternal) {
            selected = unprovenPair;
        } else {
            selected = newRsaKeyPair();
        }

        return selected.getPrivate(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 32. Invalid constructor provenance propagates to a Signature consumer.
     * Repackaging an unproven private key must not make it approved.
     * Assume the supplied private key is runtime-compatible with RSA.
     */
    public byte[] test32UnprovenPrivateKeyPropagatesToSignature(
            PrivateKey unprovenPrivate,
            byte[] message)
            throws GeneralSecurityException {
        KeyPair generated = newRsaKeyPair();

        KeyPair pair = new KeyPair(generated.getPublic(), unprovenPrivate); // CC: KEY_MATERIAL/ImproperGenerated
        PrivateKey signingKey = pair.getPrivate();

        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(signingKey); // CC: KEY_MATERIAL/ImproperGenerated
        signer.update(message);

        return signer.sign();
    }

    // =========================================================================
    // SECTION 5: KEY MATCHING, API DISTINCTIONS AND COVERAGE GAPS
    // =========================================================================

    /**
     * 33. Public and private components come from different RSA pairs -
     * NO CRYSL FINDING EXPECTED.
     *
     * Both generation predicates are satisfied, but the keys do not match.
     * The method returns true when verification detects that mismatch.
     */
    public boolean test33MismatchedRsaComponentsAreNotRejectedByRule(
            byte[] message)
            throws GeneralSecurityException {
        KeyPair firstSource = newRsaKeyPair();
        KeyPair secondSource = newRsaKeyPair();

        KeyPair mismatched = new KeyPair(
                firstSource.getPublic(),
                secondSource.getPrivate()); // SECURITY GAP: matching is not checked; no CC finding expected.

        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(mismatched.getPrivate());
        signer.update(message);
        byte[] encodedSignature = signer.sign();

        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(mismatched.getPublic());
        verifier.update(message);

        return !verifier.verify(encodedSignature);
    }

    /**
     * 34. RSA public key combined with EC private key -
     * NO CRYSL FINDING EXPECTED.
     *
     * KeyPair performs no algorithm compatibility validation.
     * Both independent generation predicates are satisfied.
     */
    public KeyPair test34MixedAlgorithmComponents()
            throws GeneralSecurityException {
        KeyPair rsa = newRsaKeyPair();
        KeyPair ec = newEcKeyPair();

        return new KeyPair(rsa.getPublic(), ec.getPrivate()); // SECURITY GAP: incompatible components are accepted; no CC finding expected.
    }

    /**
     * 35. Mixed-algorithm holder used by an incompatible Signature -
     * NO CRYSL FINDING EXPECTED, but a runtime key-compatibility error.
     *
     * Neither the KeyPair rule nor the Signature rule relates these
     * independently proven keys to the selected signature algorithm.
     */
    public byte[] test35MixedPairUsedByIncompatibleSignature(byte[] message)
            throws GeneralSecurityException {
        KeyPair rsa = newRsaKeyPair();
        KeyPair ec = newEcKeyPair();

        KeyPair mixed = new KeyPair(
                rsa.getPublic(),
                ec.getPrivate());

        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(mixed.getPrivate()); // API ONLY: throws InvalidKeyException.
        signer.update(message);

        return signer.sign();
    }

    /**
     * 36. Two holders contain exactly the same key objects -
     * NO ISSUE.
     *
     * KeyPair does not implement component-based equals().
     * Distinct holders are unequal even when both stored references match.
     */
    public boolean test36HolderEqualityUsesObjectIdentity()
            throws GeneralSecurityException {
        KeyPair generated = newRsaKeyPair();
        PublicKey publicKey = generated.getPublic();
        PrivateKey privateKey = generated.getPrivate();

        KeyPair first = new KeyPair(publicKey, privateKey);
        KeyPair second = new KeyPair(publicKey, privateKey);

        return first != second
                && !first.equals(second)
                && first.getPublic() == second.getPublic()
                && first.getPrivate() == second.getPrivate();
    }

    /**
     * 37. Export the private key encoding -
     * NO CRYSL FINDING EXPECTED.
     *
     * Getter provenance does not prevent disclosure of secret material.
     * The recipient must protect and eventually wipe the returned bytes.
     */
    public byte[] test37PrivateKeyEncodingExport()
            throws GeneralSecurityException {
        KeyPair pair = newRsaKeyPair();

        return pair.getPrivate().getEncoded(); // SECURITY-SENSITIVE: exports private key bytes; no CC finding expected.
    }

    /**
     * 38. Serialize an entire KeyPair without encryption -
     * NO KEYPAIR RULE FINDING EXPECTED.
     *
     * KeyPair is Serializable. Its serialized representation can contain
     * private key material; it is not equivalent to exporting a public key.
     * Confidentiality of the returned byte array is outside this rule.
     */
    public byte[] test38SerializeEntirePair()
            throws GeneralSecurityException, IOException {
        KeyPair generated = newRsaKeyPair();

        KeyPair pair = new KeyPair(
                generated.getPublic(),
                generated.getPrivate());

        ByteArrayOutputStream output = new ByteArrayOutputStream();

        try (ObjectOutputStream stream = new ObjectOutputStream(output)) {
            stream.writeObject(pair); // SECURITY-SENSITIVE: serializes the private component; no CC finding expected.
        }

        return output.toByteArray();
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

    /**
     * Called only with proven components by fixture 11.
     * Construction does not introduce an unfinished lifecycle.
     */
    private static KeyPair assembleProvenKeys(
            PublicKey publicKey,
            PrivateKey privateKey) {
        return new KeyPair(publicKey, privateKey);
    }

    /**
     * Called with unproven components by fixture 26.
     * The finding belongs on the actual constructor invocation.
     */
    private static KeyPair assembleUnprovenKeys(
            PublicKey publicKey,
            PrivateKey privateKey) {
        return new KeyPair(publicKey, privateKey); // CC: KEY_MATERIAL/ImproperGenerated
    }

    private static KeyPair newReconstructedRsaKeyPair()
            throws GeneralSecurityException {
        KeyPair generated = newRsaKeyPair();

        return new KeyPair(
                generated.getPublic(),
                generated.getPrivate());
    }

    private static PrivateKey readStoredPrivateKey(PairHolder holder) {
        return holder.pair.getPrivate();
    }

    private static final class PairHolder {
        private KeyPair pair;
    }

    private static final class KeyComponentHolder {
        private PublicKey publicKey;
        private PrivateKey privateKey;
    }
}