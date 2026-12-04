package com.example.crypto;

import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.util.Arrays;
import javax.crypto.KeyAgreement;
import javax.crypto.SecretKey;
import javax.crypto.ShortBufferException;
import javax.crypto.spec.DHGenParameterSpec;
import javax.crypto.spec.DHParameterSpec;

/**
 * 30 static-analysis fixtures for javax.crypto.KeyAgreement.
 *
 * These are source fixtures, not a runnable JUnit suite.
 * Negative fixtures may throw before reaching later source lines.
 *
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Target:
 * https://github.com/SonarCryptography/Crypto-API-Rules/blob/c946670c5d7bff23d8c5bdd9706bf14a29283646/JavaCryptographicArchitecture/src/KeyAgreement.crysl
 *
 * Supporting rules:
 * - KeyPairGenerator.crysl
 * - KeyPair.crysl
 * - SecureRandom.crysl
 * - DHGenParameterSpec.crysl
 *
 * Target-rule semantics:
 * - Algorithms: DH, DiffieHellman, ECDH.
 * - ORDER: Get, Init, DoPhase, GenSecretBuffer.
 * - All three public getInstance overloads match the factory events.
 * - All four public init overloads are modeled.
 * - Requires generatedPrivkey for the init key.
 * - Requires generatedPubkey for the doPhase key.
 * - Requires randomized for an explicitly supplied SecureRandom.
 * - Explicit DH parameters require preparedDH.
 * - Explicit ECDH parameters require preparedEC.
 * - Omitted optional arguments are not caller-supplied unproven values.
 * - lastPhase has no constraint.
 * - generateSecret(String) is excluded by noCallTo[gs3].
 * - Metadata getters are not modeled lifecycle events.
 *
 * IMPORTANT PINNED-RULE DEFECT:
 * - gs1 is generateSecret().
 * - gs2 is generateSecret(byte[], int).
 * - g2 is getInstance(algorithm, _).
 * - The rule actually declares GenSecretBuffer := gs1 | g2.
 * - Therefore, gs2 does not satisfy the required terminal event.
 * - Fixtures 16-18 preserve that defect rather than silently correcting it.
 *
 * CC conventions:
 * - ALGORITHM/InvalidValue: rejected algorithm identifier.
 * - KEY_MATERIAL/ImproperGenerated: missing key/randomness predicate.
 * - GENERAL/ImproperGenerated: missing preparedDH predicate.
 * - API_MISUSE/UnexpectedCall: violation of the single-cycle ORDER.
 * - API_MISUSE/IncompleteOperation: unfinished modeled lifecycle.
 * - ConstraintError: the noCallTo[gs3] constraint violation.
 * - "MODEL MISMATCH" is descriptive, not a Sonar issue key.
 *
 * CC annotations identify primary intended diagnostics or known model
 * mismatches. They are not an exhaustive scanner-verified diagnostic list.
 * Secondary cascades, exception-flow effects, and final diagnostic locations
 * require validation. Conditional annotations apply to the indicated path.
 *
 * Normal fixtures assume stock OpenJDK 17 SunEC and SunJCE providers.
 * EC helpers generate P-256 keys; DH helpers use SunJCE's common 3072-bit
 * default domain parameters so independently generated peers share a group.
 * Custom provider behavior is not assumed.
 *
 * External inputs are assumed non-null and runtime-compatible unless a
 * fixture explicitly tests otherwise. They intentionally lack analyzer
 * proof; missing provenance does not itself prove cryptographic weakness.
 *
 * Returned byte arrays are raw agreement material, not application-ready
 * encryption keys. Production protocols require suitable key derivation
 * and authenticated peer-key handling.
 *
 * Compilation, execution, and scanner validation were not performed.
 */
public class KeyAgreementTests {

    // =========================================================================
    // SECTION 1: BASIC CASES — 01–10
    // =========================================================================

    /** 01. ECDH, implicit randomness, one final phase — NO RULE VIOLATION. */
    public byte[] test01BasicEcdh() throws GeneralSecurityException {
        KeyPair alice = ecKeyPair();
        KeyPair bob = ecKeyPair();

        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(alice.getPrivate());
        agreement.doPhase(bob.getPublic(), true);

        return agreement.generateSecret();
    }

    /** 02. DH with explicitly supplied valid randomness — NO RULE VIOLATION. */
    public byte[] test02DhWithExplicitRandom() throws GeneralSecurityException {
        KeyPair alice = dhKeyPair();
        KeyPair bob = dhKeyPair();
        SecureRandom random = new SecureRandom();

        KeyAgreement agreement = KeyAgreement.getInstance("DH");
        agreement.init(alice.getPrivate(), random);
        agreement.doPhase(bob.getPublic(), true);

        return agreement.generateSecret();
    }

    /**
     * 03. Approved DiffieHellman name and provider-name factory overload.
     * NO RULE VIOLATION.
     */
    public byte[] test03DiffieHellmanWithNamedProvider()
            throws GeneralSecurityException {
        KeyPair alice = dhKeyPair();
        KeyPair bob = dhKeyPair();

        KeyAgreement agreement =
                KeyAgreement.getInstance("DiffieHellman", "SunJCE");
        agreement.init(alice.getPrivate());
        agreement.doPhase(bob.getPublic(), true);

        return agreement.generateSecret();
    }

    /**
     * 04. Provider-object factory overload and metadata reads.
     * NO RULE VIOLATION. Metadata reads do not replace required lifecycle calls.
     */
    public byte[] test04EcdhWithProviderObject()
            throws GeneralSecurityException {
        KeyPair alice = ecKeyPair();
        KeyPair bob = ecKeyPair();

        Provider provider = Security.getProvider("SunEC");
        if (provider == null) {
            throw new IllegalStateException("This fixture requires SunEC");
        }

        KeyAgreement agreement = KeyAgreement.getInstance("ECDH", provider);
        agreement.getAlgorithm();
        agreement.getProvider();
        agreement.getAlgorithm();

        agreement.init(alice.getPrivate(), new SecureRandom());
        agreement.doPhase(bob.getPublic(), true);

        return agreement.generateSecret();
    }

    /**
     * 05. Both parties independently complete their agreement.
     * NO RULE VIOLATION. Each KeyAgreement follows exactly one modeled cycle.
     */
    public boolean test05TwoPartySecretEquality()
            throws GeneralSecurityException {
        KeyPair alice = ecKeyPair();
        KeyPair bob = ecKeyPair();

        KeyAgreement aliceAgreement = KeyAgreement.getInstance("ECDH");
        aliceAgreement.init(alice.getPrivate());
        aliceAgreement.doPhase(bob.getPublic(), true);
        byte[] aliceSecret = aliceAgreement.generateSecret();

        KeyAgreement bobAgreement = KeyAgreement.getInstance("ECDH");
        bobAgreement.init(bob.getPrivate());
        bobAgreement.doPhase(alice.getPublic(), true);
        byte[] bobSecret = bobAgreement.generateSecret();

        return Arrays.equals(aliceSecret, bobSecret);
    }

    /** 06. A successfully created agreement is never initialized or used. */
    public void test06FactoryOnly() throws GeneralSecurityException {
        KeyAgreement unused = KeyAgreement.getInstance("ECDH"); // CC: API_MISUSE/IncompleteOperation "javax.crypto.KeyAgreement"
    }

    /** 07. Initialization without a phase or secret generation is incomplete. */
    public void test07InitializationOnly() throws GeneralSecurityException {
        KeyPair alice = ecKeyPair();

        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(alice.getPrivate()); // CC: API_MISUSE/IncompleteOperation "javax.crypto.KeyAgreement"
    }

    /** 08. A final phase without secret generation is still incomplete. */
    public void test08PhaseWithoutSecretGeneration()
            throws GeneralSecurityException {
        KeyPair alice = ecKeyPair();
        KeyPair bob = ecKeyPair();

        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(alice.getPrivate());
        agreement.doPhase(bob.getPublic(), true); // CC: API_MISUSE/IncompleteOperation "javax.crypto.KeyAgreement"
    }

    /** 09. doPhase is called before initialization. */
    public void test09PhaseBeforeInitialization()
            throws GeneralSecurityException {
        KeyPair bob = ecKeyPair();

        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.doPhase(bob.getPublic(), true); // CC: API_MISUSE/UnexpectedCall "KeyAgreement.doPhase"
    }

    /**
     * 10. Secret generation before initialization OR before a phase.
     * Both branches violate ORDER at generateSecret.
     */
    public byte[] test10SecretBeforeRequiredSetup(boolean initializeFirst)
            throws GeneralSecurityException {
        KeyPair alice = ecKeyPair();

        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        if (initializeFirst) {
            agreement.init(alice.getPrivate());
        }

        return agreement.generateSecret(); // CC: API_MISUSE/UnexpectedCall "KeyAgreement.generateSecret"
    }

    // =========================================================================
    // SECTION 2: EDGE CASES — 11–20
    // =========================================================================

    /**
     * 11. Lowercase spelling — NO RULE VIOLATION.
     * Java algorithm lookup and the pinned analyzer accept this casing.
     */
    public byte[] test11CaseInsensitiveAlgorithmName()
            throws GeneralSecurityException {
        KeyPair alice = ecKeyPair();
        KeyPair bob = ecKeyPair();

        KeyAgreement agreement = KeyAgreement.getInstance("ecdh");
        agreement.init(alice.getPrivate());
        agreement.doPhase(bob.getPublic(), true);

        return agreement.generateSecret();
    }

    /**
     * 12. Modern algorithms excluded by the pinned allowlist.
     * These are policy findings, not claims that XDH/X25519/X448 are broken.
     * Each successfully created, unused object also has an incomplete cycle.
     */
    public void test12PolicyExcludedModernAlgorithms()
            throws GeneralSecurityException {
        KeyAgreement xdh = KeyAgreement.getInstance("XDH"); // CC: ALGORITHM/InvalidValue "XDH", API_MISUSE/IncompleteOperation "javax.crypto.KeyAgreement"
        KeyAgreement x25519 = KeyAgreement.getInstance("X25519"); // CC: ALGORITHM/InvalidValue "X25519", API_MISUSE/IncompleteOperation "javax.crypto.KeyAgreement"
        KeyAgreement x448 = KeyAgreement.getInstance("X448"); // CC: ALGORITHM/InvalidValue "X448", API_MISUSE/IncompleteOperation "javax.crypto.KeyAgreement"
    }

    public void test13MalformedAlgorithmIdentifiers()
            throws GeneralSecurityException {
        try {
            KeyAgreement padded = KeyAgreement.getInstance(" ECDH "); // CC: ALGORITHM/InvalidValue " ECDH ", API_MISUSE/IncompleteOperation "javax.crypto.KeyAgreement"
        } catch (NoSuchAlgorithmException expected) {
            // Case-insensitive comparison does not remove whitespace.
        }

        try {
            KeyAgreement nullName = KeyAgreement.getInstance((String) null); // CC: API_MISUSE/IncompleteOperation "javax.crypto.KeyAgreement"
        } catch (NullPointerException expected) {
            // Required by the Java API for a null algorithm argument.
        }
    }

    /**
     * 14. lastPhase=false for ECDH — direct constraint gap.
     * The rule does not constrain this flag, so the modeled normal trace
     * satisfies ORDER. SunEC rejects false because it supports two-party ECDH.
     * This is not a promised clean scan of exceptional control flow.
     */
    public byte[] test14FalseFinalPhaseFlagForEcdh()
            throws GeneralSecurityException {
        KeyPair alice = ecKeyPair();
        KeyPair bob = ecKeyPair();

        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(alice.getPrivate());
        agreement.doPhase(bob.getPublic(), false); // No lastPhase constraint; SunEC rejects this value.

        return agreement.generateSecret();
    }

    /**
     /**
     * 15. The String output overload is excluded even for "AES".
     * The finding is noCallTo[gs3], not an AES algorithm-allowlist violation.
     * This call also does not supply the terminal event required by ORDER.
     */
    public SecretKey test15ExcludedStringSecretOverload()
            throws GeneralSecurityException {
        KeyPair alice = ecKeyPair();
        KeyPair bob = ecKeyPair();

        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(alice.getPrivate());
        agreement.doPhase(bob.getPublic(), true);

        // noCallTo[gs3]
        return agreement.generateSecret("AES"); // CC: GENERAL/Undefined
    }

    /**
     * 16. API-valid exact-size P-256 output buffer at offset zero.
     * P-256 agreement produces 32 bytes on the assumed SunEC provider.
     * The pinned rule nevertheless omits this gs2 call from its terminal group.
     */
    public byte[] test16ExactSizeOutputBuffer()
            throws GeneralSecurityException {
        KeyPair alice = ecKeyPair();
        KeyPair bob = ecKeyPair();

        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(alice.getPrivate());
        agreement.doPhase(bob.getPublic(), true);

        byte[] output = new byte[32];
        // MODEL MISMATCH: pinned CrySL rule omits gs2 from the terminal group.
        agreement.generateSecret(output, 0); // CC: API_MISUSE/UnexpectedCall "KeyAgreement.generateSecret"
        return output;
    }

    /**
     * 17. Valid nonzero offset versus a negative destination offset.
     * offset=8 leaves exactly 32 bytes in the 40-byte destination.
     * offset=-1 is invalid at runtime; the rule has no offset constraint.
     * Both paths also expose the pinned gs2 terminal-event omission.
     */
    public byte[] test17OutputOffsetBoundaries(boolean useNegativeOffset)
            throws GeneralSecurityException {
        KeyPair alice = ecKeyPair();
        KeyPair bob = ecKeyPair();

        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(alice.getPrivate());
        agreement.doPhase(bob.getPublic(), true);

        byte[] output = new byte[40];
        int offset = useNegativeOffset ? -1 : 8;

        int written = agreement.generateSecret(output, offset); // CC: API_MISUSE/UnexpectedCall "KeyAgreement.generateSecret"
        return Arrays.copyOfRange(output, offset, offset + written);
    }

    /**
     * 18. One-byte-short buffer, then retry with sufficient capacity.
     * The Java API permits retry after ShortBufferException.
     * SunEC checks capacity before consuming the completed phase.
     * Neither buffer call supplies the pinned rule's required terminal event.
     */
    public byte[] test18ShortBufferThenRetry()
            throws GeneralSecurityException {
        KeyPair alice = ecKeyPair();
        KeyPair bob = ecKeyPair();

        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(alice.getPrivate());
        agreement.doPhase(bob.getPublic(), true);

        try {
            agreement.generateSecret(new byte[31], 0); // CC: API_MISUSE/UnexpectedCall "KeyAgreement.generateSecret"
            throw new AssertionError(
                    "Expected ShortBufferException for a 31-byte P-256 buffer");
        } catch (ShortBufferException expected) {
            byte[] output = new byte[32];
            agreement.generateSecret(output, 0); // CC: API_MISUSE/UnexpectedCall "KeyAgreement.generateSecret"
            return output;
        }
    }

    /**
     * 19. Two secret-generation calls without another phase.
     * The first call completes the modeled cycle and consumes the phase.
     * The second violates both the rule and the Java API's required state.
     */
    public byte[] test19DuplicateSecretGeneration()
            throws GeneralSecurityException {
        KeyPair alice = ecKeyPair();
        KeyPair bob = ecKeyPair();

        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(alice.getPrivate());
        agreement.doPhase(bob.getPublic(), true);
        agreement.generateSecret();

        return agreement.generateSecret(); // CC: API_MISUSE/UnexpectedCall "KeyAgreement.generateSecret"
    }

    /**
     * 20. API-supported object reuse rejected by the single-cycle rule.
     * Java permits another phase after generateSecret, with optional reinit.
     * On the reinitialize path, init is the first modeled order violation.
     * Otherwise, the second doPhase is the first order violation.
     */
    public byte[] test20ReuseOutsideSingleCycleRule(boolean reinitialize)
            throws GeneralSecurityException {
        KeyPair alice = ecKeyPair();
        KeyPair bob = ecKeyPair();

        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(alice.getPrivate());
        agreement.doPhase(bob.getPublic(), true);
        agreement.generateSecret();

        if (reinitialize) {
            agreement.init(alice.getPrivate()); // CC: API_MISUSE/UnexpectedCall "KeyAgreement.init"
        }

        agreement.doPhase(bob.getPublic(), true); // CC: API_MISUSE/UnexpectedCall "KeyAgreement.doPhase"
        return agreement.generateSecret();
    }

    // =========================================================================
    // SECTION 3: COMPLEX CASES — 21–30
    // =========================================================================

    /**
     * 21. External private key without proven generatedPrivkey.
     * Assume a runtime-valid P-256 private key; provenance is the issue.
     */
    public byte[] test21UnprovenExternalPrivateKey(
            PrivateKey unprovenPrivateKey)
            throws GeneralSecurityException {
        KeyPair bob = ecKeyPair();

        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(unprovenPrivateKey); // CC: KEY_MATERIAL/ImproperGenerated
        agreement.doPhase(bob.getPublic(), true);

        return agreement.generateSecret();
    }

    /**
     * 22. External public key without proven generatedPubkey.
     * Assume a valid public key using the same P-256 domain parameters.
     */
    public byte[] test22UnprovenExternalPublicKey(
            PublicKey unprovenPublicKey)
            throws GeneralSecurityException {
        KeyPair alice = ecKeyPair();

        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(alice.getPrivate());
        agreement.doPhase(unprovenPublicKey, true); // CC: KEY_MATERIAL/ImproperGenerated

        return agreement.generateSecret();
    }

    /**
     * 23. Explicit randomness without proven randomized.
     * Merely having type SecureRandom does not establish its rule predicate.
     */
    public byte[] test23UnprovenExternalRandom(
            SecureRandom unprovenRandom)
            throws GeneralSecurityException {
        KeyPair alice = ecKeyPair();
        KeyPair bob = ecKeyPair();

        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(alice.getPrivate(), unprovenRandom); // CC: KEY_MATERIAL/ImproperGenerated
        agreement.doPhase(bob.getPublic(), true);

        return agreement.generateSecret();
    }

    /**
     * 24. Explicit DHParameterSpec without proven preparedDH.
     * Exercises init(Key, AlgorithmParameterSpec).
     * Assume the supplied p/g match the locally generated DH keys.
     */
    public byte[] test24UnprovenExternalDhParameters(
            DHParameterSpec unprovenParameters)
            throws GeneralSecurityException {
        KeyPair alice = dhKeyPair();
        KeyPair bob = dhKeyPair();

        KeyAgreement agreement = KeyAgreement.getInstance("DH");
        agreement.init(alice.getPrivate(), unprovenParameters); // CC: GENERAL/ImproperGenerated
        agreement.doPhase(bob.getPublic(), true);

        return agreement.generateSecret();
    }

    /**
     * 25. A preparedDH predicate does not establish runtime parameter type.
     * Exercises init(Key, AlgorithmParameterSpec, SecureRandom).
     *
     * DHGenParameterSpec(3072, 256) satisfies its own rule and establishes
     * preparedDH. However, SunJCE KeyAgreement requires DHParameterSpec here,
     * not generation-size instructions, and throws
     * InvalidAlgorithmParameterException.
     *
     * This is a direct parameter-type gap, not a promised clean exceptional
     * trace. Do not invent a missing-preparedDH finding at this init call.
     */
    public byte[] test25PreparedButIncompatibleParameterType()
            throws GeneralSecurityException {
        KeyPair alice = dhKeyPair();
        KeyPair bob = dhKeyPair();

        DHGenParameterSpec generationSizes =
                new DHGenParameterSpec(3072, 256);

        KeyAgreement agreement = KeyAgreement.getInstance("DH");
        agreement.init(
                alice.getPrivate(),
                generationSizes,
                new SecureRandom()); // preparedDH holds; runtime parameter type is nevertheless wrong.
        agreement.doPhase(bob.getPublic(), true);

        return agreement.generateSecret();
    }

    /**
     * 26. Generated keys used in the wrong roles.
     * A generated public key is not a proven generatedPrivkey.
     * A generated private key is not a proven generatedPubkey.
     * The Key-typed API accepts these expressions at compile time.
     */
    public byte[] test26SwappedKeyRoles()
            throws GeneralSecurityException {
        KeyPair alice = ecKeyPair();
        KeyPair bob = ecKeyPair();

        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(alice.getPublic()); // CC: KEY_MATERIAL/ImproperGenerated
        agreement.doPhase(bob.getPrivate(), true); // CC: KEY_MATERIAL/ImproperGenerated

        return agreement.generateSecret();
    }

    /**
     * 27. Algorithm helper, holder field, aliases, and interprocedural calls.
     * NO semantic RULE VIOLATION on the complete trace.
     * Requires adequate field, alias, and interprocedural analysis precision.
     */
    public byte[] test27HelpersFieldsAndAliases()
            throws GeneralSecurityException {
        KeyPair alice = ecKeyPair();
        KeyPair bob = ecKeyPair();

        AgreementHolder holder = new AgreementHolder();
        holder.agreement = KeyAgreement.getInstance(algorithmFromHelper());
        KeyAgreement alias = holder.agreement;

        initializeInHelper(alias, alice.getPrivate());
        phaseInHelper(holder.agreement, bob.getPublic());

        return alias.generateSecret();
    }

    /**
     * 28. A conditional phase leaves one path invalid.
     * performPhase=true completes the required sequence.
     * performPhase=false reaches generateSecret directly after init.
     */
    public byte[] test28ConditionalMissingPhase(boolean performPhase)
            throws GeneralSecurityException {
        KeyPair alice = ecKeyPair();
        KeyPair bob = ecKeyPair();

        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(alice.getPrivate());

        if (performPhase) {
            agreement.doPhase(bob.getPublic(), true);
        }

        return agreement.generateSecret(); // CC: API_MISUSE/UnexpectedCall "KeyAgreement.generateSecret"
    }

    /**
     * 29. Possibly empty loop with a fresh agreement per iteration.
     * NO semantic RULE VIOLATION. Each object completes exactly one cycle.
     * Zero iterations create no KeyAgreement requiring completion.
     * Allocation-site abstraction may affect actual scanner precision.
     */
    public byte[][] test29FreshAgreementPerLoopIteration(int count)
            throws GeneralSecurityException {
        if (count < 0) {
            throw new IllegalArgumentException("count must not be negative");
        }

        KeyPair alice = ecKeyPair();
        KeyPair bob = ecKeyPair();
        byte[][] secrets = new byte[count][];

        for (int i = 0; i < count; i++) {
            KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
            agreement.init(alice.getPrivate());
            agreement.doPhase(bob.getPublic(), true);
            secrets[i] = agreement.generateSecret();
        }

        return secrets;
    }

    /**
     * 30. SunJCE-supported three-party DH outside the pinned rule's model.
     *
     * First round:
     * - Alice computes AC.
     * - Bob computes AB.
     * - Carol computes BC.
     *
     * Second round:
     * - Alice combines BC with A.
     * - Bob combines AC with B.
     * - Carol combines AB with C.
     *
     * All three obtain ABC at runtime under the assumed common DH group.
     *
     * Rule limitations:
     * - A second doPhase is not permitted by ORDER.
     * - The rule does not bind or establish generatedPubkey for intermediate
     *   keys returned by the first doPhase.
     *
     * Consequently, the second-phase calls have intended order and
     * provenance findings despite this provider-supported API usage.
     */
    public boolean test30ThreePartyDhOutsideRuleModel()
            throws GeneralSecurityException {
        KeyPair alice = dhKeyPair();
        KeyPair bob = dhKeyPair();
        KeyPair carol = dhKeyPair();

        KeyAgreement aliceAgreement = KeyAgreement.getInstance("DH");
        aliceAgreement.init(alice.getPrivate());

        KeyAgreement bobAgreement = KeyAgreement.getInstance("DH");
        bobAgreement.init(bob.getPrivate());

        KeyAgreement carolAgreement = KeyAgreement.getInstance("DH");
        carolAgreement.init(carol.getPrivate());

        Key ac = aliceAgreement.doPhase(carol.getPublic(), false);
        Key ab = bobAgreement.doPhase(alice.getPublic(), false);
        Key bc = carolAgreement.doPhase(bob.getPublic(), false);

        aliceAgreement.doPhase(bc, true); // CC: API_MISUSE/UnexpectedCall "KeyAgreement.doPhase", KEY_MATERIAL/ImproperGenerated
        bobAgreement.doPhase(ac, true); // CC: API_MISUSE/UnexpectedCall "KeyAgreement.doPhase", KEY_MATERIAL/ImproperGenerated
        carolAgreement.doPhase(ab, true); // CC: API_MISUSE/UnexpectedCall "KeyAgreement.doPhase", KEY_MATERIAL/ImproperGenerated

        byte[] aliceSecret = aliceAgreement.generateSecret();
        byte[] bobSecret = bobAgreement.generateSecret();
        byte[] carolSecret = carolAgreement.generateSecret();

        return Arrays.equals(aliceSecret, bobSecret)
                && Arrays.equals(aliceSecret, carolSecret);
    }

    // =========================================================================
    // HELPERS — NOT ADDITIONAL NUMBERED FIXTURES
    // =========================================================================

    /**
     * Each invocation creates an independent generator following Get, Init, Gen.
     * The explicit 256-bit size satisfies the pinned EC key-generation rule.
     */
    private static KeyPair ecKeyPair() throws GeneralSecurityException {
        KeyPairGenerator generator =
                KeyPairGenerator.getInstance("EC", "SunEC");
        generator.initialize(256, new SecureRandom());
        return generator.generateKeyPair();
    }

    /**
     * Each invocation creates an independent generator following Get, Init, Gen.
     * The explicit 3072-bit size satisfies the pinned DH key-generation rule.
     * Stock SunJCE uses common default domain parameters for these peers.
     */
    private static KeyPair dhKeyPair() throws GeneralSecurityException {
        KeyPairGenerator generator =
                KeyPairGenerator.getInstance("DH", "SunJCE");
        generator.initialize(3072, new SecureRandom());
        return generator.generateKeyPair();
    }

    private static String algorithmFromHelper() {
        return "EC" + "DH";
    }

    private static void initializeInHelper(
            KeyAgreement agreement, PrivateKey privateKey)
            throws GeneralSecurityException {
        agreement.init(privateKey);
    }

    private static void phaseInHelper(
            KeyAgreement agreement, PublicKey publicKey)
            throws GeneralSecurityException {
        agreement.doPhase(publicKey, true);
    }

    private static final class AgreementHolder {
        private KeyAgreement agreement;
    }
}