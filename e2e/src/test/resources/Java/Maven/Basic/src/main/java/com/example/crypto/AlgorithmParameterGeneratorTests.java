package com.example.crypto;

import java.security.AlgorithmParameterGenerator;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.DSAGenParameterSpec;
import javax.crypto.spec.DHGenParameterSpec;

/**
 * Static-analysis source fixtures for java.security.AlgorithmParameterGenerator.
 *
 * Contains deliberately noncompliant examples. Not a runnable JUnit suite.
 *
 * Target: Java 17.
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Relevant AlgorithmParameterGenerator rule:
 * - ORDER: Get, Init, GenParam.
 * - Allowed algorithms: AES, Camellia, Shacal2, Shacal-2, DH,
 *   DiffieHellman, DSA, ElGamal.
 * - Integer initialization for DH, DiffieHellman, DSA, ElGamal:
 *   size must equal 3072.
 * - Integer initialization for AES, Camellia, Shacal2, Shacal-2:
 *   size must be 128, 192, or 256.
 * - Explicit randomness requires randomized[random].
 * - AlgorithmParameterSpec initialization has no specification predicate
 *   requirement and does not bind the integer variable size.
 * - Generation ensures preparedAlg[algParams, algorithm].
 * - Provider arguments are not constrained by this rule.
 *
 * Expectations concern source-level calls on normal-return analysis paths.
 * Provider internals are treated as library code.
 *
 * ISSUE means an expected CC finding, including rule-only ordering findings.
 * NO ISSUE means no expected finding under the inspected rules.
 * Neither label is a general runtime or security guarantee.
 *
 * Provider arguments in AES fixtures are assumed non-null and to support
 * an AES AlgorithmParameterGenerator service. Java 17 does not require that
 * service, and the usual stock JDK providers do not supply it.
 *
 * Each numbered method is an independent fixture entry point.
 * Private helpers are analyzed in their callers' contexts.
 */
public class AlgorithmParameterGeneratorTests {

    // =====================================================================
    // BASE CASES
    // =====================================================================

    /**
     * 01. DSA with the required 3072-bit integer size - NO ISSUE.
     * The initialization overload supplies its own source of randomness.
     */
    public AlgorithmParameters test01Dsa3072()
            throws GeneralSecurityException {
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("DSA");

        generator.init(3072);
        return generator.generateParameters();
    }

    /**
     * 02. DH algorithm name with the required integer size - NO ISSUE.
     */
    public AlgorithmParameters test02Dh3072()
            throws GeneralSecurityException {
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("DH");

        generator.init(3072);
        return generator.generateParameters();
    }

    /**
     * 03. DiffieHellman name with explicit, properly constructed randomness
     * - NO ISSUE.
     * SecureRandom's pinned rule establishes randomized after construction.
     */
    public AlgorithmParameters test03DiffieHellmanWithRandom()
            throws GeneralSecurityException {
        SecureRandom random = new SecureRandom();
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("DiffieHellman");

        generator.init(3072, random);
        return generator.generateParameters();
    }

    /**
     * 04. DSA initialization using DSAGenParameterSpec - NO ISSUE.
     * The specification also satisfies its own pinned constructor rule.
     */
    public AlgorithmParameters test04DsaSpecification()
            throws GeneralSecurityException {
        DSAGenParameterSpec specification =
                new DSAGenParameterSpec(3072, 256);
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("DSA");

        generator.init(specification);
        return generator.generateParameters();
    }

    /**
     * 05. DH specification with explicit randomness - NO ISSUE.
     * DHGenParameterSpec's exponentSize < primeSize constraint is satisfied.
     */
    public AlgorithmParameters test05DhSpecificationWithRandom()
            throws GeneralSecurityException {
        DHGenParameterSpec specification =
                new DHGenParameterSpec(3072, 256);
        SecureRandom random = new SecureRandom();
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("DH");

        generator.init(specification, random);
        return generator.generateParameters();
    }

    /**
     * 06. Factory overload accepting a provider name - NO ISSUE.
     * SUN is the DSA provider used by the OpenJDK reference implementation.
     */
    public AlgorithmParameters test06ProviderName()
            throws GeneralSecurityException {
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("DSA", "SUN");

        generator.init(3072);
        return generator.generateParameters();
    }

    /**
     * 07. Factory overload accepting a Provider, AES size 256 - NO ISSUE.
     * Requires a provider supporting this optional generator service.
     */
    public AlgorithmParameters test07Aes256WithProvider(Provider provider)
            throws GeneralSecurityException {
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("AES", provider);

        generator.init(256);
        return generator.generateParameters();
    }

    // =====================================================================
    // EDGE CASES
    // =====================================================================

    /**
     * 08. RSA is outside this generator rule's algorithm allowlist - ISSUE.
     * Provider rejection is a separate runtime/API concern.
     */
    public AlgorithmParameters test08DisallowedAlgorithm()
            throws GeneralSecurityException {
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("RSA"); // CC: ALGORITHM/InvalidValue "RSA"

        generator.init(3072);
        return generator.generateParameters();
    }

    /**
     * 09. DSA with 2048-bit integer initialization - ISSUE.
     * Java 17 supports this size, but the pinned rule requires exactly 3072.
     */
    public AlgorithmParameters test09Dsa2048()
            throws GeneralSecurityException {
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("DSA");

        generator.init(2048); // CC: GENERAL/InvalidValue "2048"
        return generator.generateParameters();
    }

    /**
     * 10. DH with 2048-bit integer initialization - ISSUE.
     * The same exact-size constraint applies to DH and DiffieHellman.
     */
    public AlgorithmParameters test10Dh2048()
            throws GeneralSecurityException {
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("DH");

        generator.init(2048); // CC: GENERAL/InvalidValue "2048"
        return generator.generateParameters();
    }

    /**
     * 11. DSA with a size larger than 3072 - ISSUE.
     * The rule specifies a singleton allowed set, not a minimum size.
     * This annotation does not claim that larger moduli are inherently weak.
     */
    public AlgorithmParameters test11Dsa4096()
            throws GeneralSecurityException {
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("DSA");

        generator.init(4096); // CC: GENERAL/InvalidValue "4096"
        return generator.generateParameters();
    }

    /**
     * 12. Zero integer size - ISSUE.
     * A provider may also reject this value at runtime.
     */
    public AlgorithmParameters test12ZeroSize()
            throws GeneralSecurityException {
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("DSA");

        generator.init(0); // CC: GENERAL/InvalidValue "0"
        return generator.generateParameters();
    }

    /**
     * 13. Negative integer size - ISSUE.
     * A provider may also reject this value at runtime.
     */
    public AlgorithmParameters test13NegativeSize()
            throws GeneralSecurityException {
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("DSA");

        generator.init(-1); // CC: GENERAL/InvalidValue "-1"
        return generator.generateParameters();
    }

    /**
     * 14. AES size outside the allowed 128/192/256 set - ISSUE.
     * The finding category remains GENERAL because the variable is size.
     */
    public AlgorithmParameters test14Aes64WithProvider(Provider provider)
            throws GeneralSecurityException {
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("AES", provider);

        generator.init(64); // CC: GENERAL/InvalidValue "64"
        return generator.generateParameters();
    }

    /**
     * 15. Null algorithm constant - ISSUE.
     * The pinned value evaluator represents null as "null", which is not
     * allowed. JCA additionally throws NullPointerException at the factory.
     */
    public AlgorithmParameters test15NullAlgorithm()
            throws GeneralSecurityException {
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance((String) null); // CC: ALGORITHM/InvalidValue "null"

        generator.init(3072);
        return generator.generateParameters();
    }

    /**
     * 16. Mixed-case DSA algorithm name - NO ISSUE.
     * The pinned value-constraint evaluator compares strings case-insensitively.
     */
    public AlgorithmParameters test16MixedCaseAlgorithm()
            throws GeneralSecurityException {
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("dSa");

        generator.init(3072);
        return generator.generateParameters();
    }

    /**
     * 17. Explicit null randomness lacks randomized provenance - ISSUE.
     * Some providers substitute a default random source, but that does not
     * satisfy this rule's explicit randomized[random] requirement.
     */
    public AlgorithmParameters test17NullExplicitRandom()
            throws GeneralSecurityException {
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("DSA");

        generator.init(3072, (SecureRandom) null); // CC: KEY_MATERIAL/ImproperGenerated
        return generator.generateParameters();
    }

    /**
     * 18. Generation without explicit initialization - ISSUE.
     * JCA permits provider defaults; the pinned ORDER nevertheless requires Init.
     */
    public AlgorithmParameters test18GenerateWithoutInitialization()
            throws GeneralSecurityException {
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("DSA");

        return generator.generateParameters(); // CC: API_MISUSE/UnexpectedCall "AlgorithmParameterGenerator.generateParameters"
    }

    /**
     * 19. Factory result abandoned without initialization or generation - ISSUE.
     * The incomplete-operation location is the last modeled call: getInstance.
     */
    public void test19FactoryOnly()
            throws GeneralSecurityException {
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("DSA"); // CC: API_MISUSE/IncompleteOperation "java.security.AlgorithmParameterGenerator"
    }

    /**
     * 20. Initialized generator abandoned without generation - ISSUE.
     * The incomplete-operation location is init, not the factory call.
     */
    public void test20InitializationOnly()
            throws GeneralSecurityException {
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("DSA");

        generator.init(3072); // CC: API_MISUSE/IncompleteOperation "java.security.AlgorithmParameterGenerator"
    }

    /**
     * 21. Initialization repeated before generation - ISSUE.
     * JCA allows reinitialization, but the pinned ORDER allows only one Init.
     */
    public AlgorithmParameters test21RepeatedInitialization()
            throws GeneralSecurityException {
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("DSA");

        generator.init(3072);
        generator.init(3072); // CC: API_MISUSE/UnexpectedCall "AlgorithmParameterGenerator.init"
        return generator.generateParameters();
    }

    /**
     * 22. Generation repeated on the same generator - ISSUE.
     * JCA allows repeated generation, but the pinned ORDER has no repetition.
     */
    public AlgorithmParameters test22RepeatedGeneration()
            throws GeneralSecurityException {
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("DSA");

        generator.init(3072);
        generator.generateParameters();
        return generator.generateParameters(); // CC: API_MISUSE/UnexpectedCall "AlgorithmParameterGenerator.generateParameters"
    }

    // =====================================================================
    // COMPLEX CASES
    // =====================================================================

    /**
     * 23. Initialization and generation through different aliases - NO ISSUE.
     * Both references identify the same generator.
     * Metadata getters are unmodeled and do not replace or break the lifecycle.
     */
    public AlgorithmParameters test23AliasesAndMetadata()
            throws GeneralSecurityException {
        AlgorithmParameterGenerator original =
                AlgorithmParameterGenerator.getInstance("DSA");
        AlgorithmParameterGenerator alias = original;

        alias.getAlgorithm();
        original.getProvider();

        alias.init(3072);
        return original.generateParameters();
    }

    /**
     * 24. Factory, initialization, and generation across helper calls - NO ISSUE.
     * The complete caller-context sequence is Get, Init, GenParam.
     */
    public AlgorithmParameters test24LifecycleAcrossHelpers()
            throws GeneralSecurityException {
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("DSA");

        initializeDsa(generator);
        return generateOnce(generator);
    }

    /**
     * 25. Branch selects an allowed or disallowed size - ISSUE.
     * The false branch contributes the violating value 2048.
     * The true branch, considered alone, has NO ISSUE.
     */
    public AlgorithmParameters test25ConditionalSize(boolean useApprovedSize)
            throws GeneralSecurityException {
        int size = useApprovedSize ? 3072 : 2048;
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("DSA");

        generator.init(size); // CC: GENERAL/InvalidValue "2048"
        return generator.generateParameters();
    }

    /**
     * 26. Conditional early return after initialization - ISSUE.
     * The early-return path is incomplete; the other path has NO ISSUE.
     * Init is the last modeled call on the incomplete path.
     */
    public void test26ConditionalIncompleteLifecycle(
            boolean stopAfterInitialization)
            throws GeneralSecurityException {
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("DSA");

        generator.init(3072); // CC: API_MISUSE/IncompleteOperation "java.security.AlgorithmParameterGenerator"

        if (stopAfterInitialization) {
            return;
        }

        generator.generateParameters();
    }

    /**
     * 27. Generator stored in a fresh holder and passed to a helper - NO ISSUE.
     * Field storage does not create a second generator or lifecycle.
     */
    public AlgorithmParameters test27FieldFlow()
            throws GeneralSecurityException {
        GeneratorHolder holder = new GeneratorHolder();
        holder.generator = AlgorithmParameterGenerator.getInstance("DSA");

        holder.generator.init(3072);
        return generateOnce(holder.generator);
    }

    /**
     * 28. A fresh generator is completed during each loop iteration - NO ISSUE.
     * Zero iterations create no generator and therefore no incomplete lifecycle.
     * A generator is not reused across iterations.
     */
    public AlgorithmParameters test28FreshGeneratorPerIteration(int count)[]
            throws GeneralSecurityException {
        if (count < 0) {
            throw new IllegalArgumentException("count must be nonnegative");
        }

        AlgorithmParameters[] parameters = new AlgorithmParameters[count];

        for (int i = 0; i < count; i++) {
            AlgorithmParameterGenerator generator =
                    AlgorithmParameterGenerator.getInstance("DSA");

            generator.init(3072);
            parameters[i] = generator.generateParameters();
        }

        return parameters;
    }

    /**
     * 29. Constant seed causes a randomness-provenance failure - ISSUE.
     * SecureRandom construction requires randomized[seed].
     * Its failure prevents valid randomized provenance at generator.init.
     * No claim of identical runtime output across providers is made.
     */
    public AlgorithmParameters test29ConstantSeedPropagation()
            throws GeneralSecurityException {
        byte[] seed = {1, 2, 3, 4};
        SecureRandom random = new SecureRandom(seed); // CC: KEY_MATERIAL/ImproperGenerated
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("DSA");

        generator.init(3072, random); // CC: KEY_MATERIAL/ImproperGenerated
        return generator.generateParameters();
    }

    /**
     * 30. A 2048-bit DH generation specification flows through a helper
     * - NO ISSUE under the pinned rules.
     *
     * Unlike test10, this init overload does not bind the integer variable size.
     * AlgorithmParameterGenerator does not require preparedDH on the argument.
     * DHGenParameterSpec's own rule only requires exponentSize < primeSize,
     * which 256 < 2048 satisfies. This is a modeling gap, not a policy approval.
     */
    public AlgorithmParameters test30SpecificationOverloadSizeGap()
            throws GeneralSecurityException {
        DHGenParameterSpec concreteSpecification =
                new DHGenParameterSpec(2048, 256);
        AlgorithmParameterSpec specification =
                forwardSpecification(concreteSpecification);
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("DH");

        generator.init(specification);
        return generator.generateParameters();
    }

    // =====================================================================
    // HELPERS — NOT ADDITIONAL NUMBERED FIXTURES
    // =====================================================================

    /**
     * Initialization helper for test24.
     * NO ISSUE in its caller's complete lifecycle.
     */
    private static void initializeDsa(AlgorithmParameterGenerator generator) {
        generator.init(3072);
    }

    /**
     * Generation helper for tests24 and 27.
     * NO ISSUE: both callers have already initialized their generators.
     */
    private static AlgorithmParameters generateOnce(
            AlgorithmParameterGenerator generator) {
        return generator.generateParameters();
    }

    /**
     * Specification-forwarding helper for test30 - NO ISSUE.
     * Does not inspect, validate, or replace the specification.
     */
    private static AlgorithmParameterSpec forwardSpecification(
            AlgorithmParameterSpec specification) {
        return specification;
    }

    private static final class GeneratorHolder {
        private AlgorithmParameterGenerator generator;
    }
}