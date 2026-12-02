package com.example.crypto;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;

/**
 * 50 static-analysis fixtures for java.security.spec.RSAKeyGenParameterSpec:
 * 12 base cases, 20 edge cases, and 18 complex cases.
 *
 * Scanner fixtures, not a runnable JUnit suite or production examples.
 * Some inputs intentionally violate policy or are rejected by a provider.
 *
 * Expectations target Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Inspected rule:
 * https://github.com/CROSSINGTUD/Crypto-API-Rules/blob/c946670c5d7bff23d8c5bdd9706bf14a29283646/JavaCryptographicArchitecture/src/RSAKeyGenParameterSpec.crysl
 *
 * The pinned rule specifies:
 * - Only RSAKeyGenParameterSpec(int, BigInteger) is a modeled constructor.
 * - ORDER: Con. Successful construction completes the modeled lifecycle.
 * - keysize in {3072, 4096}; publicExponent in {65537}.
 * - ENSURES: preparedRSA[this]. There is no REQUIRES predicate.
 * - Getters are not modeled events. No getter or consumer is required.
 *
 * The key-size constraint is an exact whitelist, not a minimum-size check.
 * Excluded sizes such as 2048 or 8192 are not automatically insecure merely
 * because they fail this particular policy. F0 is 3; F4 is 65537.
 *
 * The inspected OpenJDK 17 implementation stores constructor arguments
 * without validating them, including null or nonsensical values. Provider
 * validation happens when a key-pair generator is initialized. In particular,
 * SunRsaSign defaults a null public exponent to F4, whereas null does not
 * satisfy the pinned rule's explicit exponent whitelist.
 *
 * OpenJDK implementation references:
 * https://github.com/openjdk/jdk/blob/jdk-17%2B35/src/java.base/share/classes/java/security/spec/RSAKeyGenParameterSpec.java
 * https://github.com/openjdk/jdk/blob/jdk-17%2B35/src/java.base/share/classes/sun/security/rsa/RSAKeyPairGenerator.java
 *
 * Inline CC annotations are inferred, source-level policy expectations, not
 * assertions about tested scanner output. Quoted values identify offending
 * inputs, including a symbolic value in fixture 30. Multiple labels on one
 * line do not promise a particular diagnostic count. Conditional findings
 * apply only to the violating path.
 *
 * BigInteger value extraction, aliases, guards, fields, arrays, and helper
 * calls require adequate analyzer precision. An implementation may report
 * imprecise extraction instead of the intended constraint diagnostic.
 * "NO ISSUE" describes the policy expectation, not a guarantee that an
 * unvalidated scanner will resolve every expression correctly.
 *
 * Fixtures 31 and 32 deliberately use the unmodeled three-argument overload.
 * MODEL GAP comments do not assert ordinary two-argument constraint findings
 * or guarantee preparedRSA propagation for that overload.
 *
 * The related KeyPairGenerator rule requires preparedRSA for RSA parameter
 * initialization and has ORDER Get, Init, Gen. Failed constructor constraints
 * may produce dependent predicate findings at initialize(). Exception-path
 * lifecycle diagnostics are analyzer-dependent. These additional findings
 * are not assigned invented CC categories here.
 *
 * Requires JDK 11+ because fixtures 31 and 32 use the three-argument
 * constructor and getKeyParams(). Fixtures 49 and 50 may perform expensive
 * key generation if invoked. Compilation, execution, and scanner validation
 * were not performed.
 */
public class RSAKeyGenParameterSpecTests {

    private static final int APPROVED_KEY_SIZE = 3072;
    private static final BigInteger APPROVED_PUBLIC_EXPONENT =
            RSAKeyGenParameterSpec.F4;

    // =========================================================================
    // SECTION 1: BASE CASES (01-12)
    // =========================================================================

    /** 01. Approved 3072-bit size and F4 exponent - NO ISSUE. */
    public RSAKeyGenParameterSpec test01Approved3072AndF4() {
        return new RSAKeyGenParameterSpec(3072, RSAKeyGenParameterSpec.F4);
    }

    /** 02. Approved 4096-bit size and F4 exponent - NO ISSUE. */
    public RSAKeyGenParameterSpec test02Approved4096AndF4() {
        return new RSAKeyGenParameterSpec(4096, RSAKeyGenParameterSpec.F4);
    }

    /** 03. Numerically approved exponent created with valueOf - NO ISSUE. */
    public RSAKeyGenParameterSpec test03ExponentFromValueOf() {
        return new RSAKeyGenParameterSpec(3072, BigInteger.valueOf(65537L));
    }

    /** 04. Numerically approved exponent parsed from decimal - NO ISSUE. */
    public RSAKeyGenParameterSpec test04ExponentFromDecimalString() {
        return new RSAKeyGenParameterSpec(3072, new BigInteger("65537"));
    }

    /** 05. Hexadecimal 0x10001 is decimal 65537 - NO ISSUE. */
    public RSAKeyGenParameterSpec test05ExponentFromHexadecimalString() {
        return new RSAKeyGenParameterSpec(4096, new BigInteger("10001", 16));
    }

    /** 06. Approved arguments through local variables - NO ISSUE. */
    public RSAKeyGenParameterSpec test06ApprovedLocalVariables() {
        int keySize = 3072;
        BigInteger publicExponent = RSAKeyGenParameterSpec.F4;
        return new RSAKeyGenParameterSpec(keySize, publicExponent);
    }

    /** 07. Approved arguments through static final fields - NO ISSUE. */
    public RSAKeyGenParameterSpec test07ApprovedClassConstants() {
        return new RSAKeyGenParameterSpec(
                APPROVED_KEY_SIZE, APPROVED_PUBLIC_EXPONENT);
    }

    /** 08. Read the modulus-size request - NO ISSUE. */
    public int test08ReadKeySize() {
        RSAKeyGenParameterSpec specification =
                new RSAKeyGenParameterSpec(3072, RSAKeyGenParameterSpec.F4);
        return specification.getKeysize();
    }

    /** 09. Read the public-exponent request - NO ISSUE. */
    public BigInteger test09ReadPublicExponent() {
        RSAKeyGenParameterSpec specification =
                new RSAKeyGenParameterSpec(4096, RSAKeyGenParameterSpec.F4);
        return specification.getPublicExponent();
    }

    /** 10. Construction alone satisfies ORDER Con - NO ISSUE. */
    public void test10ConstructionWithoutFurtherEvents() {
        new RSAKeyGenParameterSpec(3072, RSAKeyGenParameterSpec.F4);
    }

    /** 11. A local alias refers to the same specification - NO ISSUE. */
    public int test11LocalAlias() {
        RSAKeyGenParameterSpec original =
                new RSAKeyGenParameterSpec(3072, RSAKeyGenParameterSpec.F4);
        RSAKeyGenParameterSpec alias = original;
        return alias.getKeysize();
    }

    /** 12. Upcast to AlgorithmParameterSpec and cast back - NO ISSUE. */
    public BigInteger test12AlgorithmParameterSpecAlias() {
        RSAKeyGenParameterSpec specification =
                new RSAKeyGenParameterSpec(4096, RSAKeyGenParameterSpec.F4);
        AlgorithmParameterSpec alias = specification;
        return ((RSAKeyGenParameterSpec) alias).getPublicExponent();
    }

    // =========================================================================
    // SECTION 2: EDGE CASES (13-32)
    // =========================================================================

    /** 13. A 512-bit RSA modulus is too small and excluded by the rule. */
    public RSAKeyGenParameterSpec test13Weak512BitKeySize() {
        return new RSAKeyGenParameterSpec(512, RSAKeyGenParameterSpec.F4); // CC: KEY_MATERIAL/InvalidValue "512"
    }

    /** 14. A 1024-bit RSA modulus is too small and excluded by the rule. */
    public RSAKeyGenParameterSpec test14Weak1024BitKeySize() {
        return new RSAKeyGenParameterSpec(1024, RSAKeyGenParameterSpec.F4); // CC: KEY_MATERIAL/InvalidValue "1024"
    }

    /** 15. Common 2048-bit size: provider-usable, but excluded by this policy. */
    public RSAKeyGenParameterSpec test15PolicyExcluded2048BitKeySize() {
        return new RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4); // CC: KEY_MATERIAL/InvalidValue "2048"
    }

    /** 16. One bit below an approved value is not in the exact whitelist. */
    public RSAKeyGenParameterSpec test16OneBitBelow3072() {
        return new RSAKeyGenParameterSpec(3071, RSAKeyGenParameterSpec.F4); // CC: KEY_MATERIAL/InvalidValue "3071"
    }

    /** 17. One bit above an approved value is also not in the whitelist. */
    public RSAKeyGenParameterSpec test17OneBitAbove3072() {
        return new RSAKeyGenParameterSpec(3073, RSAKeyGenParameterSpec.F4); // CC: KEY_MATERIAL/InvalidValue "3073"
    }

    /** 18. Larger does not imply policy compliance; 8192 is not whitelisted. */
    public RSAKeyGenParameterSpec test18LargeButPolicyExcluded8192BitKeySize() {
        return new RSAKeyGenParameterSpec(8192, RSAKeyGenParameterSpec.F4); // CC: KEY_MATERIAL/InvalidValue "8192"
    }

    /** 19. Zero is stored by the constructor, but is not a usable RSA size. */
    public RSAKeyGenParameterSpec test19ZeroKeySize() {
        return new RSAKeyGenParameterSpec(0, RSAKeyGenParameterSpec.F4); // CC: KEY_MATERIAL/InvalidValue "0"
    }

    /** 20. A negative size is stored without constructor validation. */
    public RSAKeyGenParameterSpec test20NegativeKeySize() {
        return new RSAKeyGenParameterSpec(-1, RSAKeyGenParameterSpec.F4); // CC: KEY_MATERIAL/InvalidValue "-1"
    }

    /**
     * 21. An enormous request is policy-invalid and provider-rejected.
     * Constructing this specification does not allocate a key of that size.
     */
    public RSAKeyGenParameterSpec test21MaximumIntegerKeySize() {
        return new RSAKeyGenParameterSpec(Integer.MAX_VALUE, RSAKeyGenParameterSpec.F4); // CC: KEY_MATERIAL/InvalidValue "2147483647"
    }

    /** 22. F0 is 3, not the policy's required exponent 65537. */
    public RSAKeyGenParameterSpec test22LegacyF0Exponent() {
        return new RSAKeyGenParameterSpec(3072, RSAKeyGenParameterSpec.F0); // CC: KEY_MATERIAL/InvalidValue "3"
    }

    /** 23. Another odd exponent can be provider-usable but is not approved. */
    public RSAKeyGenParameterSpec test23AlternativeOddExponent17() {
        return new RSAKeyGenParameterSpec(3072, BigInteger.valueOf(17L)); // CC: KEY_MATERIAL/InvalidValue "17"
    }

    /** 24. 65536 is even; the inspected RSA provider rejects it at initialize. */
    public RSAKeyGenParameterSpec test24EvenExponentBelowF4() {
        return new RSAKeyGenParameterSpec(3072, BigInteger.valueOf(65536L)); // CC: KEY_MATERIAL/InvalidValue "65536"
    }

    /** 25. Exponent zero is stored, but is neither approved nor provider-usable. */
    public RSAKeyGenParameterSpec test25ZeroPublicExponent() {
        return new RSAKeyGenParameterSpec(3072, BigInteger.ZERO); // CC: KEY_MATERIAL/InvalidValue "0"
    }

    /** 26. Exponent one is below the inspected provider's minimum of three. */
    public RSAKeyGenParameterSpec test26PublicExponentOne() {
        return new RSAKeyGenParameterSpec(3072, BigInteger.ONE); // CC: KEY_MATERIAL/InvalidValue "1"
    }

    /** 27. A negative exponent is stored but fails policy and provider checks. */
    public RSAKeyGenParameterSpec test27NegativePublicExponent() {
        return new RSAKeyGenParameterSpec(3072, BigInteger.valueOf(-65537L)); // CC: KEY_MATERIAL/InvalidValue "-65537"
    }

    /**
     * 28. Null is not explicitly approved by the pinned exponent constraint.
     * The constructor accepts it. SunRsaSign can later substitute F4, but the
     * provider's defaulting behavior is not expressed by this CrySL rule.
     */
    public RSAKeyGenParameterSpec test28NullPublicExponent() {
        return new RSAKeyGenParameterSpec(3072, null); // CC: KEY_MATERIAL/InvalidValue "null"
    }

    /** 29. Both the key size and the public exponent violate the policy. */
    public RSAKeyGenParameterSpec test29BothArgumentsPolicyExcluded() {
        return new RSAKeyGenParameterSpec(1024, RSAKeyGenParameterSpec.F0); // CC: KEY_MATERIAL/InvalidValue "1024"; CC: KEY_MATERIAL/InvalidValue "3"
    }

    /**
     * 30. Odd exponent 2^3072 + 1 has 3073 bits for a 3072-bit size request.
     * The constructor accepts it; the inspected provider rejects its length.
     * Its numerical value also fails the policy's exponent whitelist.
     */
    public RSAKeyGenParameterSpec test30ExponentLongerThanRequestedModulus() {
        BigInteger publicExponent =
                BigInteger.ONE.shiftLeft(3072).add(BigInteger.ONE);
        return new RSAKeyGenParameterSpec(3072, publicExponent); // CC: KEY_MATERIAL/InvalidValue "2^3072 + 1"
    }

    /**
     * 31. JDK 11+ overload with approved size/exponent and null key parameters.
     * API-valid, but the three-argument constructor is not a modeled event.
     * getKeyParams() returns the supplied null value and is also unmodeled.
     * No ordinary two-argument constraint expectation is asserted here.
     */
    public AlgorithmParameterSpec test31ThreeArgumentConstructorWithNullKeyParams() {
        RSAKeyGenParameterSpec specification =
                new RSAKeyGenParameterSpec(3072, RSAKeyGenParameterSpec.F4, null); // MODEL GAP: three-argument constructor is absent from the pinned rule.
        return specification.getKeyParams();
    }

    /**
     * 32. Policy-excluded numerical values through the JDK 11+ overload.
     * The constructor stores these values, but this overload is unmodeled.
     * A scanner must not be assumed to apply the two-argument constraints.
     */
    public RSAKeyGenParameterSpec test32ExcludedValuesThroughUnmodeledOverload() {
        return new RSAKeyGenParameterSpec(1024, RSAKeyGenParameterSpec.F0, null); // MODEL GAP: excluded values 1024/3, but no matching constructor event.
    }

    // =========================================================================
    // SECTION 3: COMPLEX CONTROL FLOW AND INTERPROCEDURAL CASES (33-50)
    // =========================================================================

    /** 33. Both key-size branches are approved - NO ISSUE. */
    public RSAKeyGenParameterSpec test33BothConditionalKeySizesApproved(
            boolean use4096) {
        int keySize = use4096 ? 4096 : 3072;
        return new RSAKeyGenParameterSpec(keySize, RSAKeyGenParameterSpec.F4);
    }

    /** 34. Only the branch selecting 2048 violates the key-size policy. */
    public RSAKeyGenParameterSpec test34ConditionalPolicyExcludedKeySize(
            boolean use2048) {
        int keySize = use2048 ? 2048 : 3072;
        return new RSAKeyGenParameterSpec(keySize, RSAKeyGenParameterSpec.F4); // CC: KEY_MATERIAL/InvalidValue "2048"
    }

    /** 35. Only the branch selecting F0 violates the exponent policy. */
    public RSAKeyGenParameterSpec test35ConditionalLegacyPublicExponent(
            boolean useLegacyExponent) {
        BigInteger publicExponent = useLegacyExponent
                ? RSAKeyGenParameterSpec.F0
                : RSAKeyGenParameterSpec.F4;
        return new RSAKeyGenParameterSpec(3072, publicExponent); // CC: KEY_MATERIAL/InvalidValue "3"
    }

    /**
     * 36. Correlated branches select either 2048/F0 or approved 3072/F4.
     * Both violations apply only to the legacy branch. Mixed argument pairs
     * are not real execution paths and should not be invented by the test.
     */
    public RSAKeyGenParameterSpec test36CorrelatedLegacyAndApprovedArguments(
            boolean useLegacy) {
        int keySize;
        BigInteger publicExponent;

        if (useLegacy) {
            keySize = 2048;
            publicExponent = RSAKeyGenParameterSpec.F0;
        } else {
            keySize = 3072;
            publicExponent = RSAKeyGenParameterSpec.F4;
        }

        return new RSAKeyGenParameterSpec(keySize, publicExponent); // CC: KEY_MATERIAL/InvalidValue "2048"; CC: KEY_MATERIAL/InvalidValue "3"
    }

    /**
     * 37. Reject all non-whitelisted sizes before construction - NO ISSUE.
     * This expectation requires the scanner to preserve the guard's effect.
     */
    public RSAKeyGenParameterSpec test37GuardedExternalKeySize(int keySize) {
        if (keySize != 3072 && keySize != 4096) {
            throw new IllegalArgumentException("Only 3072 or 4096 is permitted");
        }

        return new RSAKeyGenParameterSpec(keySize, RSAKeyGenParameterSpec.F4);
    }

    /**
     * 38. A null-safe equality guard admits only exponent 65537 - NO ISSUE.
     * This expectation requires reasoning about BigInteger.equals().
     */
    public RSAKeyGenParameterSpec test38GuardedExternalPublicExponent(
            BigInteger publicExponent) {
        if (!RSAKeyGenParameterSpec.F4.equals(publicExponent)) {
            throw new IllegalArgumentException("Only exponent 65537 is permitted");
        }

        return new RSAKeyGenParameterSpec(3072, publicExponent);
    }

    /**
     * 39. An excluded scalar is overwritten before any construction - NO ISSUE.
     * The discarded integer assignment is not itself a cryptographic event.
     */
    public RSAKeyGenParameterSpec test39ScalarOverwrittenBeforeConstruction() {
        int keySize = 1024;
        keySize = 3072;
        return new RSAKeyGenParameterSpec(keySize, RSAKeyGenParameterSpec.F4);
    }

    /**
     * 40. Replacing one reference does not replace its existing alias.
     * The returned alias still denotes the approved object. The separately
     * constructed excluded object must nevertheless be checked on its line.
     */
    public RSAKeyGenParameterSpec test40AliasSurvivesConditionalReplacement(
            boolean replaceOriginal) {
        RSAKeyGenParameterSpec original =
                new RSAKeyGenParameterSpec(3072, RSAKeyGenParameterSpec.F4);
        RSAKeyGenParameterSpec alias = original;

        if (replaceOriginal) {
            original = new RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4); // CC: KEY_MATERIAL/InvalidValue "2048"
        }

        return alias;
    }

    /**
     * 41. Replacing an excluded object with a good one does not erase the
     * earlier constructor violation, even though only the good one is returned.
     */
    public RSAKeyGenParameterSpec test41ExcludedObjectOverwrittenWithApprovedObject() {
        RSAKeyGenParameterSpec specification =
                new RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4); // CC: KEY_MATERIAL/InvalidValue "2048"
        specification =
                new RSAKeyGenParameterSpec(3072, RSAKeyGenParameterSpec.F4);
        return specification;
    }

    /** 42. Approved construction inside a factory helper - NO ISSUE. */
    public RSAKeyGenParameterSpec test42ApprovedSpecificationFromFactory() {
        return createApprovedSpecification();
    }

    /**
     * 43. Excluded construction inside a factory helper.
     * The CC annotation is on the actual constructor in that helper.
     */
    public RSAKeyGenParameterSpec test43ExcludedSpecificationFromFactory() {
        return createPolicyExcludedSpecification();
    }

    /** 44. Both excluded arguments are returned by scalar-value helpers. */
    public RSAKeyGenParameterSpec test44ExcludedArgumentsReturnedByHelpers() {
        int keySize = excludedKeySizeFromHelper();
        BigInteger publicExponent = legacyExponentFromHelper();
        return new RSAKeyGenParameterSpec(keySize, publicExponent); // CC: KEY_MATERIAL/InvalidValue "2048"; CC: KEY_MATERIAL/InvalidValue "3"
    }

    /** 45. Preserve an approved object across a two-helper call chain - NO ISSUE. */
    public BigInteger test45SpecificationRoundTripThroughHelpers() {
        RSAKeyGenParameterSpec specification =
                new RSAKeyGenParameterSpec(4096, RSAKeyGenParameterSpec.F4);
        RSAKeyGenParameterSpec returned = relaySpecification(specification);
        return returned.getPublicExponent();
    }

    /**
     * 46. Two instances of the same holder class contain different sizes.
     * A field-sensitive analysis should distinguish the approved and excluded
     * configurations and report the finding only at the second constructor.
     */
    public RSAKeyGenParameterSpec[] test46SeparateConfigurationObjects() {
        ParameterConfiguration approved = new ParameterConfiguration();
        approved.keySize = 3072;
        approved.publicExponent = RSAKeyGenParameterSpec.F4;

        ParameterConfiguration excluded = new ParameterConfiguration();
        excluded.keySize = 2048;
        excluded.publicExponent = RSAKeyGenParameterSpec.F4;

        RSAKeyGenParameterSpec approvedSpecification =
                new RSAKeyGenParameterSpec(approved.keySize, approved.publicExponent);
        RSAKeyGenParameterSpec excludedSpecification =
                new RSAKeyGenParameterSpec(excluded.keySize, excluded.publicExponent); // CC: KEY_MATERIAL/InvalidValue "2048"

        return new RSAKeyGenParameterSpec[] {
                approvedSpecification, excludedSpecification
        };
    }

    /**
     * 47. A possibly empty loop creates separate approved objects - NO ISSUE.
     * Each constructor completes its own object's lifecycle. Zero iterations
     * create no specification requiring any follow-up event.
     */
    public RSAKeyGenParameterSpec[] test47OptionalLoopOfApprovedSpecifications(
            int count) {
        if (count < 0) {
            throw new IllegalArgumentException("count must not be negative");
        }

        RSAKeyGenParameterSpec[] specifications =
                new RSAKeyGenParameterSpec[count];
        for (int i = 0; i < count; i++) {
            specifications[i] =
                    new RSAKeyGenParameterSpec(3072, RSAKeyGenParameterSpec.F4);
        }

        return specifications;
    }

    /**
     * 48. Array-driven loop mixes excluded and approved key-size requests.
     * The finding applies to iterations using 1024 or 2048, not to all objects.
     */
    public RSAKeyGenParameterSpec[] test48MixedKeySizesInArrayDrivenLoop() {
        int[] keySizes = {1024, 2048, 3072, 4096};
        RSAKeyGenParameterSpec[] specifications =
                new RSAKeyGenParameterSpec[keySizes.length];

        for (int i = 0; i < keySizes.length; i++) {
            specifications[i] =
                    new RSAKeyGenParameterSpec(keySizes[i], RSAKeyGenParameterSpec.F4); // CC: KEY_MATERIAL/InvalidValue "1024"; CC: KEY_MATERIAL/InvalidValue "2048"
        }

        return specifications;
    }

    /**
     * 49. Use an approved specification with its intended RSA consumer.
     * NO ISSUE expected under the two inspected rules: preparedRSA is ensured,
     * and the generator follows Get, Init, Gen. Generation was not executed.
     */
    public KeyPair test49ApprovedRsaKeyPairGeneration()
            throws GeneralSecurityException {
        RSAKeyGenParameterSpec specification =
                new RSAKeyGenParameterSpec(3072, RSAKeyGenParameterSpec.F4);
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(specification);
        return generator.generateKeyPair();
    }

    /**
     * 50. Catch provider rejection and recover with a fresh approved generator.
     * SunRsaSign rejects exponent 2 at initialize(), not at construction.
     * The handler does not erase the original constructor violation.
     *
     * A fresh generator avoids introducing a second Init into the pinned
     * Get, Init, Gen lifecycle. The failed generator's exception-path lifecycle
     * and dependent preparedRSA diagnostics remain analyzer-dependent.
     */
    public KeyPair test50ProviderRejectionWithApprovedFallback()
            throws GeneralSecurityException {
        RSAKeyGenParameterSpec rejectedSpecification =
                new RSAKeyGenParameterSpec(3072, BigInteger.valueOf(2L)); // CC: KEY_MATERIAL/InvalidValue "2"
        KeyPairGenerator attemptedGenerator =
                KeyPairGenerator.getInstance("RSA", "SunRsaSign");

        try {
            attemptedGenerator.initialize(rejectedSpecification); // DEPENDENT CHECK: preparedRSA may be missing after the constructor violation.
            return attemptedGenerator.generateKeyPair();
        } catch (InvalidAlgorithmParameterException expected) {
            RSAKeyGenParameterSpec fallbackSpecification =
                    new RSAKeyGenParameterSpec(3072, RSAKeyGenParameterSpec.F4);
            KeyPairGenerator fallbackGenerator =
                    KeyPairGenerator.getInstance("RSA", "SunRsaSign");
            fallbackGenerator.initialize(fallbackSpecification);
            return fallbackGenerator.generateKeyPair();
        }
    }

    // =========================================================================
    // HELPERS: NOT ADDITIONAL NUMBERED FIXTURES
    // =========================================================================

    private static RSAKeyGenParameterSpec createApprovedSpecification() {
        return new RSAKeyGenParameterSpec(4096, RSAKeyGenParameterSpec.F4);
    }

    /** Called by fixture 43; the finding belongs to this constructor. */
    private static RSAKeyGenParameterSpec createPolicyExcludedSpecification() {
        return new RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4); // CC: KEY_MATERIAL/InvalidValue "2048"
    }

    private static int excludedKeySizeFromHelper() {
        return 2048;
    }

    private static BigInteger legacyExponentFromHelper() {
        return RSAKeyGenParameterSpec.F0;
    }

    private static RSAKeyGenParameterSpec relaySpecification(
            RSAKeyGenParameterSpec specification) {
        return identitySpecification(specification);
    }

    private static RSAKeyGenParameterSpec identitySpecification(
            RSAKeyGenParameterSpec specification) {
        return specification;
    }

    private static final class ParameterConfiguration {
        private int keySize;
        private BigInteger publicExponent;
    }
}
