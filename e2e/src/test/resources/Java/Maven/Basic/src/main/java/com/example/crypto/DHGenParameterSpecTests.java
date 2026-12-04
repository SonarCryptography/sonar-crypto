package com.example.crypto;

import java.security.AlgorithmParameterGenerator;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import javax.crypto.spec.DHGenParameterSpec;

/**
 * 30 rule-focused fixtures for javax.crypto.spec.DHGenParameterSpec.
 *
 * These are source fixtures, not a runnable JUnit suite.
 * Do not use intentionally weak or malformed cases in production.
 *
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Target rule:
 * https://github.com/SonarCryptography/Crypto-API-Rules/blob/c946670c5d7bff23d8c5bdd9706bf14a29283646/JavaCryptographicArchitecture/src/DHGenParameterSpec.crysl
 *
 * Consumer rule:
 * https://github.com/SonarCryptography/Crypto-API-Rules/blob/c946670c5d7bff23d8c5bdd9706bf14a29283646/JavaCryptographicArchitecture/src/AlgorithmParameterGenerator.crysl
 *
 * Target-rule semantics:
 * - Models DHGenParameterSpec(int primeSize, int exponentSize).
 * - ORDER: Con.
 * - Sole constraint: {@code exponentSize < primeSize}.
 * - No REQUIRES predicates.
 * - Establishes preparedDH[this] after compliant construction.
 * - Does not model getPrimeSize() or getExponentSize().
 * - Does not require subsequent use, finalization, or cleanup.
 *
 * Important distinctions:
 * - These integers describe sizes, not secret key material.
 * - The OpenJDK constructor stores both integers without validating them.
 * - A true comparison does not establish adequate cryptographic strength.
 * - Zero, negative, and extreme values expose omissions in this rule.
 * - Constructor-only cases do not assume provider support for generation.
 * - DHGenParameterSpec contains generation sizes, not actual p/g values.
 *   It must not be confused with DHParameterSpec.
 *
 * CC: ConstraintError marks a known violation of the target comparison
 * at the constructor. No Sonar-specific category or value payload is
 * asserted. Conditional markers apply only to the violating path.
 *
 * NO RULE VIOLATION means no semantic violation of the inspected rules.
 * It does not mean secure parameters, provider acceptance, or guaranteed
 * scanner silence. Complex cases require sufficient dataflow and
 * control-flow precision; unknown inputs may produce imprecision reports.
 *
 * Compilation, execution, and scanner validation were not performed.
 * Actual DH parameter generation may be slow.
 */
public class DHGenParameterSpecTests {

    // =========================================================================
    // SECTION 1: BASIC CASES — 01–10
    // =========================================================================

    /** 01. Typical 3072-bit modulus and 256-bit exponent — NO RULE VIOLATION. */
    public DHGenParameterSpec test01TypicalSpecification() {
        return new DHGenParameterSpec(3072, 256);
    }

    /** 02. Another exponent smaller than the modulus — NO RULE VIOLATION. */
    public DHGenParameterSpec test02DifferentExponentSize() {
        return new DHGenParameterSpec(3072, 384);
    }

    /**
     * 03. Larger modulus — NO RULE VIOLATION.
     * Constructor-only: provider support for 4096-bit generation is not assumed.
     */
    public DHGenParameterSpec test03LargerModulus() {
        return new DHGenParameterSpec(4096, 512);
    }

    /**
     * 04. No modulus-size allowlist or minimum exists in this target rule.
     * Both comparisons pass. This is not a security recommendation;
     * in particular, the 1024-bit modulus is intentionally weak.
     */
    public DHGenParameterSpec[] test04NoModeledMinimumPrimeSize() {
        return new DHGenParameterSpec[] {
                new DHGenParameterSpec(1024, 160),
                new DHGenParameterSpec(2048, 256)
        };
    }

    /** 05. Equality fails because the comparison is strictly less than. */
    public DHGenParameterSpec test05EqualSizes() {
        return new DHGenParameterSpec(3072, 3072); // CC: GENERAL/Undefined
    }

    /** 06. An exponent one bit larger than the modulus violates the rule. */
    public DHGenParameterSpec test06ExponentLargerThanPrime() {
        return new DHGenParameterSpec(3072, 3073); // CC: GENERAL/Undefined
    }

    /** 07. Reversing otherwise typical arguments violates the comparison. */
    public DHGenParameterSpec test07ArgumentsInWrongOrder() {
        return new DHGenParameterSpec(256, 3072); // CC: GENERAL/Undefined
    }

    /**
     * 08. Construct and discard — NO RULE VIOLATION.
     * Construction alone completes this class's modeled lifecycle.
     */
    public void test08UnusedValidSpecification() {
        new DHGenParameterSpec(3072, 256);
    }

    /**
     * 09. Repeated getter calls — NO RULE VIOLATION.
     * Neither getter is a modeled event or a required follow-up operation.
     */
    public boolean test09RepeatedGetters() {
        DHGenParameterSpec specification =
                new DHGenParameterSpec(3072, 256);

        int primeSize = specification.getPrimeSize();
        int exponentSize = specification.getExponentSize();

        return primeSize == specification.getPrimeSize()
                && exponentSize == specification.getExponentSize();
    }

    /**
     * 10. Local and interface aliases — NO RULE VIOLATION.
     * Casting the interface reference does not create a new specification.
     */
    public DHGenParameterSpec test10LocalAndInterfaceAliases() {
        DHGenParameterSpec original =
                new DHGenParameterSpec(3072, 256);
        DHGenParameterSpec localAlias = original;
        AlgorithmParameterSpec interfaceAlias = localAlias;

        return (DHGenParameterSpec) interfaceAlias;
    }

    // =========================================================================
    // SECTION 2: EDGE CASES — 11–20
    // =========================================================================

    /**
     * 11. Immediately below the strict boundary — NO RULE VIOLATION.
     * Contrast with fixtures 05 and 06.
     */
    public DHGenParameterSpec test11JustBelowBoundary() {
        return new DHGenParameterSpec(3072, 3071);
    }

    /**
     * 12. Zero exponent size — NO RULE VIOLATION.
     * Zero is less than 3072; the rule does not require a positive exponent.
     */
    public DHGenParameterSpec test12ZeroExponent() {
        return new DHGenParameterSpec(3072, 0);
    }

    /**
     * 13. Tiny nonnegative sizes — RULE GAP, not secure DH parameters.
     * The comparison passes because 0 < 1.
     */
    public DHGenParameterSpec test13TinyPrimeAndZeroExponent() {
        return new DHGenParameterSpec(1, 0);
    }

    /**
     * 14. A zero prime size is not automatically rejected by this rule.
     * A negative exponent passes; an equal zero exponent fails.
     */
    public DHGenParameterSpec[] test14ZeroPrimeSize() {
        return new DHGenParameterSpec[] {
                new DHGenParameterSpec(0, -1),
                new DHGenParameterSpec(0, 0) // CC: GENERAL/Undefined
        };
    }

    /**
     * 15. Negative exponent — RULE GAP.
     * The constructor stores -1, and -1 is less than 3072.
     */
    public DHGenParameterSpec test15NegativeExponent() {
        return new DHGenParameterSpec(3072, -1);
    }

    /**
     * 16. Negative prime sizes are governed only by the comparison.
     * (-1, -2) passes; (-1, 256) fails.
     * Neither pair is a usable parameter-generation recommendation.
     */
    public DHGenParameterSpec[] test16NegativePrimeSize() {
        return new DHGenParameterSpec[] {
                new DHGenParameterSpec(-1, -2),
                new DHGenParameterSpec(-1, 256) // CC: GENERAL/Undefined
        };
    }

    /**
     * 17. Upper signed-int boundary.
     * MAX_VALUE - 1 passes; equality at MAX_VALUE fails.
     * Passing the comparison does not establish practical validity.
     */
    public DHGenParameterSpec[] test17UpperIntBoundary() {
        return new DHGenParameterSpec[] {
                new DHGenParameterSpec(
                        Integer.MAX_VALUE, Integer.MAX_VALUE - 1),
                new DHGenParameterSpec(
                        Integer.MAX_VALUE, Integer.MAX_VALUE) // CC: GENERAL/Undefined
        };
    }

    /**
     * 18. Lower and opposite signed-int boundaries.
     * No int exponent can be strictly smaller than a MIN_VALUE prime size.
     */
    public DHGenParameterSpec[] test18LowerAndOppositeIntBoundaries() {
        return new DHGenParameterSpec[] {
                new DHGenParameterSpec(
                        Integer.MIN_VALUE + 1, Integer.MIN_VALUE),
                new DHGenParameterSpec(
                        Integer.MAX_VALUE, Integer.MIN_VALUE),
                new DHGenParameterSpec(
                        Integer.MIN_VALUE, Integer.MAX_VALUE), // CC: GENERAL/Undefined
                new DHGenParameterSpec(
                        Integer.MIN_VALUE, Integer.MIN_VALUE) // CC: GENERAL/Undefined
        };
    }

    /**
     * 19. Java int overflow produces MIN_VALUE — RULE GAP.
     * The wrapped negative exponent satisfies the target comparison.
     */
    public DHGenParameterSpec test19OverflowToNegativeExponent() {
        int exponentSize = Integer.MAX_VALUE + 1;

        return new DHGenParameterSpec(3072, exponentSize);
    }

    /**
     * 20. Java int underflow produces MAX_VALUE.
     * The wrapped positive exponent is greater than 3072.
     */
    public DHGenParameterSpec test20UnderflowToPositiveExponent() {
        int exponentSize = Integer.MIN_VALUE - 1;

        return new DHGenParameterSpec(3072, exponentSize); // CC: GENERAL/Undefined
    }

    // =========================================================================
    // SECTION 3: COMPLEX DATAFLOW AND CONTROL FLOW — 21–28
    // =========================================================================

    /**
     * 21. Constant arithmetic and a scalar helper — NO RULE VIOLATION.
     * The constructor receives exactly (3072, 256).
     */
    public DHGenParameterSpec test21ArithmeticAndScalarHelper() {
        final int primeSize = 3 * 1024;
        int exponentSize = exponentSizeFromHelper();

        return new DHGenParameterSpec(primeSize, exponentSize);
    }

    /**
     * 22. Invalid values flow through fields.
     * The constrained event is construction, not either field assignment.
     */
    public DHGenParameterSpec test22InvalidValuesThroughFields() {
        SizeConfiguration configuration = new SizeConfiguration();
        configuration.primeSize = 3072;
        configuration.exponentSize = 3072;

        return new DHGenParameterSpec(
                configuration.primeSize, configuration.exponentSize); // CC: GENERAL/Undefined
    }

    /**
     * 23. Both selection branches satisfy the comparison.
     * NO RULE VIOLATION; constructor-only, with no provider-support claim.
     */
    public DHGenParameterSpec test23BothBranchesValid(
            boolean useLargerModulus) {
        int primeSize = useLargerModulus ? 4096 : 3072;
        int exponentSize = useLargerModulus ? 512 : 256;

        return new DHGenParameterSpec(primeSize, exponentSize);
    }

    /**
     * 24. One branch violates the strict comparison.
     * The marker applies only when useInvalidExponent is true.
     */
    public DHGenParameterSpec test24MixedValidAndInvalidBranches(
            boolean useInvalidExponent) {
        int exponentSize = useInvalidExponent ? 3072 : 256;

        return new DHGenParameterSpec(3072, exponentSize); // CC: GENERAL/Undefined
    }

    /**
     * 25. Invalid scalar values are overwritten before construction.
     * NO RULE VIOLATION: no holder was constructed from the discarded pair.
     */
    public DHGenParameterSpec test25OverwritesBeforeConstruction() {
        int primeSize = 256;
        int exponentSize = 3072;

        primeSize = 3072;
        exponentSize = 256;

        return new DHGenParameterSpec(primeSize, exponentSize);
    }

    /**
     * 26. Reassigning a reference does not repair the earlier object.
     * The retained alias still identifies the invalid specification.
     * The replacement constructor is independently compliant.
     */
    public DHGenParameterSpec[] test26ReassignmentDoesNotRepairEarlierObject() {
        DHGenParameterSpec specification =
                new DHGenParameterSpec(3072, 3072); // CC: GENERAL/Undefined
        DHGenParameterSpec retainedAlias = specification;

        specification = new DHGenParameterSpec(3072, 256);

        return new DHGenParameterSpec[] {
                retainedAlias,
                specification
        };
    }

    /**
     * 27. Factory helper, array storage, and a possibly empty loop.
     * NO RULE VIOLATION: each helper call constructs a separate valid holder.
     * Zero iterations create no holder requiring a follow-up operation.
     */
    public DHGenParameterSpec[] test27FactoryArrayAndOptionalLoop(int count) {
        if (count < 0) {
            throw new IllegalArgumentException("count must not be negative");
        }

        DHGenParameterSpec[] specifications =
                new DHGenParameterSpec[count];

        for (int i = 0; i < count; i++) {
            specifications[i] = validSpecificationFromHelper();
        }

        return specifications;
    }

    /**
     * 28. Guarded external sizes — semantic NO RULE VIOLATION.
     * Every successful path establishes positive sizes and exponent < prime.
     *
     * This guard is stronger than the target rule but does not enforce a
     * cryptographic minimum modulus size. Direct comparison avoids an
     * overflow-prone subtraction-based check.
     *
     * This is a control-flow precision probe, not a scanner-verified negative:
     * unknown numeric inputs may still produce an imprecision diagnostic.
     */
    public DHGenParameterSpec test28GuardedExternalSizes(
            int primeSize, int exponentSize) {
        if (primeSize <= 0
                || exponentSize <= 0
                || exponentSize >= primeSize) {
            throw new IllegalArgumentException(
                    "Require positive sizes and exponentSize < primeSize");
        }

        return new DHGenParameterSpec(primeSize, exponentSize);
    }

    // =========================================================================
    // SECTION 4: CORRECT PARAMETER-GENERATION CONSUMER — 29–30
    // =========================================================================

    /**
     * 29. Valid holder, interface alias, and explicit SecureRandom.
     * NO RULE VIOLATION under the two inspected rules.
     *
     * AlgorithmParameterGenerator follows exactly Get, Init, GenParam.
     * Actual 3072-bit DH parameter generation may be slow.
     */
    public AlgorithmParameters test29ParameterGenerationWithExplicitRandom()
            throws GeneralSecurityException {
        DHGenParameterSpec specification =
                new DHGenParameterSpec(3072, 256);
        AlgorithmParameterSpec alias = specification;

        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("DH");
        generator.init(alias, new SecureRandom());

        return generator.generateParameters();
    }

    /**
     * 30. External specification and the implicit-randomness init overload.
     * Assume a non-null, provider-valid specification supplied externally.
     *
     * The pinned AlgorithmParameterGenerator rule has no preparedDH
     * requirement. Therefore, missing proof of preparedDH alone is NOT an
     * ImproperGenerated finding at this init call.
     *
     * Its size={3072} constraint binds the integer init overloads; this
     * specification overload does not bind that size variable.
     *
     * Any violation at the external object's constructor belongs at that
     * constructor, if present in the analyzed program, not automatically here.
     */
    public AlgorithmParameters test30ExternalSpecificationWithoutPredicateRequirement(
            DHGenParameterSpec externalSpecification)
            throws GeneralSecurityException {
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("DiffieHellman");
        generator.init(externalSpecification);

        return generator.generateParameters();
    }

    // =========================================================================
    // HELPERS — NOT ADDITIONAL NUMBERED FIXTURES
    // =========================================================================

    private static int exponentSizeFromHelper() {
        return 256;
    }

    private static DHGenParameterSpec validSpecificationFromHelper() {
        return new DHGenParameterSpec(3072, 256);
    }

    private static final class SizeConfiguration {
        private int primeSize;
        private int exponentSize;
    }
}