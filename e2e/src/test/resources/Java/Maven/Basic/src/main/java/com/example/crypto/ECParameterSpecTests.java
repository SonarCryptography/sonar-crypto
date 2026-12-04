package com.example.crypto;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECFieldFp;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.EllipticCurve;

/**
 * 30 static-analysis fixtures for java.security.spec.ECParameterSpec.
 *
 * These are source fixtures, not a runnable JUnit suite.
 * DO NOT use intentionally invalid or tiny domains in production.
 *
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Inspected rules:
 * - JavaCryptographicArchitecture/src/ECParameterSpec.crysl
 * - JavaCryptographicArchitecture/src/KeyPairGenerator.crysl
 *
 * The pinned ECParameterSpec rule:
 * - Models ECParameterSpec(EllipticCurve, ECPoint, BigInteger, int).
 * - ORDER: Con.
 * - ENSURES: preparedEC[this].
 * - Has no CONSTRAINTS and no REQUIRES predicates.
 * - Does not model getters or require subsequent use or cleanup.
 *
 * Thus, preparedEC is a construction predicate, not proof of:
 * - Adequate field or subgroup size.
 * - Curve nonsingularity.
 * - Generator membership or suitability.
 * - Correct generator order.
 * - Correct cofactor.
 * - Trusted origin of the domain parameters.
 *
 * JCA constructor checks, verified against OpenJDK 17:
 * - curve, generator, and order must be non-null.
 * - order and cofactor must be positive.
 * - Generator membership, order correctness, cofactor correctness, and
 *   curve nonsingularity are not validated by ECParameterSpec itself.
 *
 * KeyPairGenerator consumer expectations:
 * - An EC specification argument requires preparedEC.
 * - Missing preparedEC maps to GENERAL/ImproperGenerated under the
 *   repository's predicate-name classification.
 * - Each generator below follows Get, Init, Gen exactly once.
 *
 * Assumptions:
 * - Numbered methods are independent fixture entry points.
 * - Helpers are analyzed in their callers' contexts.
 * - External specifications are non-null, runtime-valid P-256
 *   specifications but deliberately lack analyzer-proven preparedEC.
 * - Standard OpenJDK 17 EC provider behavior is assumed where generation
 *   is used. In particular, its 256-bit default is P-256.
 * - No additional library summaries or predicate producers are assumed.
 *
 * Public standardized P-256 constants are domain parameters, not secret
 * key material. Hardcoding them is not a hardcoded-secret vulnerability.
 *
 * "NO ISSUE" means no intended relevant pinned-rule finding, not a
 * production-security guarantee. Coverage gaps and runtime rejections
 * are explicitly distinguished from CC findings.
 *
 * CC annotations identify intended primary finding locations. Conditional
 * annotations apply only to the stated path. Diagnostic counts, exception
 * modeling, and interprocedural precision require scanner validation.
 *
 * Compilation, execution, and scanner validation were not performed.
 */
public class ECParameterSpecTests {

    // =========================================================================
    // SECTION 1: CONSTRUCTION AND GETTER BEHAVIOR
    // =========================================================================

    /** 01. Explicit standard P-256 domain parameters - NO ISSUE. */
    public ECParameterSpec test01ExplicitP256Construction() {
        return new ECParameterSpec(
                p256Curve(),
                p256Generator(),
                p256Order(),
                1);
    }

    /**
     * 02. Reconstruct provider-generated parameters - NO ISSUE.
     * The explicit ECParameterSpec constructor establishes preparedEC;
     * this does not rely on getParams() producing that predicate.
     */
    public ECParameterSpec test02CopyProviderGeneratedParameters()
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);

        KeyPair pair = generator.generateKeyPair();
        ECPublicKey publicKey = (ECPublicKey) pair.getPublic();
        ECParameterSpec source = publicKey.getParams();

        return new ECParameterSpec(
                source.getCurve(),
                source.getGenerator(),
                source.getOrder(),
                source.getCofactor());
    }

    /**
     * 03. Construct and discard the parameter holder - NO ISSUE.
     * Construction alone completes ORDER Con.
     */
    public void test03ConstructorWithoutFurtherUse() {
        new ECParameterSpec(
                p256Curve(),
                p256Generator(),
                p256Order(),
                1);
    }

    /** 04. Read the curve and its field size - NO ISSUE; returns 256. */
    public int test04ReadCurveFieldSize() {
        ECParameterSpec specification = p256Specification();
        return specification.getCurve().getField().getFieldSize();
    }

    /** 05. Read generator coordinates and subgroup order - NO ISSUE. */
    public BigInteger[] test05ReadGeneratorAndOrder() {
        ECParameterSpec specification = p256Specification();
        ECPoint generator = specification.getGenerator();

        return new BigInteger[] {
                generator.getAffineX(),
                generator.getAffineY(),
                specification.getOrder()
        };
    }

    /** 06. Read the standard P-256 cofactor - NO ISSUE; returns one. */
    public int test06ReadCofactor() {
        ECParameterSpec specification = p256Specification();
        return specification.getCofactor();
    }

    /**
     * 07. Repeated getters preserve stored component references - NO ISSUE.
     * Getter calls do not advance a modeled lifecycle.
     */
    public boolean test07RepeatedGetters() {
        ECParameterSpec specification = p256Specification();

        EllipticCurve curve = specification.getCurve();
        ECPoint generator = specification.getGenerator();
        BigInteger order = specification.getOrder();

        return curve == specification.getCurve()
                && generator == specification.getGenerator()
                && order == specification.getOrder()
                && specification.getCofactor() == 1;
    }

    // =========================================================================
    // SECTION 2: ALIASES, HELPERS, FIELDS, BRANCHES, AND LOOPS
    // =========================================================================

    /** 08. Local and Object aliases identify the same holder - NO ISSUE. */
    public boolean test08LocalAndObjectAliases() {
        ECParameterSpec original = p256Specification();
        ECParameterSpec alias = original;
        Object opaqueAlias = alias;
        ECParameterSpec recovered = (ECParameterSpec) opaqueAlias;

        return recovered == original
                && alias.getGenerator() == original.getGenerator();
    }

    /** 09. Widen to AlgorithmParameterSpec and cast back - NO ISSUE. */
    public BigInteger test09AlgorithmParameterSpecAlias() {
        AlgorithmParameterSpec generic = p256Specification();
        ECParameterSpec recovered = (ECParameterSpec) generic;

        return recovered.getOrder();
    }

    /**
     * 10. Rewrap external parameters - NO ISSUE under the pinned rule.
     * No preparedEC evidence is required on the source or its components.
     * Successful construction establishes a new preparedEC predicate,
     * without mathematically validating the copied domain.
     */
    public ECParameterSpec test10CopyExternalParameters(
            ECParameterSpec externalSpecification) {
        return new ECParameterSpec(
                externalSpecification.getCurve(),
                externalSpecification.getGenerator(),
                externalSpecification.getOrder(),
                externalSpecification.getCofactor());
    }

    /** 11. Construction occurs in an argument-taking helper - NO ISSUE. */
    public ECParameterSpec test11ConstructionInHelper() {
        return assembleParameters(
                p256Curve(),
                p256Generator(),
                p256Order(),
                1);
    }

    /** 12. Store the holder in a field and read it in a helper - NO ISSUE. */
    public BigInteger test12FieldAndHelperDataflow() {
        SpecificationHolder holder = new SpecificationHolder();
        holder.specification = p256Specification();

        return readStoredOrder(holder);
    }

    /** 13. Both branches construct valid P-256 holders - NO ISSUE. */
    public ECParameterSpec test13BothConstructionBranchesValid(
            boolean reconstruct) {
        if (reconstruct) {
            ECParameterSpec source = p256Specification();

            return new ECParameterSpec(
                    source.getCurve(),
                    source.getGenerator(),
                    source.getOrder(),
                    source.getCofactor());
        }

        return new ECParameterSpec(
                p256Curve(),
                p256Generator(),
                p256Order(),
                1);
    }

    /**
     * 14. Construct independent holders in a possibly empty loop - NO ISSUE.
     * An empty loop creates no lifecycle obligation. Every constructor
     * completes the lifecycle of its own object.
     */
    public ECParameterSpec[] test14BatchConstruction(int count) {
        if (count < 0) {
            throw new IllegalArgumentException("count must be nonnegative");
        }

        ECParameterSpec[] specifications = new ECParameterSpec[count];

        for (int i = 0; i < count; i++) {
            specifications[i] = new ECParameterSpec(
                    p256Curve(),
                    p256Generator(),
                    p256Order(),
                    1);
        }

        return specifications;
    }

    // =========================================================================
    // SECTION 3: CONSTRUCTOR-ACCEPTED DOMAINS AND RULE-COVERAGE GAPS
    // =========================================================================

    /**
     * 15. Tiny domain over a five-bit prime field - NO RULE FINDING.
     * The pinned rule imposes no minimum field or subgroup size.
     * This toy domain must not be used for production cryptography.
     */
    public ECParameterSpec test15TinyDomainNotConstrained() {
        EllipticCurve curve = new EllipticCurve(
                new ECFieldFp(BigInteger.valueOf(17)),
                BigInteger.valueOf(2),
                BigInteger.valueOf(2));

        ECPoint generator = new ECPoint(
                BigInteger.valueOf(5),
                BigInteger.ONE);

        return new ECParameterSpec(
                curve,
                generator,
                BigInteger.valueOf(19),
                1); // COVERAGE GAP: no field-size or subgroup-size constraint.
    }

    /**
     * 16. Point at infinity used as the claimed generator - NO RULE FINDING.
     * It is non-null, so ECParameterSpec accepts it, but it cannot generate
     * the nontrivial P-256 subgroup of the stated order.
     */
    public ECParameterSpec test16PointAtInfinityGenerator() {
        return new ECParameterSpec(
                p256Curve(),
                ECPoint.POINT_INFINITY,
                p256Order(),
                1); // COVERAGE GAP: generator suitability is not checked.
    }

    /**
     * 17. The point (0, 0) is not on P-256 - NO RULE FINDING.
     * P-256 has a nonzero b coefficient; the constructor does not check
     * whether the supplied generator satisfies the curve equation.
     */
    public ECParameterSpec test17OffCurveGenerator() {
        ECPoint offCurve = new ECPoint(
                BigInteger.ZERO,
                BigInteger.ZERO);

        return new ECParameterSpec(
                p256Curve(),
                offCurve,
                p256Order(),
                1); // COVERAGE GAP: generator membership is not checked.
    }

    /**
     * 18. Claim that the standard P-256 generator has order one -
     * NO RULE FINDING. The value is positive, so construction succeeds.
     * Positivity does not establish the actual generator order.
     */
    public ECParameterSpec test18IncorrectPositiveOrderOne() {
        return new ECParameterSpec(
                p256Curve(),
                p256Generator(),
                BigInteger.ONE,
                1); // COVERAGE GAP: positive but incorrect generator order.
    }

    /**
     * 19. Claim an even composite order equal to twice the actual order -
     * NO RULE FINDING. The constructor checks positivity only.
     */
    public ECParameterSpec test19CompositeClaimedOrder() {
        BigInteger incorrectOrder = p256Order().shiftLeft(1);

        return new ECParameterSpec(
                p256Curve(),
                p256Generator(),
                incorrectOrder,
                1); // COVERAGE GAP: order correctness and primality are unmodeled.
    }

    /**
     * 20. Claim cofactor two for standard P-256 - NO RULE FINDING.
     * P-256's cofactor is one. A positive but incorrect value is accepted.
     */
    public ECParameterSpec test20IncorrectPositiveCofactor() {
        return new ECParameterSpec(
                p256Curve(),
                p256Generator(),
                p256Order(),
                2); // COVERAGE GAP: cofactor correctness is not checked.
    }

    /**
     * 21. Singular y^2 = x^3 curve over F_17 - NO RULE FINDING.
     * EllipticCurve accepts these in-field coefficients without checking
     * nonsingularity. ECParameterSpec also performs no such validation.
     * This is not a valid elliptic-curve cryptographic domain.
     */
    public ECParameterSpec test21SingularCurve() {
        EllipticCurve singularCurve = new EllipticCurve(
                new ECFieldFp(BigInteger.valueOf(17)),
                BigInteger.ZERO,
                BigInteger.ZERO);

        ECPoint point = new ECPoint(
                BigInteger.ONE,
                BigInteger.ONE);

        return new ECParameterSpec(
                singularCurve,
                point,
                BigInteger.valueOf(19),
                1); // COVERAGE GAP: curve nonsingularity is not checked.
    }

    // =========================================================================
    // SECTION 4: JCA CONSTRUCTOR REJECTIONS, NOT CRYSL CONSTRAINT FINDINGS
    // =========================================================================

    /**
     * 22. Null curve is rejected by JCA with NullPointerException.
     * No CC annotation: the pinned rule has no null-input constraint.
     */
    public boolean test22NullCurveRejected() {
        ECPoint generator = p256Generator();
        BigInteger order = p256Order();

        try {
            new ECParameterSpec(null, generator, order, 1); // JCA ONLY: NullPointerException.
            return false;
        } catch (NullPointerException expected) {
            return true;
        }
    }

    /**
     * 23. Null generator is rejected by JCA with NullPointerException.
     * This differs from the accepted non-null POINT_INFINITY in fixture 16.
     */
    public boolean test23NullGeneratorRejected() {
        EllipticCurve curve = p256Curve();
        BigInteger order = p256Order();

        try {
            new ECParameterSpec(curve, null, order, 1); // JCA ONLY: NullPointerException.
            return false;
        } catch (NullPointerException expected) {
            return true;
        }
    }

    /**
     * 24. Null order is rejected by JCA with NullPointerException.
     * No corresponding CrySL constraint exists in the pinned rule.
     */
    public boolean test24NullOrderRejected() {
        EllipticCurve curve = p256Curve();
        ECPoint generator = p256Generator();

        try {
            new ECParameterSpec(curve, generator, null, 1); // JCA ONLY: NullPointerException.
            return false;
        } catch (NullPointerException expected) {
            return true;
        }
    }

    /**
     * 25. Zero and negative order alternatives are rejected by JCA.
     * Both paths throw IllegalArgumentException, but neither value violates
     * an ECParameterSpec CrySL constraint: that rule has none.
     */
    public boolean test25NonpositiveOrderRejected(boolean negative) {
        EllipticCurve curve = p256Curve();
        ECPoint generator = p256Generator();
        BigInteger order = negative
                ? BigInteger.valueOf(-1)
                : BigInteger.ZERO;

        try {
            new ECParameterSpec(curve, generator, order, 1); // JCA ONLY: IllegalArgumentException.
            return false;
        } catch (IllegalArgumentException expected) {
            return true;
        }
    }

    /**
     * 26. Zero and negative cofactor alternatives are rejected by JCA.
     * No CC annotation: positivity is not expressed in the pinned rule.
     */
    public boolean test26NonpositiveCofactorRejected(boolean negative) {
        EllipticCurve curve = p256Curve();
        ECPoint generator = p256Generator();
        BigInteger order = p256Order();
        int cofactor = negative ? -1 : 0;

        try {
            new ECParameterSpec(curve, generator, order, cofactor); // JCA ONLY: IllegalArgumentException.
            return false;
        } catch (IllegalArgumentException expected) {
            return true;
        }
    }

    // =========================================================================
    // SECTION 5: preparedEC PROPAGATION TO KeyPairGenerator
    // =========================================================================

    /**
     * 27. Explicitly constructed P-256 specification used for generation -
     * NO ISSUE. Its constructor supplies preparedEC to initialize().
     */
    public KeyPair test27ConstructedParametersUsedByGenerator()
            throws GeneralSecurityException {
        ECParameterSpec specification = p256Specification();
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");

        generator.initialize(specification);
        return generator.generateKeyPair();
    }

    /**
     * 28. External specification lacks analyzer-proven preparedEC.
     * The finding belongs to the consuming initialize() call, not a getter
     * or the method parameter declaration.
     *
     * The external domain is assumed runtime-valid. Missing analyzer
     * provenance does not prove that its parameters are insecure.
     */
    public KeyPair test28UnprovenExternalParameters(
            ECParameterSpec externalSpecification)
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");

        generator.initialize(externalSpecification); // CC: GENERAL/ImproperGenerated
        return generator.generateKeyPair();
    }

    /**
     * 29. Conditional selection of constructed versus unproven parameters.
     * The finding applies only when useExternal is true.
     * Both alternatives are assumed runtime-valid P-256 domains.
     */
    public KeyPair test29ConditionalParameterProvenance(
            ECParameterSpec externalSpecification,
            boolean useExternal)
            throws GeneralSecurityException {
        ECParameterSpec specification = useExternal
                ? externalSpecification
                : p256Specification();

        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");

        generator.initialize(specification); // CC: GENERAL/ImproperGenerated
        return generator.generateKeyPair();
    }

    /**
     * 30. Pass an unproven specification to a consumer helper.
     * The CC annotation is on the actual initialize() inside that helper,
     * not on this ordinary helper invocation.
     */
    public KeyPair test30UnprovenParametersConsumedInHelper(
            ECParameterSpec externalSpecification)
            throws GeneralSecurityException {
        return generateUsingUnprovenParameters(externalSpecification);
    }

    // =========================================================================
    // HELPERS: NOT ADDITIONAL NUMBERED FIXTURES
    // =========================================================================

    /**
     * Standard public P-256 domain values.
     * These constants are not secret keys or random key material.
     */
    private static EllipticCurve p256Curve() {
        BigInteger p = hex(
                "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF");
        BigInteger a = p.subtract(BigInteger.valueOf(3));
        BigInteger b = hex(
                "5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B");

        return new EllipticCurve(new ECFieldFp(p), a, b);
    }

    private static ECPoint p256Generator() {
        BigInteger x = hex(
                "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296");
        BigInteger y = hex(
                "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5");

        return new ECPoint(x, y);
    }

    private static BigInteger p256Order() {
        return hex(
                "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");
    }

    /** Successful construction establishes preparedEC for the returned holder. */
    private static ECParameterSpec p256Specification() {
        return new ECParameterSpec(
                p256Curve(),
                p256Generator(),
                p256Order(),
                1);
    }

    /** Called only by fixture 11 with constructor-compatible P-256 components. */
    private static ECParameterSpec assembleParameters(
            EllipticCurve curve,
            ECPoint generator,
            BigInteger order,
            int cofactor) {
        return new ECParameterSpec(curve, generator, order, cofactor);
    }

    /** Called only by fixture 12 after the field has been assigned. */
    private static BigInteger readStoredOrder(SpecificationHolder holder) {
        return holder.specification.getOrder();
    }

    /** Actual primary finding location for fixture 30. */
    private static KeyPair generateUsingUnprovenParameters(
            ECParameterSpec unprovenSpecification)
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");

        generator.initialize(unprovenSpecification); // CC: GENERAL/ImproperGenerated
        return generator.generateKeyPair();
    }

    private static BigInteger hex(String value) {
        return new BigInteger(value, 16);
    }

    private static final class SpecificationHolder {
        private ECParameterSpec specification;
    }
}