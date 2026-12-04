package com.example.crypto;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import javax.crypto.spec.DHParameterSpec;

/**
 * 30 static-analysis SOURCE fixtures for javax.crypto.spec.DHParameterSpec.
 *
 * These are not a runnable JUnit suite.
 * DO NOT use deliberately invalid or tiny domains in production.
 *
 * Target API: Java 17.
 *
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Inspected rules:
 * - JavaCryptographicArchitecture/src/DHParameterSpec.crysl
 * - JavaCryptographicArchitecture/src/KeyPairGenerator.crysl
 *
 * DHParameterSpec rule:
 * - Models DHParameterSpec(BigInteger p, BigInteger g).
 * - Models DHParameterSpec(BigInteger p, BigInteger g, int l).
 * - ORDER: Con, where Con is either constructor.
 * - CONSTRAINTS: p >= 1^2048; g >= 1^2048;
 * - ENSURES: preparedDH[this].
 * - Has no REQUIRES predicates.
 * - Has no constraint on l.
 * - Does not check primality, generator order, or g's range relative to p.
 * - Does not model getters or require subsequent use or cleanup.
 *
 * JCA behavior:
 * - Constructors perform no validation of p, g, or l.
 * - Null p and g are stored and returned by getters.
 * - Negative, zero, composite, and otherwise unsuitable values are stored.
 * - The two-argument constructor sets l to zero.
 * - l is the requested private-value length in bits, not the private value
 *   itself and not the modulus length.
 * - l == 0 means the private-value length was not specified.
 * - A later cryptographic provider may reject a stored parameter set.
 *
 * ORACLE-PENDING:
 * - Every constructor's exact p/g diagnostic requires scanner validation.
 * - The literal 1^2048 is retained; no guessed bitLength interpretation is
 *   substituted for the pinned rule.
 * - An ORACLE-PENDING annotation is NOT an expected finding and is NOT
 *   a claim that the line has NO ISSUE.
 * - No InvalidValue label is invented for BigInteger comparison failures.
 * - No l-specific finding is invented where the rule has no l constraint.
 * - Construction alone must not be assumed to establish a usable analyzer
 *   predicate independently of the unresolved p/g checks.
 *
 * CC consumer expectations:
 * - DH/DiffieHellman KeyPairGenerator parameter initialization requires
 *   preparedDH on the specification argument.
 * - Missing preparedDH maps to GENERAL/ImproperGenerated under the
 *   repository's predicate-name classification.
 * - External specifications in fixtures 22 and 27-30 are non-null and
 *   runtime-valid for the selected provider, but deliberately lack
 *   analyzer-proven preparedDH.
 * - Numbered methods are independent fixture entry points. No caller or
 *   library summary supplies preparedDH for those external arguments.
 * - External SecureRandom arguments are non-null and usable.
 * - Helpers are analyzed in their callers' contexts.
 * - Every generator follows Get, Init, Gen exactly once.
 *
 * RFC 3526 group-14 values are public domain parameters, not secret keys.
 * Their use here is an API fixture, not a production-policy recommendation.
 *
 * "NO ISSUE", if used when validating these fixtures, means no relevant
 * finding under the inspected rules, not a general security guarantee.
 *
 * Compilation, execution, and scanner validation were not performed.
 */
public class DHParameterSpecTests {

    // =========================================================================
    // SECTION 1: BASE CASES
    // =========================================================================

    /**
     * 01. Two-argument constructor with standardized group-14 parameters.
     * JCA stores p and g and sets getL() to zero.
     */
    public DHParameterSpec test01TwoArgumentConstructor() {
        return new DHParameterSpec(group14Prime(), BigInteger.TWO); // ORACLE-PENDING: p/g.
    }

    /**
     * 02. Three-argument constructor with an explicit 256-bit private length.
     * JCA stores the supplied length; the pinned rule does not constrain it.
     */
    public DHParameterSpec test02ExplicitPrivateLength() {
        return new DHParameterSpec(group14Prime(), BigInteger.TWO, 256); // ORACLE-PENDING: p/g.
    }

    /**
     * 03. Explicit zero private length.
     * Like the two-argument constructor, this represents an unspecified length.
     */
    public DHParameterSpec test03ExplicitZeroPrivateLength() {
        return new DHParameterSpec(group14Prime(), BigInteger.TWO, 0); // ORACLE-PENDING: p/g.
    }

    /**
     * 04. Construct and discard the holder.
     * ORDER Con is complete; no additional use or cleanup is required.
     * This says nothing about the unresolved value constraints.
     */
    public void test04ConstructWithoutFurtherUse() {
        new DHParameterSpec(group14Prime(), BigInteger.TWO); // ORACLE-PENDING: p/g.
    }

    /**
     * 05. Getters expose the stored components.
     * p and g are returned as their original references; l is returned unchanged.
     */
    public boolean test05GetterReferenceSemantics() {
        BigInteger p = group14Prime();
        BigInteger g = BigInteger.TWO;
        int l = 256;

        DHParameterSpec specification = new DHParameterSpec(p, g, l); // ORACLE-PENDING: p/g.

        return specification.getP() == p
                && specification.getG() == g
                && specification.getL() == l
                && specification.getP() == specification.getP()
                && specification.getG() == specification.getG();
    }

    // =========================================================================
    // SECTION 2: EDGE CASES AND COVERAGE GAPS
    // =========================================================================

    /**
     * 06. Null modulus is stored, not rejected by the constructor.
     * Do not invent a constructor NullPointerException finding.
     */
    public boolean test06NullModulusIsStored() {
        DHParameterSpec specification = new DHParameterSpec(null, BigInteger.TWO); // ORACLE-PENDING: p/g.

        return specification.getP() == null
                && specification.getG() == BigInteger.TWO
                && specification.getL() == 0;
    }

    /**
     * 07. Null generator is stored by the three-argument constructor.
     * Reading getG() returns null; it does not dereference the generator.
     */
    public boolean test07NullGeneratorIsStored() {
        DHParameterSpec specification = new DHParameterSpec(group14Prime(), null, 256); // ORACLE-PENDING: p/g.

        return specification.getG() == null
                && specification.getL() == 256;
    }

    /** 08. Both BigInteger components may be null and are returned unchanged. */
    public boolean test08BothComponentsNull() {
        DHParameterSpec specification = new DHParameterSpec(null, null, 0); // ORACLE-PENDING: p/g.

        return specification.getP() == null
                && specification.getG() == null
                && specification.getL() == 0;
    }

    /**
     * 09. Zero and negative modulus alternatives.
     * Both are unsuitable DH moduli, but this holder accepts both values.
     */
    public DHParameterSpec test09NonpositiveModulus(boolean negative) {
        BigInteger p = negative ? BigInteger.valueOf(-23) : BigInteger.ZERO;

        return new DHParameterSpec(p, BigInteger.TWO); // ORACLE-PENDING: p/g.
    }

    /**
     * 10. Modulus one is stored.
     * Positivity alone would not establish a valid DH prime domain.
     */
    public DHParameterSpec test10ModulusOne() {
        return new DHParameterSpec(BigInteger.ONE, BigInteger.TWO); // ORACLE-PENDING: p/g.
    }

    /**
     * 11. Tiny toy domain: p = 23, g = 5.
     * This is far too small for production cryptography.
     * No scanner finding is guessed from its size.
     */
    public DHParameterSpec test11TinyToyDomain() {
        return new DHParameterSpec(BigInteger.valueOf(23), BigInteger.valueOf(5)); // ORACLE-PENDING: p/g.
    }

    /**
     * 12. Composite modulus p = 15.
     * Neither the holder nor the pinned rule performs a primality test.
     * Other value constraints remain separately unresolved.
     */
    public DHParameterSpec test12CompositeModulus() {
        return new DHParameterSpec(BigInteger.valueOf(15), BigInteger.TWO); // ORACLE-PENDING: p/g.
    }

    /** 13. Generator zero is accepted by the holder but is unsuitable for DH. */
    public DHParameterSpec test13GeneratorZero() {
        return new DHParameterSpec(group14Prime(), BigInteger.ZERO); // ORACLE-PENDING: p/g.
    }

    /**
     * 14. Generator one is stored.
     * It produces only the identity under exponentiation and is unsuitable.
     */
    public DHParameterSpec test14GeneratorOne() {
        return new DHParameterSpec(group14Prime(), BigInteger.ONE); // ORACLE-PENDING: p/g.
    }

    /** 15. A negative generator is stored without constructor rejection. */
    public DHParameterSpec test15NegativeGenerator() {
        return new DHParameterSpec(group14Prime(), BigInteger.valueOf(-2)); // ORACLE-PENDING: p/g.
    }

    /**
     * 16. Generator range alternatives for the standardized prime:
     * - variant 0: g = p - 1, which has order two.
     * - variant 1: g = p, congruent to zero modulo p.
     * - variant 2: g = p + 1, congruent to one modulo p.
     *
     * All three values are stored unchanged. The pinned rule does not express
     * a relation between g and p.
     */
    public DHParameterSpec test16GeneratorRangeEdges(int variant) {
        BigInteger p = group14Prime();
        BigInteger g;

        switch (variant) {
            case 0:
                g = p.subtract(BigInteger.ONE);
                break;
            case 1:
                g = p;
                break;
            case 2:
                g = p.add(BigInteger.ONE);
                break;
            default:
                throw new IllegalArgumentException("variant must be 0, 1, or 2");
        }

        return new DHParameterSpec(p, g); // ORACLE-PENDING: p/g.
    }

    /**
     * 17. Exercise 2047-, 2048-, and 2049-bit positive modulus inputs.
     *
     * These synthetic numbers are not asserted to be prime or valid domains.
     * These are bit-length edge inputs, NOT asserted boundaries of the
     * literal CrySL expression 1^2048.
     */
    public DHParameterSpec test17ModulusBitLengthEdges(int bits) {
        if (bits < 2047 || bits > 2049) {
            throw new IllegalArgumentException("bits must be 2047, 2048, or 2049");
        }

        BigInteger p = BigInteger.ONE.shiftLeft(bits - 1).add(BigInteger.ONE);

        return new DHParameterSpec(p, BigInteger.TWO); // ORACLE-PENDING: p/g.
    }

    /**
     * 18. Negative private-length alternatives: -1 and Integer.MIN_VALUE.
     * Both are stored; the rule contains no l-specific constraint.
     * A later provider's handling is not a constructor or CrySL finding.
     */
    public DHParameterSpec test18NegativePrivateLength(boolean minimum) {
        int l = minimum ? Integer.MIN_VALUE : -1;

        return new DHParameterSpec(group14Prime(), BigInteger.TWO, l); // ORACLE-PENDING: p/g; no l constraint.
    }

    /**
     * 19. Request a one-bit private-value length.
     * The holder stores it. Its acceptance is not a security guarantee,
     * and the pinned rule has no minimum private-length requirement.
     */
    public DHParameterSpec test19OneBitPrivateLength() {
        return new DHParameterSpec(group14Prime(), BigInteger.TWO, 1); // ORACLE-PENDING: p/g; no l constraint.
    }

    /**
     * 20. Private length greater than the modulus bit length, or MAX_VALUE.
     * Only the integer is stored; constructing this holder does not allocate
     * an exponent of that size.
     */
    public DHParameterSpec test20ExcessivePrivateLength(boolean maximum) {
        BigInteger p = group14Prime();
        int l = maximum ? Integer.MAX_VALUE : p.bitLength() + 1;

        return new DHParameterSpec(p, BigInteger.TWO, l); // ORACLE-PENDING: p/g; no l constraint.
    }

    // =========================================================================
    // SECTION 3: COMPLEX DATAFLOW AND CONSUMER CASES
    // =========================================================================

    /**
     * 21. Widen through AlgorithmParameterSpec and Object, then cast back.
     * These aliases identify the same holder; no new construction occurs.
     */
    public boolean test21InterfaceAndObjectAliases() {
        DHParameterSpec original = new DHParameterSpec(group14Prime(), BigInteger.TWO, 256); // ORACLE-PENDING: p/g.

        AlgorithmParameterSpec genericAlias = original;
        Object opaqueAlias = genericAlias;
        DHParameterSpec recovered = (DHParameterSpec) opaqueAlias;

        return recovered == original
                && recovered.getL() == 256;
    }

    /**
     * 22. Reconstruct a holder from external components.
     *
     * The source itself has no required predicate in the DHParameterSpec rule.
     * However, the new holder still has p/g constraints: copying must not be
     * treated as automatically bypassing those checks.
     */
    public DHParameterSpec test22CopyExternalComponents(
            DHParameterSpec externalSpecification) {
        return new DHParameterSpec(
                externalSpecification.getP(),
                externalSpecification.getG(),
                externalSpecification.getL()); // ORACLE-PENDING: p/g.
    }

    /**
     * 23. Interprocedural constructor arguments and returned holder.
     * The actual constructor oracle is marked inside assembleParameters().
     */
    public DHParameterSpec test23ConstructionInHelper() {
        return assembleParameters(group14Prime(), BigInteger.TWO, 256);
    }

    /**
     * 24. Construct a holder, store it in a field, and consume it in a helper.
     *
     * This exercises constructor-to-consumer predicate flow. Whether
     * preparedDH is available depends on the unresolved p/g evaluation.
     * No unconditional success or missing-predicate label is invented.
     */
    public KeyPair test24FieldAndConsumerHelper()
            throws GeneralSecurityException {
        SpecificationHolder holder = new SpecificationHolder();
        holder.specification = new DHParameterSpec(group14Prime(), BigInteger.TWO, 256); // ORACLE-PENDING: p/g.

        return generateUsingStoredParameters(holder);
    }

    /**
     * 25. A branch selects a conventional base or the degenerate identity.
     * Both branches construct a holder successfully.
     * The exact branch-sensitive p/g diagnostics remain pending.
     */
    public DHParameterSpec test25ConditionalGenerator(boolean degenerate) {
        BigInteger g = degenerate ? BigInteger.ONE : BigInteger.TWO;

        return new DHParameterSpec(group14Prime(), g, 256); // ORACLE-PENDING: p/g.
    }

    /**
     * 26. Construct independent holders in a possibly empty loop.
     * A zero count creates no DHParameterSpec lifecycle obligation.
     * Each executed constructor completes its own ORDER Con lifecycle.
     */
    public DHParameterSpec[] test26LoopConstruction(int count) {
        if (count < 0) {
            throw new IllegalArgumentException("count must be nonnegative");
        }

        DHParameterSpec[] specifications = new DHParameterSpec[count];

        for (int i = 0; i < count; i++) {
            specifications[i] = new DHParameterSpec(group14Prime(), BigInteger.TWO, 256); // ORACLE-PENDING: p/g.
        }

        return specifications;
    }

    /**
     * 27. Branch between two independently unproven external specifications.
     * Both alternatives lack preparedDH under the stated entry-point
     * assumptions. Widening their type does not create that predicate.
     */
    public KeyPair test27BranchBetweenUnprovenParameters(
            DHParameterSpec first,
            DHParameterSpec second,
            boolean useFirst)
            throws GeneralSecurityException {
        AlgorithmParameterSpec selected = useFirst ? first : second;
        KeyPairGenerator generator = KeyPairGenerator.getInstance("DH");

        generator.initialize(selected); // CC: GENERAL/ImproperGenerated
        return generator.generateKeyPair();
    }

    /**
     * 28. Direct DH consumer with an unproven external specification.
     * Missing analyzer provenance does not prove the domain is insecure.
     * The expected finding belongs to initialize(), not the parameter
     * declaration or any getter.
     */
    public KeyPair test28UnprovenExternalParameters(
            DHParameterSpec externalSpecification)
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("DH");

        generator.initialize(externalSpecification); // CC: GENERAL/ImproperGenerated
        return generator.generateKeyPair();
    }

    /**
     * 29. DiffieHellman algorithm name, explicit random argument, and
     * genKeyPair() alias.
     *
     * All are modeled by the pinned KeyPairGenerator rule.
     * Supplying randomness does not supply preparedDH for the specification.
     */
    public KeyPair test29UnprovenParametersWithExplicitRandom(
            DHParameterSpec externalSpecification,
            SecureRandom random)
            throws GeneralSecurityException {
        KeyPairGenerator generator =
                KeyPairGenerator.getInstance("DiffieHellman");

        generator.initialize(externalSpecification, random); // CC: GENERAL/ImproperGenerated
        return generator.genKeyPair();
    }

    /**
     * 30. Pass an unproven specification to a consumer helper.
     * The CC annotation is on the actual initialize() inside that helper,
     * not on this ordinary Java helper invocation.
     */
    public KeyPair test30UnprovenParametersConsumedInHelper(
            DHParameterSpec externalSpecification)
            throws GeneralSecurityException {
        return generateUsingUnprovenParameters(externalSpecification);
    }

    // =========================================================================
    // HELPERS: NOT ADDITIONAL NUMBERED FIXTURES
    // =========================================================================

    /** Constructor location for fixture 23. */
    private static DHParameterSpec assembleParameters(
            BigInteger p,
            BigInteger g,
            int l) {
        return new DHParameterSpec(p, g, l); // ORACLE-PENDING: p/g.
    }

    /** Constructed-parameter consumer location for fixture 24. */
    private static KeyPair generateUsingStoredParameters(
            SpecificationHolder holder)
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("DH");

        generator.initialize(holder.specification); // ORACLE-PENDING: preparedDH depends on p/g evaluation.
        return generator.generateKeyPair();
    }

    /** Actual primary expected finding location for fixture 30. */
    private static KeyPair generateUsingUnprovenParameters(
            DHParameterSpec unprovenSpecification)
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("DH");

        generator.initialize(unprovenSpecification); // CC: GENERAL/ImproperGenerated
        return generator.generateKeyPair();
    }

    /**
     * Public 2048-bit prime modulus from RFC 3526, group 14.
     * This constant is a domain parameter, not secret key material.
     */
    private static BigInteger group14Prime() {
        return new BigInteger(
                "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
                        + "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
                        + "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
                        + "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
                        + "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
                        + "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
                        + "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
                        + "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
                        + "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
                        + "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
                        + "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
                16);
    }

    private static final class SpecificationHolder {
        private DHParameterSpec specification;
    }
}