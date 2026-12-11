package com.example.crypto;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.DSAKey;
import java.security.interfaces.DSAParams;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.DSAParameterSpec;
import java.util.ArrayList;
import java.util.List;

/**
 * 40 static-analysis fixtures for java.security.spec.DSAParameterSpec.
 *
 * These are scanner fixtures, not a runnable JUnit suite.
 * DO NOT use the intentionally invalid or synthetic parameters in production.
 *
 * Rule reference:
 * https://github.com/SonarCryptography/Crypto-API-Rules
 * Revision: c946670c5d7bff23d8c5bdd9706bf14a29283646
 * Files:
 * - JavaCryptographicArchitecture/src/DSAParameterSpec.crysl
 * - JavaCryptographicArchitecture/src/KeyPairGenerator.crysl
 *
 * The pinned DSAParameterSpec rule:
 * - Models the constructor only.
 * - Writes its constraints literally as p >= 1^2048 and g >= 1^2048.
 * - Establishes preparedDSA[this] following compliant construction.
 * - Has no constraint on q and no input-provenance requirements.
 * - Does not model primality, subgroup relationships, or g < p.
 * - Does not require getters, initialization, finalization, or cleanup.
 *
 * Most fixtures use deterministic, large SYNTHETIC values to isolate the
 * p/g constraints. These are NOT mathematically valid DSA domain parameters.
 * Generated-parameter fixtures provide a provider-valid runtime baseline,
 * assuming the generated values also satisfy the pinned numeric constraints.
 *
 * "NO ISSUE" means no intended pinned-rule violation, not cryptographic
 * security or provider acceptance. Coverage gaps are identified explicitly.
 *
 * NOT COMPILED OR SCANNED. Verify the unusual 1^2048 literal's interpretation,
 * BigInteger expression evaluation, generated-value handling, diagnostic
 * locations/counts, and interprocedural preparedDSA propagation.
 * CC annotations identify intended primary findings; cascades may differ.
 */
public class DSAParameterSpecTests {

    // =========================================================================
    // SECTION 1: CONSTRUCTION, GETTERS AND VALID DATAFLOW
    // =========================================================================

    /** 01. Copy provider-generated 3072-bit DSA parameters - NO ISSUE intended. */
    public DSAParameterSpec test01GeneratedParameters()
            throws GeneralSecurityException {
        return generatedDsa3072Spec();
    }

    /**
     * 02. Constructor-only usage - NO ISSUE.
     * A parameter holder does not require a terminal operation.
     */
    public void test02ConstructorOnly() {
        new DSAParameterSpec(largeP(), sampleQ(), largeG());
    }

    /** 03. Read only p - NO ISSUE. Other getters are optional. */
    public BigInteger test03GetPOnly() {
        DSAParameterSpec spec = syntheticSpec();
        return spec.getP();
    }

    /** 04. Read only q - NO ISSUE. */
    public BigInteger test04GetQOnly() {
        DSAParameterSpec spec = syntheticSpec();
        return spec.getQ();
    }

    /** 05. Read only g - NO ISSUE. */
    public BigInteger test05GetGOnly() {
        DSAParameterSpec spec = syntheticSpec();
        return spec.getG();
    }

    /**
     * 06. Repeated, interleaved getters - NO ISSUE.
     * Getters do not consume parameters or advance a modeled lifecycle.
     */
    public boolean test06RepeatedGetters() {
        DSAParameterSpec spec = syntheticSpec();

        BigInteger g = spec.getG();
        BigInteger q = spec.getQ();
        BigInteger p = spec.getP();

        return p == spec.getP()
                && q == spec.getQ()
                && g == spec.getG()
                && p == spec.getP();
    }

    /** 07. Local and Object aliases refer to the same holder - NO ISSUE. */
    public BigInteger[] test07LocalAndObjectAliases() {
        DSAParameterSpec original = syntheticSpec();
        DSAParameterSpec alias = original;
        Object objectAlias = alias;
        DSAParameterSpec recovered = (DSAParameterSpec) objectAlias;

        return new BigInteger[] {
                alias.getP(),
                recovered.getQ(),
                recovered.getG()
        };
    }

    /** 08. Access through the DSAParams interface - NO ISSUE. */
    public BigInteger[] test08DsaParamsInterface() {
        DSAParams params = syntheticSpec();

        return new BigInteger[] {
                params.getP(),
                params.getQ(),
                params.getG()
        };
    }

    /** 09. AlgorithmParameterSpec upcast and downcast - NO ISSUE. */
    public BigInteger test09AlgorithmParameterSpecAlias() {
        AlgorithmParameterSpec generic = syntheticSpec();
        DSAParameterSpec recovered = (DSAParameterSpec) generic;

        return recovered.getG();
    }

    /** 10. Reconstruct a holder from its getters - NO ISSUE. */
    public DSAParameterSpec test10CopyThroughGetters() {
        DSAParameterSpec original = syntheticSpec();

        return new DSAParameterSpec(
                original.getP(),
                original.getQ(),
                original.getG());
    }

    /** 11. Large p/g values passed to a constructor helper - NO ISSUE. */
    public DSAParameterSpec test11ConstructionInHelper() {
        return assembleLargeParameters(largeP(), sampleQ(), largeG());
    }

    /** 12. Holder stored in a field and read by a helper - NO ISSUE. */
    public BigInteger test12FieldAndHelperDataflow() {
        SpecHolder holder = new SpecHolder();
        holder.spec = syntheticSpec();

        return readStoredG(holder);
    }

    /** 13. Both branches supply large p/g values - NO ISSUE. */
    public DSAParameterSpec test13BothBranchesCompliant(boolean alternate) {
        BigInteger p;
        BigInteger g;

        if (alternate) {
            p = largeP().add(BigInteger.valueOf(2));
            g = largeG().add(BigInteger.valueOf(7));
        } else {
            p = largeP();
            g = largeG();
        }

        return new DSAParameterSpec(p, sampleQ(), g);
    }

    /** 14. Holders pass through a collection and conditional selection - NO ISSUE. */
    public BigInteger test14CollectionDataflow(boolean selectSecond) {
        List<DSAParameterSpec> specs = new ArrayList<>();
        specs.add(syntheticSpec());
        specs.add(new DSAParameterSpec(
                largeP().add(BigInteger.valueOf(2)),
                sampleQ(),
                largeG().add(BigInteger.ONE)));

        DSAParameterSpec selected = specs.get(selectSecond ? 1 : 0);
        return selected.getG();
    }

    /** 15. Repeated getters inside a loop - NO ISSUE. */
    public BigInteger test15GetterLoop(int iterations) {
        DSAParameterSpec spec = syntheticSpec();
        BigInteger checksum = BigInteger.ZERO;

        for (int i = 0; i < iterations; i++) {
            checksum = checksum
                    .add(spec.getP())
                    .add(spec.getQ())
                    .add(spec.getG());
        }

        return checksum;
    }

    /** 16. Construct a batch of holders - NO ISSUE, including an empty batch. */
    public DSAParameterSpec[] test16BatchConstruction(int count) {
        if (count < 0) {
            throw new IllegalArgumentException("count must be nonnegative");
        }

        DSAParameterSpec[] specs = new DSAParameterSpec[count];

        for (int i = 0; i < count; i++) {
            specs[i] = new DSAParameterSpec(largeP(), sampleQ(), largeG());
        }

        return specs;
    }

    /** 17. Early return without getters - NO ISSUE. Construction is sufficient. */
    public DSAParameterSpec test17EarlyReturn(boolean skipInspection) {
        DSAParameterSpec spec = syntheticSpec();

        if (skipInspection) {
            return spec;
        }

        spec.getP();
        spec.getQ();
        spec.getG();
        return spec;
    }

    // =========================================================================
    // SECTION 2: INVALID CONSTRAINED VALUES
    // =========================================================================

    /** 18. p is zero - EXPECTED ISSUE at construction. */
    public DSAParameterSpec test18ZeroP() {
        return new DSAParameterSpec(BigInteger.ZERO, sampleQ(), largeG()); // CC: KEY_MATERIAL/InvalidValue "0"
    }

    /** 19. p is negative - EXPECTED ISSUE at construction. */
    public DSAParameterSpec test19NegativeP() {
        return new DSAParameterSpec(BigInteger.valueOf(-1), sampleQ(), largeG()); // CC: KEY_MATERIAL/InvalidValue "-1"
    }

    /** 20. g is zero - EXPECTED ISSUE at construction. */
    public DSAParameterSpec test20ZeroG() {
        return new DSAParameterSpec(largeP(), sampleQ(), BigInteger.ZERO); // CC: KEY_MATERIAL/InvalidValue "0"
    }

    /** 21. g is negative - EXPECTED ISSUE at construction. */
    public DSAParameterSpec test21NegativeG() {
        return new DSAParameterSpec(largeP(), sampleQ(), BigInteger.valueOf(-1)); // CC: KEY_MATERIAL/InvalidValue "-1"
    }

    /** 22. Both constrained arguments are invalid - EXPECTED ISSUES. */
    public DSAParameterSpec test22BothConstrainedValuesInvalid() {
        return new DSAParameterSpec(BigInteger.ZERO, sampleQ(), BigInteger.valueOf(-1)); // CC: KEY_MATERIAL/InvalidValue "0", KEY_MATERIAL/InvalidValue "-1"
    }

    /** 23. Invalid p reaches the constructor through local aliases - EXPECTED ISSUE. */
    public DSAParameterSpec test23AliasedZeroP() {
        BigInteger source = BigInteger.ZERO;
        BigInteger firstAlias = source;
        BigInteger secondAlias = firstAlias;

        return new DSAParameterSpec(secondAlias, sampleQ(), largeG()); // CC: KEY_MATERIAL/InvalidValue "0"
    }

    /** 24. Invalid g is stored in a field - EXPECTED ISSUE. */
    public DSAParameterSpec test24FieldStoredZeroG() {
        ComponentHolder holder = new ComponentHolder();
        holder.p = largeP();
        holder.q = sampleQ();
        holder.g = BigInteger.ZERO;

        return new DSAParameterSpec(holder.p, holder.q, holder.g); // CC: KEY_MATERIAL/InvalidValue "0"
    }

    /**
     * 25. Invalid construction occurs in a helper - EXPECTED ISSUE.
     * The annotation is on the actual constructor inside that helper.
     */
    public DSAParameterSpec test25InvalidConstructionInHelper() {
        return constructZeroPInHelper(sampleQ(), largeG());
    }

    /**
     * 26. One branch supplies zero p - EXPECTED ISSUE on that path.
     * The other branch supplies a large p.
     */
    public DSAParameterSpec test26ConditionalP(boolean invalidPath) {
        BigInteger p = invalidPath ? BigInteger.ZERO : largeP();

        return new DSAParameterSpec(p, sampleQ(), largeG()); // CC: KEY_MATERIAL/InvalidValue "0"
    }

    /**
     * 27. A large g is overwritten before construction - EXPECTED ISSUE.
     * The earlier assignment must not hide the final invalid value.
     */
    public DSAParameterSpec test27OverwrittenG() {
        BigInteger g = largeG();
        g = BigInteger.ZERO;

        return new DSAParameterSpec(largeP(), sampleQ(), g); // CC: KEY_MATERIAL/InvalidValue "0"
    }

    /**
     * 28. Odd-indexed loop iterations use zero g - EXPECTED ISSUE.
     * A count below two never reaches an invalid iteration.
     */
    public DSAParameterSpec test28MixedLoopPaths(int count) {
        DSAParameterSpec last = null;

        for (int i = 0; i < count; i++) {
            BigInteger g = (i % 2 == 0) ? largeG() : BigInteger.ZERO;

            last = new DSAParameterSpec(largeP(), sampleQ(), g); // CC: KEY_MATERIAL/InvalidValue "0"
        }

        return last;
    }

    /**
     * 29. Early return does not erase an invalid constructor argument -
     * EXPECTED ISSUE, but not an incomplete-operation finding.
     */
    public DSAParameterSpec test29InvalidBeforeEarlyReturn(boolean skipInspection) {
        DSAParameterSpec spec = new DSAParameterSpec(BigInteger.ZERO, sampleQ(), largeG()); // CC: KEY_MATERIAL/InvalidValue "0"

        if (skipInspection) {
            return spec;
        }

        spec.getP();
        return spec;
    }

    /**
     * 30. Arithmetic produces zero p - EXPECTED ISSUE.
     * Exercises BigInteger expression evaluation rather than a direct constant.
     */
    public DSAParameterSpec test30ArithmeticZeroP() {
        BigInteger original = largeP();
        BigInteger p = original.subtract(original);

        return new DSAParameterSpec(p, sampleQ(), largeG()); // CC: KEY_MATERIAL/InvalidValue "0"
    }

    // =========================================================================
    // SECTION 3: UNMODELED q AND MATHEMATICAL DOMAIN VALIDATION
    // =========================================================================

    /**
     * 31. Zero q - NO ISSUE under the pinned rule.
     * SECURITY GAP: q is not constrained; these are invalid DSA parameters.
     */
    public DSAParameterSpec test31ZeroQNotConstrained() {
        return new DSAParameterSpec(largeP(), BigInteger.ZERO, largeG());
    }

    /**
     * 32. Negative q - NO ISSUE under the pinned rule.
     * SECURITY GAP: no positivity constraint exists for q.
     */
    public DSAParameterSpec test32NegativeQNotConstrained() {
        return new DSAParameterSpec(largeP(), BigInteger.valueOf(-1), largeG());
    }

    /**
     * 33. Null q - NO ISSUE under the pinned rule.
     * The holder accepts the component; getQ() returns null without validating it.
     */
    public BigInteger test33NullQNotConstrained() {
        DSAParameterSpec spec = new DSAParameterSpec(largeP(), null, largeG());

        return spec.getQ();
    }

    /**
     * 34. q is larger than p - NO ISSUE under the pinned rule.
     * SECURITY GAP: neither q's size nor its relationship to p is checked.
     */
    public DSAParameterSpec test34OversizedQNotConstrained() {
        BigInteger p = largeP();
        BigInteger q = p.shiftLeft(1);

        return new DSAParameterSpec(p, q, largeG());
    }

    /**
     * 35. Tiny q does not divide p - 1 - NO ISSUE under the pinned rule.
     * Here p - 1 is a power of two, so q = 3 cannot divide it.
     */
    public DSAParameterSpec test35TinyNonDividingQ() {
        BigInteger p = largeP();
        BigInteger q = BigInteger.valueOf(3);

        return new DSAParameterSpec(p, q, largeG());
    }

    /**
     * 36. g equals or exceeds p - NO ISSUE under the pinned rule.
     * SECURITY GAP: the constructor rule has a lower bound but no g < p check.
     */
    public DSAParameterSpec test36GeneratorOutsideDomain(boolean exceedP) {
        BigInteger p = largeP();
        BigInteger g = exceedP ? p.add(BigInteger.ONE) : p;

        return new DSAParameterSpec(p, sampleQ(), g);
    }

    /**
     * 37. Large composite p - NO ISSUE under the pinned rule.
     * SECURITY GAP: a large numeric value is not proof of primality.
     */
    public DSAParameterSpec test37CompositePNotRejected() {
        BigInteger compositeP = BigInteger.ONE.shiftLeft(3071);

        return new DSAParameterSpec(compositeP, sampleQ(), largeG());
    }

    // =========================================================================
    // SECTION 4: preparedDSA PROPAGATION TO KeyPairGenerator
    // =========================================================================

    /**
     * 38. Provider-generated parameters reconstructed into a spec, then used
     * for another generation - NO ISSUE intended.
     * Each generator has exactly one initialization and generation operation.
     */
    public KeyPair test38PreparedSpecUsedByGenerator()
            throws GeneralSecurityException {
        DSAParameterSpec spec = generatedDsa3072Spec();

        KeyPairGenerator generator = KeyPairGenerator.getInstance("DSA");
        generator.initialize(spec);

        return generator.generateKeyPair();
    }

    /**
     * 39. Externally supplied holder has no analyzer-proven preparedDSA -
     * EXPECTED ISSUE on the consuming generator's initialize() call.
     *
     * Assume the argument is non-null and runtime-valid. Missing preparation
     * evidence is not proof that its mathematical parameters are invalid.
     */
    public KeyPair test39UnprovenSpecUsedByGenerator(DSAParameterSpec unprovenSpec)
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("DSA");

        generator.initialize(unprovenSpec); // CC: KEY_MATERIAL/ImproperGenerated
        return generator.generateKeyPair();
    }

    /**
     * 40. Invalid p prevents approved preparedDSA propagation -
     * EXPECTED ISSUE at construction and at the consuming initialization.
     *
     * This is intentionally not a runnable success case: the provider may
     * reject the parameters before generation.
     */
    public KeyPair test40InvalidSpecPropagatesToGenerator()
            throws GeneralSecurityException {
        DSAParameterSpec spec = new DSAParameterSpec(BigInteger.ZERO, sampleQ(), largeG()); // CC: KEY_MATERIAL/InvalidValue "0"

        KeyPairGenerator generator = KeyPairGenerator.getInstance("DSA");
        generator.initialize(spec); // CC: KEY_MATERIAL/ImproperGenerated

        return generator.generateKeyPair();
    }

    // =========================================================================
    // HELPERS: NOT ADDITIONAL NUMBERED FIXTURES
    // =========================================================================

    /**
     * Deterministic 3072-bit SYNTHETIC p.
     * This value is composite; its size isolates the pinned numeric constraint.
     */
    private static BigInteger largeP() {
        return BigInteger.ONE.shiftLeft(3071).add(BigInteger.ONE);
    }

    /** Deterministic 3071-bit SYNTHETIC g, not a verified subgroup generator. */
    private static BigInteger largeG() {
        return BigInteger.ONE.shiftLeft(3070);
    }

    /** Deterministic 256-bit SYNTHETIC q, not a verified prime. */
    private static BigInteger sampleQ() {
        return BigInteger.ONE.shiftLeft(255).add(BigInteger.ONE);
    }

    /** NO ISSUE intended for the inspected numeric constraints only. */
    private static DSAParameterSpec syntheticSpec() {
        return new DSAParameterSpec(largeP(), sampleQ(), largeG());
    }

    /** Called only with large p/g values by fixture 11. */
    private static DSAParameterSpec assembleLargeParameters(
            BigInteger p,
            BigInteger q,
            BigInteger g) {
        return new DSAParameterSpec(p, q, g);
    }

    /** Actual finding location for fixture 25. */
    private static DSAParameterSpec constructZeroPInHelper(
            BigInteger q,
            BigInteger g) {
        return new DSAParameterSpec(BigInteger.ZERO, q, g); // CC: KEY_MATERIAL/InvalidValue "0"
    }

    private static BigInteger readStoredG(SpecHolder holder) {
        return holder.spec.getG();
    }

    /**
     * Obtains provider-valid DSA domain parameters using an allowlisted size.
     * Fresh construction gives DSAParameterSpec its own modeled constructor.
     */
    private static DSAParameterSpec generatedDsa3072Spec()
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("DSA");
        generator.initialize(3072);

        KeyPair pair = generator.generateKeyPair();
        DSAParams params = ((DSAKey) pair.getPublic()).getParams();

        return new DSAParameterSpec(
                params.getP(),
                params.getQ(),
                params.getG());
    }

    private static final class SpecHolder {
        private DSAParameterSpec spec;
    }

    private static final class ComponentHolder {
        private BigInteger p;
        private BigInteger q;
        private BigInteger g;
    }
}