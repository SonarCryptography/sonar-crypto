package com.example.crypto;

import java.security.AlgorithmParameterGenerator;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.DSAGenParameterSpec;

/**
 * 40 static-analysis fixtures for java.security.spec.DSAGenParameterSpec.
 *
 * These are scanner fixtures, not a JUnit suite. Some calls intentionally
 * throw at runtime. Do not use the intentionally invalid cases in production.
 *
 * Expectations target Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Inspected rule:
 * https://github.com/CROSSINGTUD/Crypto-API-Rules/blob/c946670c5d7bff23d8c5bdd9706bf14a29283646/JavaCryptographicArchitecture/src/DSAGenParameterSpec.crysl
 *
 * The pinned rule models both constructors and specifies:
 * - ORDER: Con, where Con is either constructor.
 * - primePLen in {3072}.
 * - subPrimeQLen in {256}.
 * - primePLen in {3072} implies subPrimeQLen in {256}.
 * - ENSURES: preparedDSA[this].
 * - No REQUIRES predicate and no constraint on seedLen.
 *
 * The implication repeats an independently enforced Q constraint. It does
 * not make that constraint conditional on P being 3072.
 *
 * JCA permits these (P length, Q length) pairs under the specification:
 * (1024, 160), (2048, 224), (2048, 256), and (3072, 256).
 * The two-argument constructor defaults seedLen to Q length. The
 * three-argument constructor requires seedLen to be at least Q length.
 * Thus, legal JCA construction and compliance with this rule differ.
 *
 * Getters are not modeled events. Successful construction completes the
 * modeled lifecycle; no getter, initialization, or finalization is required.
 * This immutable object describes desired lengths, not generated P/Q/G values.
 * A longer seed does not change the separately constrained P or Q length.
 *
 * Related AlgorithmParameterGenerator and KeyPairGenerator rules were also
 * inspected for fixtures 39 and 40. The former does not require preparedDSA
 * on its specification argument. The latter does, but does not distinguish
 * DSAGenParameterSpec from DSAParameterSpec through that shared predicate.
 *
 * "NO ISSUE" means no relevant CrySL finding is expected, not a current
 * deployment recommendation or a guarantee about every provider.
 *
 * Inline CC annotations are inferred source-level expectations, following
 * the notation used in the preceding fixtures. Multiple CC labels on a line
 * identify multiple violated inputs, not a promised diagnostic count.
 * Conditional findings apply to the violating path. A scanner may instead
 * report imprecise extraction when it cannot resolve the argument values.
 *
 * Runtime-invalid constructors may never produce a normal-flow object;
 * whether they receive constraint diagnostics depends on exception modeling.
 * Helpers, fields, arrays, and branch correlation require adequate analyzer
 * precision. Additional findings and predicate propagation need validation.
 *
 * Requires JDK 8 or later. Fixture 40 documents standard OpenJDK 17 SUN
 * provider behavior. Fixture 39 may perform expensive parameter generation.
 * External specification arguments are assumed non-null.
 * Compilation, execution, and scanner validation were not performed.
 */
public class DSAGenParameterSpecTests {

    // =========================================================================
    // SECTION 1: APPROVED CONSTRUCTORS AND GETTERS
    // =========================================================================

    /** 01. Approved two-argument constructor - NO ISSUE. */
    public DSAGenParameterSpec test01ApprovedTwoArgumentConstructor() {
        return new DSAGenParameterSpec(3072, 256);
    }

    /** 02. Explicit seed equal to Q length - NO ISSUE. */
    public DSAGenParameterSpec test02ApprovedThreeArgumentMinimumSeed() {
        return new DSAGenParameterSpec(3072, 256, 256);
    }

    /** 03. Seed longer than Q length - NO ISSUE. */
    public DSAGenParameterSpec test03Approved384BitSeed() {
        return new DSAGenParameterSpec(3072, 256, 384);
    }

    /** 04. A 512-bit seed with the approved P/Q pair - NO ISSUE. */
    public DSAGenParameterSpec test04Approved512BitSeed() {
        return new DSAGenParameterSpec(3072, 256, 512);
    }

    /** 05. Read P length from an approved specification - NO ISSUE. */
    public int test05ReadPrimePLength() {
        DSAGenParameterSpec specification = new DSAGenParameterSpec(3072, 256);
        return specification.getPrimePLength();
    }

    /** 06. Read Q length from an approved specification - NO ISSUE. */
    public int test06ReadSubprimeQLength() {
        DSAGenParameterSpec specification = new DSAGenParameterSpec(3072, 256);
        return specification.getSubprimeQLength();
    }

    /** 07. The two-argument constructor defaults seed length to 256 - NO ISSUE. */
    public int test07ReadDefaultSeedLength() {
        DSAGenParameterSpec specification = new DSAGenParameterSpec(3072, 256);
        return specification.getSeedLength();
    }

    /** 08. The three-argument constructor preserves the explicit seed - NO ISSUE. */
    public int test08ReadExplicitSeedLength() {
        DSAGenParameterSpec specification =
                new DSAGenParameterSpec(3072, 256, 512);
        return specification.getSeedLength();
    }

    // =========================================================================
    // SECTION 2: ALIASES, HELPERS, FIELDS, BRANCHES, AND LOOPS
    // =========================================================================

    /** 09. A local alias refers to the same immutable specification - NO ISSUE. */
    public boolean test09LocalAlias() {
        DSAGenParameterSpec original = new DSAGenParameterSpec(3072, 256);
        DSAGenParameterSpec alias = original;

        return alias == original
                && alias.getPrimePLength() == 3072
                && original.getSubprimeQLength() == 256;
    }

    /** 10. Widen to AlgorithmParameterSpec and cast back - NO ISSUE. */
    public int test10AlgorithmParameterSpecAlias() {
        DSAGenParameterSpec specification = new DSAGenParameterSpec(3072, 256);
        AlgorithmParameterSpec alias = specification;

        return ((DSAGenParameterSpec) alias).getPrimePLength();
    }

    /** 11. Approved construction in a factory helper - NO ISSUE. */
    public DSAGenParameterSpec test11SpecificationReturnedByHelper() {
        return createApprovedSpecification();
    }

    /** 12. Pass an approved specification to a getter helper - NO ISSUE. */
    public int[] test12MetadataReadInHelper() {
        DSAGenParameterSpec specification = new DSAGenParameterSpec(3072, 256);
        return readSpecificationLengths(specification);
    }

    /** 13. Store an approved specification in a local holder field - NO ISSUE. */
    public int[] test13SpecificationStoredInField() {
        SpecificationHolder holder = new SpecificationHolder();
        holder.specification = new DSAGenParameterSpec(3072, 256, 384);

        return readSpecificationLengths(holder.specification);
    }

    /** 14. Both branches use approved constructors - NO ISSUE. */
    public DSAGenParameterSpec test14BothConstructorBranchesApproved(
            boolean explicitSeed) {
        DSAGenParameterSpec specification;

        if (explicitSeed) {
            specification = new DSAGenParameterSpec(3072, 256, 512);
        } else {
            specification = new DSAGenParameterSpec(3072, 256);
        }

        return specification;
    }

    /** 15. Both seed-length alternatives are runtime-valid - NO ISSUE. */
    public DSAGenParameterSpec test15ConditionalApprovedSeedLength(
            boolean useLongSeed) {
        int seedLength = useLongSeed ? 512 : 256;
        return new DSAGenParameterSpec(3072, 256, seedLength);
    }

    /**
     * 16. Construct separate approved objects in a possibly empty loop - NO ISSUE.
     * Zero iterations create no object requiring a lifecycle. Each successful
     * constructor completes the lifecycle of its own object.
     */
    public DSAGenParameterSpec[] test16OptionalConstructionLoop(int count) {
        if (count < 0) {
            throw new IllegalArgumentException("count must not be negative");
        }

        DSAGenParameterSpec[] specifications = new DSAGenParameterSpec[count];
        for (int i = 0; i < count; i++) {
            specifications[i] = new DSAGenParameterSpec(3072, 256, 256);
        }

        return specifications;
    }

    /** 17. Array selection among approved specifications - NO ISSUE. */
    public int test17ArrayOfApprovedSpecifications(int index) {
        if (index < 0 || index > 2) {
            throw new IllegalArgumentException("index must be between 0 and 2");
        }

        DSAGenParameterSpec[] specifications = {
                new DSAGenParameterSpec(3072, 256),
                new DSAGenParameterSpec(3072, 256, 384),
                new DSAGenParameterSpec(3072, 256, 512)
        };

        return specifications[index].getSeedLength();
    }

    /**
     * 18. Construct and discard an approved specification - NO ISSUE.
     * No subsequent getter or consumer is required by ORDER Con.
     */
    public void test18ConstructorWithoutFurtherEvents() {
        new DSAGenParameterSpec(3072, 256);
    }

    // =========================================================================
    // SECTION 3: LEGAL JCA PAIRS EXCLUDED BY THE PINNED POLICY
    // =========================================================================

    /**
     * 19. The legacy 1024/160 pair is accepted by this JCA specification class.
     * Both modeled lengths violate the pinned rule.
     */
    public DSAGenParameterSpec test19Legacy1024And160TwoArgument() {
        return new DSAGenParameterSpec(1024, 160); // CC: KEY_MATERIAL/InvalidValue "1024"; CC: KEY_MATERIAL/InvalidValue "160"
    }

    /** 20. Legal JCA 2048/224 pair; both lengths violate the pinned rule. */
    public DSAGenParameterSpec test20Legacy2048And224TwoArgument() {
        return new DSAGenParameterSpec(2048, 224); // CC: KEY_MATERIAL/InvalidValue "2048"; CC: KEY_MATERIAL/InvalidValue "224"
    }

    /** 21. Legal JCA 2048/256 pair; only P violates the pinned rule. */
    public DSAGenParameterSpec test21Legacy2048And256TwoArgument() {
        return new DSAGenParameterSpec(2048, 256); // CC: KEY_MATERIAL/InvalidValue "2048"
    }

    /** 22. Legal JCA 1024/160/160 triple; P and Q still violate the rule. */
    public DSAGenParameterSpec test22Legacy1024And160ThreeArgument() {
        return new DSAGenParameterSpec(1024, 160, 160); // CC: KEY_MATERIAL/InvalidValue "1024"; CC: KEY_MATERIAL/InvalidValue "160"
    }

    /**
     * 23. A 256-bit seed does not repair the excluded 2048/224 pair.
     * seedLen and subprimeQLen are distinct constructor arguments.
     */
    public DSAGenParameterSpec test23Legacy2048And224With256BitSeed() {
        return new DSAGenParameterSpec(2048, 224, 256); // CC: KEY_MATERIAL/InvalidValue "2048"; CC: KEY_MATERIAL/InvalidValue "224"
    }

    /** 24. A longer seed does not repair the excluded 2048-bit P length. */
    public DSAGenParameterSpec test24Legacy2048And256With512BitSeed() {
        return new DSAGenParameterSpec(2048, 256, 512); // CC: KEY_MATERIAL/InvalidValue "2048"
    }

    // =========================================================================
    // SECTION 4: POLICY FINDINGS THROUGH DATA AND CONTROL FLOW
    // =========================================================================

    /**
     * 25. Both P alternatives are JCA-valid with Q=256.
     * The finding applies when the 2048-bit alternative is selected.
     */
    public DSAGenParameterSpec test25ConditionalPrimeLength(boolean use2048) {
        int primePLength = use2048 ? 2048 : 3072;
        return new DSAGenParameterSpec(primePLength, 256); // CC: KEY_MATERIAL/InvalidValue "2048"
    }

    /**
     * 26. Correlated branches produce either legacy 1024/160 or approved 3072/256.
     * Both real execution paths are JCA-valid. Only the legacy path violates
     * the rule; do not invent mixed pairs from mutually exclusive branches.
     */
    public DSAGenParameterSpec test26CorrelatedLegacyAndApprovedLengths(
            boolean useLegacy) {
        int primePLength;
        int subprimeQLength;

        if (useLegacy) {
            primePLength = 1024;
            subprimeQLength = 160;
        } else {
            primePLength = 3072;
            subprimeQLength = 256;
        }

        return new DSAGenParameterSpec(primePLength, subprimeQLength); // CC: KEY_MATERIAL/InvalidValue "1024"; CC: KEY_MATERIAL/InvalidValue "160"
    }

    /**
     * 27. Replace an approved reference with a policy-excluded new object.
     * The diagnostic belongs to the replacement constructor, not the return.
     */
    public DSAGenParameterSpec test27ConditionalReplacementWithExcludedSpecification(
            boolean replace) {
        DSAGenParameterSpec specification = new DSAGenParameterSpec(3072, 256);

        if (replace) {
            specification = new DSAGenParameterSpec(2048, 256); // CC: KEY_MATERIAL/InvalidValue "2048"
        }

        return specification;
    }

    /**
     * 28. The excluded P length is introduced inside a helper.
     * Its CC annotation is on the actual constructor in that helper.
     */
    public DSAGenParameterSpec test28ExcludedSpecificationCreatedInHelper() {
        return createPolicyExcludedSpecification();
    }

    /**
     * 29. Field storage does not repair a constructor constraint violation.
     * Reading metadata is not itself an additional modeled violation.
     */
    public int test29ExcludedSpecificationStoredInField() {
        SpecificationHolder holder = new SpecificationHolder();
        holder.specification = new DSAGenParameterSpec(2048, 256); // CC: KEY_MATERIAL/InvalidValue "2048"

        return holder.specification.getPrimePLength();
    }

    // =========================================================================
    // SECTION 5: RUNTIME-INVALID INPUTS AND MISSING SEED CONSTRAINTS
    // =========================================================================

    /**
     * 30. P=4096 is unsupported by this specification class, even with Q=256.
     * JCA throws IllegalArgumentException; P also violates the CrySL constraint.
     */
    public DSAGenParameterSpec test30Unsupported4096BitPrime() {
        return new DSAGenParameterSpec(4096, 256); // CC: KEY_MATERIAL/InvalidValue "4096"
    }

    /**
     * 31. P=3072 requires Q=256 under JCA; Q=224 is rejected at runtime.
     * The Q value also violates the pinned rule.
     */
    public DSAGenParameterSpec test31Unsupported3072And224Combination() {
        return new DSAGenParameterSpec(3072, 224); // CC: KEY_MATERIAL/InvalidValue "224"
    }

    /** 32. Q=160 with P=3072 is runtime-invalid and policy-invalid. */
    public DSAGenParameterSpec test32Unsupported3072And160Combination() {
        return new DSAGenParameterSpec(3072, 160); // CC: KEY_MATERIAL/InvalidValue "160"
    }

    /** 33. Zero P length is runtime-invalid and policy-invalid. */
    public DSAGenParameterSpec test33ZeroPrimeLength() {
        return new DSAGenParameterSpec(0, 256); // CC: KEY_MATERIAL/InvalidValue "0"
    }

    /** 34. Zero Q length is runtime-invalid and policy-invalid. */
    public DSAGenParameterSpec test34ZeroSubprimeLength() {
        return new DSAGenParameterSpec(3072, 0); // CC: KEY_MATERIAL/InvalidValue "0"
    }

    /**
     * 35. Seed length one bit below Q length - RUNTIME REJECTION / CRYSL GAP.
     * P and Q satisfy the rule. JCA rejects seedLen=255, but the pinned rule
     * has no seedLen constraint from which to derive a seed diagnostic.
     */
    public DSAGenParameterSpec test35SeedOneBitBelowMinimum() {
        return new DSAGenParameterSpec(3072, 256, 255); // RUNTIME ERROR: seedLen < Q length; no CrySL seed constraint exists.
    }

    /**
     * 36. A negative seed is rejected; exercise the exception handler.
     * No seed constraint finding is expected under the pinned rule.
     */
    public boolean test36NegativeSeedLengthCaught() {
        try {
            new DSAGenParameterSpec(3072, 256, -1); // RUNTIME ERROR: negative seedLen; no CrySL seed constraint exists.
            return false;
        } catch (IllegalArgumentException expected) {
            return true;
        }
    }

    // =========================================================================
    // SECTION 6: COVERAGE GAPS AND RELATED CONSUMERS
    // =========================================================================

    /**
     * 37. Extremely large seed request - NO CONSTRUCTOR FINDING EXPECTED.
     * The JCA constructor checks the lower bound, not a practical upper bound.
     * The pinned rule does not constrain seedLen at all. This fixture only
     * stores and reads the length; it does not allocate seed-sized material
     * or generate parameters. Consumers may incur substantial resource costs.
     */
    public int test37EnormousSeedLengthNoUpperBound() {
        DSAGenParameterSpec specification =
                new DSAGenParameterSpec(3072, 256, Integer.MAX_VALUE);
        return specification.getSeedLength();
    }

    /**
     * 38. Read metadata from an external specification - NO ISSUE EXPECTED.
     * Getters are unmodeled and this rule has no REQUIRES predicate. This
     * method does not prove that the external object's lengths satisfy the
     * pinned policy; there is no local constructor to validate here.
     */
    public int[] test38ExternalSpecificationMetadataOnly(
            DSAGenParameterSpec externalSpecification) {
        return new int[] {
                externalSpecification.getPrimePLength(),
                externalSpecification.getSubprimeQLength(),
                externalSpecification.getSeedLength()
        };
    }

    /**
     * 39. Supply an approved specification to its intended parameter generator.
     * No DSAGenParameterSpec constraint finding is expected. The generator's
     * nominal sequence is Get, Init, GenParam, matching its pinned ORDER.
     * Its rule does not require preparedDSA on the specification argument.
     * Parameter generation can be expensive; it was not executed.
     */
    public AlgorithmParameters test39DsaParameterGeneration()
            throws GeneralSecurityException {
        DSAGenParameterSpec specification =
                new DSAGenParameterSpec(3072, 256, 256);
        AlgorithmParameterGenerator generator =
                AlgorithmParameterGenerator.getInstance("DSA");

        generator.init(specification);
        return generator.generateParameters();
    }

    /**
     * 40. Pass a generation specification directly to a DSA key-pair generator.
     * API MISUSE / CRYSL COVERAGE GAP, not a working key-generation recipe.
     *
     * The standard OpenJDK 17 SUN DSA KeyPairGenerator requires an actual
     * DSAParameterSpec containing P/Q/G. It rejects DSAGenParameterSpec with
     * InvalidAlgorithmParameterException during initialize(). The following
     * generateKeyPair() is therefore not reached with that provider.
     *
     * The pinned rules nevertheless attach preparedDSA to this approved
     * DSAGenParameterSpec and require that same predicate for DSA generator
     * initialization. They do not express the necessary concrete spec type.
     * No constraint or missing-preparedDSA finding is expected for this type
     * mismatch on the nominal Get, Init, Gen path. Exception-path lifecycle
     * diagnostics remain analyzer-dependent.
     */
    public KeyPair test40GenerationSpecificationMisusedForKeyPairGeneration()
            throws GeneralSecurityException {
        DSAGenParameterSpec specification = new DSAGenParameterSpec(3072, 256);
        KeyPairGenerator generator = KeyPairGenerator.getInstance("DSA");

        generator.initialize(specification); // API MISUSE: SUN requires DSAParameterSpec, despite the shared preparedDSA predicate.
        return generator.generateKeyPair();
    }

    // =========================================================================
    // HELPERS: NOT ADDITIONAL NUMBERED FIXTURES
    // =========================================================================

    private static DSAGenParameterSpec createApprovedSpecification() {
        return new DSAGenParameterSpec(3072, 256, 256);
    }

    private static int[] readSpecificationLengths(DSAGenParameterSpec specification) {
        return new int[] {
                specification.getPrimePLength(),
                specification.getSubprimeQLength(),
                specification.getSeedLength()
        };
    }

    /** Called only by fixture 28; the violation is at this JCA constructor. */
    private static DSAGenParameterSpec createPolicyExcludedSpecification() {
        return new DSAGenParameterSpec(2048, 256); // CC: KEY_MATERIAL/InvalidValue "2048"
    }

    private static final class SpecificationHolder {
        private DSAGenParameterSpec specification;
    }
}