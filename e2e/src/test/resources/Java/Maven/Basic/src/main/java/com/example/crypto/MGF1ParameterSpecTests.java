package com.example.crypto;

import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

/**
 * 38 static-analysis source fixtures for java.security.spec.MGF1ParameterSpec.
 *
 * These are source fixtures, not a runnable JUnit suite.
 * Target: Java 17.
 * DO NOT use deliberately noncompliant cases in production.
 *
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Inspected MGF1ParameterSpec rule:
 * - Models MGF1ParameterSpec(String mdName).
 * - ORDER: Con.
 * - mdName in {"SHA-256", "SHA-384", "SHA-512"}.
 * - ENSURES: preparedMGF1[this, mdName].
 * - Has no REQUIRES predicates.
 * - Does not model getDigestAlgorithm() or static-field access.
 * - Requires no subsequent getter, cryptographic operation, or cleanup.
 *
 * The pinned value evaluator compares strings case-insensitively.
 * It does not trim whitespace or normalize algorithm aliases.
 *
 * Inspected OAEPParameterSpec rule:
 * - Models its four-argument constructor.
 * - ORDER: Con.
 * - mdName in {"SHA-256", "SHA-384", "SHA-512"}.
 * - mgfName in {"MGF1"}.
 * - REQUIRES: preparedMGF1[mgfSpec, mdName].
 * - ENSURES: preparedOAEP[this].
 * - Does not constrain the PSource argument.
 *
 * The OAEP requirement includes the digest name. An approved MGF1
 * specification for SHA-384 does not satisfy a requirement for SHA-256.
 * The JCA OAEP constructor itself does not enforce that digest equality.
 *
 * Repository diagnostic classification:
 * - mdName constraint failure -> GENERAL/InvalidValue.
 * - Missing preparedMGF1 -> GENERAL/ImproperGenerated.
 * These are not ALGORITHM findings under the inspected converter.
 *
 * JCA distinctions:
 * - MGF1ParameterSpec rejects a null digest name with NullPointerException.
 * - It otherwise stores the supplied name without resolving a MessageDigest.
 * - Empty, unknown, or policy-excluded non-null names can therefore be
 *   stored successfully; successful construction does not approve them.
 * - getDigestAlgorithm() returns the stored name without normalization.
 *
 * Analysis assumptions:
 * - Numbered methods are independent fixture entry points.
 * - Private helpers are analyzed in their callers' contexts.
 * - JDK implementation bodies, including static constant initialization,
 *   are treated as library code, not additional application fixtures.
 * - No extra summaries supply preparedMGF1 for predefined constants.
 * - External specifications are non-null. OAEP consumer fixtures assume
 *   that they describe SHA-256 but lack analyzer-proven preparedMGF1.
 *
 * ISSUE means an intended finding under the relevant inspected rules.
 * NO ISSUE means no intended relevant CC finding under these assumptions.
 * Neither label is a general security or runtime guarantee.
 *
 * CC annotations identify intended primary locations, not promised counts.
 * Conditional findings apply to the stated violating path. Exact findings,
 * null/exception modeling, static-field handling, and helper/field/branch
 * precision require scanner validation.
 *
 * Compilation, execution, and scanner validation were not performed.
 */
public class MGF1ParameterSpecTests {

    // =========================================================================
    // SECTION 1: BASIC CONSTRUCTION AND GETTER BEHAVIOR
    // =========================================================================

    /** 01. Approved SHA-256 constructor - NO ISSUE. */
    public MGF1ParameterSpec test01Sha256Constructor() {
        return new MGF1ParameterSpec("SHA-256");
    }

    /** 02. Approved SHA-384 constructor - NO ISSUE. */
    public MGF1ParameterSpec test02Sha384Constructor() {
        return new MGF1ParameterSpec("SHA-384");
    }

    /** 03. Approved SHA-512 constructor - NO ISSUE. */
    public MGF1ParameterSpec test03Sha512Constructor() {
        return new MGF1ParameterSpec("SHA-512");
    }

    /**
     * 04. Construct and discard an approved specification - NO ISSUE.
     * Construction completes ORDER Con; no terminal operation is required.
     */
    public void test04ConstructorWithoutFurtherUse() {
        new MGF1ParameterSpec("SHA-256");
    }

    /**
     * 05. Repeated metadata getters - NO ISSUE.
     * getDigestAlgorithm() is not a modeled event.
     */
    public boolean test05RepeatedDigestGetter() {
        MGF1ParameterSpec specification =
                new MGF1ParameterSpec("SHA-256");

        String first = specification.getDigestAlgorithm();
        String second = specification.getDigestAlgorithm();

        return "SHA-256".equals(first)
                && first.equals(second)
                && second.equals(specification.getDigestAlgorithm());
    }

    /**
     * 06. Read metadata from all Java 17 predefined constants - NO ISSUE.
     *
     * There is no application-level constructor or modeled getter here.
     * This does not approve excluded digests or establish preparedMGF1.
     * In particular, metadata inspection of SHA1 is not an MGF1 constraint
     * finding under the stated library-analysis assumptions.
     */
    public String[] test06PredefinedConstantMetadataOnly() {
        return new String[] {
                MGF1ParameterSpec.SHA1.getDigestAlgorithm(),
                MGF1ParameterSpec.SHA224.getDigestAlgorithm(),
                MGF1ParameterSpec.SHA256.getDigestAlgorithm(),
                MGF1ParameterSpec.SHA384.getDigestAlgorithm(),
                MGF1ParameterSpec.SHA512.getDigestAlgorithm(),
                MGF1ParameterSpec.SHA512_224.getDigestAlgorithm(),
                MGF1ParameterSpec.SHA512_256.getDigestAlgorithm(),
                MGF1ParameterSpec.SHA3_224.getDigestAlgorithm(),
                MGF1ParameterSpec.SHA3_256.getDigestAlgorithm(),
                MGF1ParameterSpec.SHA3_384.getDigestAlgorithm(),
                MGF1ParameterSpec.SHA3_512.getDigestAlgorithm()
        };
    }

    /**
     * 07. Read metadata from an external specification - NO ISSUE.
     * The unmodeled getter does not require preparedMGF1 and does not
     * validate the external specification's digest choice.
     */
    public String test07ExternalSpecificationMetadataOnly(
            MGF1ParameterSpec externalSpecification) {
        return externalSpecification.getDigestAlgorithm();
    }

    // =========================================================================
    // SECTION 2: EXCLUDED DIGESTS AND STRING EDGE CASES
    // =========================================================================

    /** 08. SHA-1 is outside the pinned allowlist - ISSUE. */
    public MGF1ParameterSpec test08Sha1Excluded() {
        return new MGF1ParameterSpec("SHA-1"); // CC: GENERAL/InvalidValue "SHA-1"
    }

    /** 09. MD5 is outside the pinned allowlist - ISSUE. */
    public MGF1ParameterSpec test09Md5Excluded() {
        return new MGF1ParameterSpec("MD5"); // CC: GENERAL/InvalidValue "MD5"
    }

    /**
     * 10. SHA-224 is excluded by the pinned policy - ISSUE.
     * JCA accepts the non-null name at specification construction.
     */
    public MGF1ParameterSpec test10Sha224Excluded() {
        return new MGF1ParameterSpec("SHA-224"); // CC: GENERAL/InvalidValue "SHA-224"
    }

    /**
     * 11. SHA-512/224 is not the allowed SHA-512 name - ISSUE.
     * Membership in the SHA-512 family does not satisfy this allowlist.
     */
    public MGF1ParameterSpec test11Sha512224Excluded() {
        return new MGF1ParameterSpec("SHA-512/224"); // CC: GENERAL/InvalidValue "SHA-512/224"
    }

    /**
     * 12. SHA-512/256 is excluded by the pinned policy - ISSUE.
     * This annotation does not claim that the digest is inherently weak.
     */
    public MGF1ParameterSpec test12Sha512256Excluded() {
        return new MGF1ParameterSpec("SHA-512/256"); // CC: GENERAL/InvalidValue "SHA-512/256"
    }

    /**
     * 13. All four SHA-3 names are excluded by this allowlist - ISSUE.
     * These are policy findings, not claims that SHA-3 is broken.
     * Each specification is an independent object.
     */
    public MGF1ParameterSpec[] test13Sha3DigestsExcluded() {
        return new MGF1ParameterSpec[] {
                new MGF1ParameterSpec("SHA3-224"), // CC: GENERAL/InvalidValue "SHA3-224"
                new MGF1ParameterSpec("SHA3-256"), // CC: GENERAL/InvalidValue "SHA3-256"
                new MGF1ParameterSpec("SHA3-384"), // CC: GENERAL/InvalidValue "SHA3-384"
                new MGF1ParameterSpec("SHA3-512") // CC: GENERAL/InvalidValue "SHA3-512"
        };
    }

    /**
     * 14. Unhyphenated spelling is not normalized - ISSUE.
     * A provider may recognize an alias, but this value evaluator only
     * ignores letter case; it does not perform provider alias resolution.
     */
    public MGF1ParameterSpec test14UnhyphenatedDigestName() {
        return new MGF1ParameterSpec("SHA256"); // CC: GENERAL/InvalidValue "SHA256"
    }

    /**
     * 15. Mixed-case canonical spelling - NO ISSUE.
     * The pinned value evaluator is case-insensitive.
     * The JCA specification still preserves the original spelling.
     */
    public MGF1ParameterSpec test15MixedCaseCanonicalDigest() {
        return new MGF1ParameterSpec("sHa-256");
    }

    /**
     * 16. Empty digest name - ISSUE.
     * The constructor accepts this non-null string without resolving it.
     */
    /*public MGF1ParameterSpec test16EmptyDigestName() {
        return new MGF1ParameterSpec(""); // GG: GENERAL/InvalidValue ""
    }*/

    /** 17. Whitespace-only digest name - ISSUE. */
    public MGF1ParameterSpec test17WhitespaceOnlyDigestName() {
        return new MGF1ParameterSpec("   "); // CC: GENERAL/InvalidValue "   "
    }

    /**
     * 18. Leading and trailing whitespace are not removed - ISSUE.
     * The constrained value is the entire supplied string.
     */
    public MGF1ParameterSpec test18WhitespaceAroundApprovedName() {
        return new MGF1ParameterSpec(" SHA-256 "); // CC: GENERAL/InvalidValue " SHA-256 "
    }

    /**
     * 19. Unknown digest name - ISSUE.
     * Specification construction itself does not throw
     * NoSuchAlgorithmException or validate provider support.
     */
    public MGF1ParameterSpec test19UnknownDigestName() {
        return new MGF1ParameterSpec("NotADigest"); // CC: GENERAL/InvalidValue "NotADigest"
    }

    /**
     * 20. Null digest name - ISSUE at the source-level value constraint.
     *
     * JCA also throws NullPointerException, which this fixture catches.
     * The pinned evaluator represents null as "null", outside the allowlist.
     * Actual reporting of this runtime-rejected construction depends on
     * the scanner's exception modeling.
     */
    public boolean test20NullDigestNameRejected() {
        try {
            new MGF1ParameterSpec(null); // CC: GENERAL/InvalidValue "null"
            return false;
        } catch (NullPointerException expected) {
            return true;
        }
    }

    // =========================================================================
    // SECTION 3: ALIASES, HELPERS, FIELDS, BRANCHES, AND LOOPS
    // =========================================================================

    /**
     * 21. Interface and Object aliases preserve provenance - NO ISSUE.
     * All references identify the same approved specification.
     */
    public OAEPParameterSpec test21InterfaceAndObjectAliases() {
        MGF1ParameterSpec original =
                new MGF1ParameterSpec("SHA-256");

        AlgorithmParameterSpec genericAlias = original;
        Object objectAlias = genericAlias;
        MGF1ParameterSpec recovered =
                (MGF1ParameterSpec) objectAlias;

        return new OAEPParameterSpec(
                "SHA-256",
                "MGF1",
                recovered,
                PSource.PSpecified.DEFAULT);
    }

    /**
     * 22. Approved specification returned by a factory helper - NO ISSUE.
     * Returning the holder does not introduce an incomplete operation.
     */
    public MGF1ParameterSpec test22ApprovedSpecificationReturnedByHelper() {
        return createApprovedSpecification();
    }

    /**
     * 23. Excluded specification constructed inside a helper - ISSUE.
     * The annotation belongs on the actual constructor in the helper,
     * not on this ordinary helper invocation.
     */
    public MGF1ParameterSpec test23ExcludedSpecificationCreatedInHelper() {
        return createExcludedSpecification();
    }

    /**
     * 24. Excluded digest string returned by a helper - ISSUE.
     * The finding belongs on the consuming MGF1ParameterSpec constructor.
     */
    public MGF1ParameterSpec test24ExcludedDigestNameReturnedByHelper() {
        String digestName = legacyDigestName();

        return new MGF1ParameterSpec(digestName); // CC: GENERAL/InvalidValue "SHA-1"
    }

    /**
     * 25. Approved specification stored in a fresh holder field - NO ISSUE.
     * Field storage preserves its preparedMGF1 provenance.
     */
    public OAEPParameterSpec test25FieldStoredSpecification() {
        SpecificationHolder holder = new SpecificationHolder();
        holder.specification = new MGF1ParameterSpec("SHA-256");

        return new OAEPParameterSpec(
                "SHA-256",
                "MGF1",
                holder.specification,
                PSource.PSpecified.DEFAULT);
    }

    /**
     * 26. Correlated approved digest alternatives - NO ISSUE.
     * The same selected name is supplied to MGF1 and OAEP.
     * Each real path has matching digests; do not invent cross-branch pairs.
     */
    public OAEPParameterSpec test26CorrelatedApprovedDigestNames(
            boolean useSha512) {
        String digestName = useSha512 ? "SHA-512" : "SHA-384";

        MGF1ParameterSpec specification =
                new MGF1ParameterSpec(digestName);

        return new OAEPParameterSpec(
                digestName,
                "MGF1",
                specification,
                PSource.PSpecified.DEFAULT);
    }

    /**
     * 27. Conditional approved or excluded digest name - ISSUE.
     * The finding applies when useLegacy is true.
     * The SHA-256 path, considered alone, has NO ISSUE.
     */
    public MGF1ParameterSpec test27ConditionalDigestName(
            boolean useLegacy) {
        String digestName = useLegacy ? "SHA-1" : "SHA-256";

        return new MGF1ParameterSpec(digestName); // CC: GENERAL/InvalidValue "SHA-1"
    }

    /**
     * 28. Conditionally replace an approved holder with an excluded one -
     * ISSUE on the replacement path.
     * The original holder needs no cleanup or further getter.
     */
    public MGF1ParameterSpec test28ConditionalReplacement(
            boolean replace) {
        MGF1ParameterSpec specification =
                new MGF1ParameterSpec("SHA-256");

        if (replace) {
            specification = new MGF1ParameterSpec("SHA-1"); // CC: GENERAL/InvalidValue "SHA-1"
        }

        return specification;
    }

    /**
     * 29. Construct independent specifications in an optional loop -
     * NO ISSUE.
     * Zero iterations create no object. Each successful constructor
     * completes the lifecycle of its own specification.
     */
    public MGF1ParameterSpec[] test29OptionalConstructionLoop(int count) {
        if (count < 0) {
            throw new IllegalArgumentException("count must be nonnegative");
        }

        MGF1ParameterSpec[] specifications =
                new MGF1ParameterSpec[count];

        for (int i = 0; i < count; i++) {
            specifications[i] = new MGF1ParameterSpec("SHA-256");
        }

        return specifications;
    }

    // =========================================================================
    // SECTION 4: preparedMGF1 PROPAGATION TO OAEPParameterSpec
    // =========================================================================

    /**
     * 30. Matching SHA-256 specification reused by two OAEP holders -
     * NO ISSUE.
     * preparedMGF1 is not consumed by its first use. Reusing this parameter
     * holder is not an ordering violation or a nonce-reuse example.
     */
    public OAEPParameterSpec[] test30MatchingSha256AndSpecificationReuse() {
        MGF1ParameterSpec specification =
                new MGF1ParameterSpec("SHA-256");

        OAEPParameterSpec first = new OAEPParameterSpec(
                "SHA-256",
                "MGF1",
                specification,
                PSource.PSpecified.DEFAULT);

        OAEPParameterSpec second = new OAEPParameterSpec(
                "SHA-256",
                "MGF1",
                specification,
                PSource.PSpecified.DEFAULT);

        return new OAEPParameterSpec[] {
                first,
                second
        };
    }

    /** 31. Matching SHA-384 MGF1 and OAEP digests - NO ISSUE. */
    public OAEPParameterSpec test31MatchingSha384Oaep() {
        MGF1ParameterSpec specification =
                new MGF1ParameterSpec("SHA-384");

        return new OAEPParameterSpec(
                "SHA-384",
                "MGF1",
                specification,
                PSource.PSpecified.DEFAULT);
    }

    /** 32. Matching SHA-512 MGF1 and OAEP digests - NO ISSUE. */
    public OAEPParameterSpec test32MatchingSha512Oaep() {
        MGF1ParameterSpec specification =
                new MGF1ParameterSpec("SHA-512");

        return new OAEPParameterSpec(
                "SHA-512",
                "MGF1",
                specification,
                PSource.PSpecified.DEFAULT);
    }

    /**
     * 33. Individually approved but different digest names - ISSUE.
     *
     * The MGF1 constructor supplies preparedMGF1 for SHA-384, while OAEP
     * requires it for SHA-256. Neither name violates its value allowlist.
     * This is a pinned predicate-matching finding, not a claim that JCA
     * rejects all OAEP parameter sets with different digests.
     */
    public OAEPParameterSpec test33ApprovedDigestMismatch() {
        MGF1ParameterSpec specification =
                new MGF1ParameterSpec("SHA-384");

        return new OAEPParameterSpec("SHA-256", "MGF1", specification, PSource.PSpecified.DEFAULT); // CC: GENERAL/ImproperGenerated
    }

    /**
     * 34. Excluded MGF1 digest propagates to an OAEP consumer - ISSUE.
     * The invalid constructor cannot supply the required approved
     * preparedMGF1[specification, "SHA-256"] provenance.
     */
    public OAEPParameterSpec test34ExcludedDigestPropagation() {
        MGF1ParameterSpec specification =
                new MGF1ParameterSpec("SHA-1"); // CC: GENERAL/InvalidValue "SHA-1"

        return new OAEPParameterSpec("SHA-256", "MGF1", specification, PSource.PSpecified.DEFAULT); // CC: GENERAL/ImproperGenerated
    }

    /**
     * 35. External specification lacks proven preparedMGF1 - ISSUE.
     * Assume it actually describes SHA-256. Missing analyzer provenance
     * is not proof that the external specification is insecure.
     */
    public OAEPParameterSpec test35UnprovenExternalSpecification(
            MGF1ParameterSpec externalSpecification) {
        return new OAEPParameterSpec("SHA-256", "MGF1", externalSpecification, PSource.PSpecified.DEFAULT); // CC: GENERAL/ImproperGenerated
    }

    /**
     * 36. Predefined SHA256 constant consumed by OAEP - ISSUE under the
     * stated application-only analysis assumptions.
     *
     * SHA-256 is approved, but static-field access is not a predicate
     * producer in this constructor-only rule. With JDK initialization
     * excluded and no additional summary, preparedMGF1 is unavailable.
     * This is a provenance-modeling distinction, not an insecure JCA
     * parameter choice. Scanners analyzing library initialization or
     * supplying constant summaries may produce different results.
     */
    public OAEPParameterSpec test36PredefinedConstantWithoutSummary() {
        MGF1ParameterSpec specification = MGF1ParameterSpec.SHA256;

        return new OAEPParameterSpec("SHA-256", "MGF1", specification, PSource.PSpecified.DEFAULT); // CC: GENERAL/ImproperGenerated
    }

    /**
     * 37. Fresh approved specification constructed in a helper and consumed
     * by OAEP - NO ISSUE.
     * The helper's explicit constructor supplies the matching predicate.
     */
    public OAEPParameterSpec test37HelperProducedSpecificationConsumedByOaep() {
        MGF1ParameterSpec specification = createApprovedSpecification();

        return new OAEPParameterSpec(
                "SHA-256",
                "MGF1",
                specification,
                PSource.PSpecified.DEFAULT);
    }

    /**
     * 38. Conditional constructed or unproven external specification -
     * ISSUE on the external-specification path.
     * Both alternatives are assumed to describe SHA-256, so the intended
     * failure is provenance rather than a digest-name mismatch.
     */
    public OAEPParameterSpec test38ConditionalSpecificationProvenance(
            MGF1ParameterSpec externalSpecification,
            boolean useExternal) {
        MGF1ParameterSpec specification = useExternal
                ? externalSpecification
                : createApprovedSpecification();

        return new OAEPParameterSpec("SHA-256", "MGF1", specification, PSource.PSpecified.DEFAULT); // CC: GENERAL/ImproperGenerated
    }

    // =========================================================================
    // HELPERS: NOT ADDITIONAL NUMBERED FIXTURES
    // =========================================================================

    /**
     * Approved construction for fixtures 22, 37, and 38 - NO ISSUE.
     * Each invocation constructs a fresh, complete parameter holder.
     */
    private static MGF1ParameterSpec createApprovedSpecification() {
        return new MGF1ParameterSpec("SHA-256");
    }

    /** Actual constructor finding location for fixture 23 - ISSUE. */
    private static MGF1ParameterSpec createExcludedSpecification() {
        return new MGF1ParameterSpec("SHA-1"); // CC: GENERAL/InvalidValue "SHA-1"
    }

    /**
     * Supplies the constrained argument for fixture 24.
     * Returning a string is not itself an MGF1 rule violation.
     */
    private static String legacyDigestName() {
        return "SHA-1";
    }

    private static final class SpecificationHolder {
        private MGF1ParameterSpec specification;
    }
}