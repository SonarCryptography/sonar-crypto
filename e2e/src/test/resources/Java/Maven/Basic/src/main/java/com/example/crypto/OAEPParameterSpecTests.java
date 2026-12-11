package com.example.crypto;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

/**
 * 36 static-analysis source fixtures for javax.crypto.spec.OAEPParameterSpec.
 *
 * These are source fixtures, not a runnable JUnit suite.
 * Target: Java 17.
 * Do not use intentionally noncompliant examples in production.
 *
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Inspected rules:
 * - JavaCryptographicArchitecture/src/OAEPParameterSpec.crysl
 * - JavaCryptographicArchitecture/src/MGF1ParameterSpec.crysl
 * - JavaCryptographicArchitecture/src/AlgorithmParameters.crysl
 *
 * OAEPParameterSpec rule:
 * - Models its four-argument constructor only.
 * - ORDER: Con.
 * - mdName must be SHA-256, SHA-384, or SHA-512.
 * - mgfName must be MGF1.
 * - Requires preparedMGF1[mgfSpec, mdName].
 * - Compliant construction establishes preparedOAEP[this].
 * - pSrc has no value, type, or provenance constraint.
 * - Getters are not modeled lifecycle events or predicate producers.
 *
 * Supporting MGF1ParameterSpec rule:
 * - Models its String constructor only.
 * - Allows SHA-256, SHA-384, and SHA-512.
 * - Compliant construction establishes preparedMGF1[this, mdName].
 *
 * Diagnostic mapping:
 * - mdName or mgfName value violation: GENERAL/InvalidValue.
 * - Missing or mismatched preparedMGF1: GENERAL/ImproperGenerated.
 * - Missing preparedOAEP at AlgorithmParameters.init:
 *   GENERAL/ImproperGenerated.
 *
 * Important distinctions:
 * - Construction completes the parameter holder's lifecycle.
 * - Getters, downstream use, finalization, and cleanup are not required.
 * - The matching-digest requirement comes from the predicate's second
 *   argument, not merely from both digests being independently allowlisted.
 * - Algorithm identifiers and OAEP context labels are public configuration,
 *   not secret keys. Hardcoding an approved identifier or public label is
 *   not a hardcoded-key finding.
 * - OAEPParameterSpec's constructor does not resolve algorithm identifiers.
 * - Different approved OAEP/MGF digests can be Java/provider-compatible,
 *   while still violating the pinned matching-predicate requirement.
 *
 * Analysis assumptions:
 * - Each numbered method is an independent fixture entry point.
 * - Private helpers are analyzed in their callers' contexts.
 * - JDK implementation bodies and static initialization are opaque library
 *   code. Predefined constants therefore do not establish source-visible
 *   preparedMGF1 or preparedOAEP proof in these fixtures.
 * - External objects are non-null and runtime-compatible unless a case
 *   explicitly tests null. Their preparation provenance is deliberately
 *   unproven where stated.
 * - Stock OpenJDK 17 OAEP AlgorithmParameters support is assumed.
 *
 * ISSUE and NO ISSUE concern the inspected source-level rules on modeled
 * traces, not a general security verdict or guaranteed runtime success.
 * Null-name cases can throw at construction. Fixture 24 deliberately
 * demonstrates an unconstrained pSrc argument that Java nevertheless rejects.
 *
 * CC annotations identify primary rule-derived findings. Invalid producers
 * can also cause downstream predicate failures. Exact diagnostic counts,
 * exception-path findings, locations, and analysis precision require scanner
 * validation.
 *
 * Compilation, execution, and scanner validation were not performed.
 */
public class OAEPParameterSpecTests {

    // =====================================================================
    // SECTION 1: BASIC AND COMPLIANT CASES — 01–08
    // =====================================================================

    /** 01. SHA-256 with explicitly constructed matching MGF1 — NO ISSUE. */
    public OAEPParameterSpec test01Sha256() {
        MGF1ParameterSpec mask =
                new MGF1ParameterSpec("SHA-256");

        return new OAEPParameterSpec(
                "SHA-256",
                "MGF1",
                mask,
                PSource.PSpecified.DEFAULT);
    }

    /** 02. SHA-384 with explicitly constructed matching MGF1 — NO ISSUE. */
    public OAEPParameterSpec test02Sha384() {
        MGF1ParameterSpec mask =
                new MGF1ParameterSpec("SHA-384");

        return new OAEPParameterSpec(
                "SHA-384",
                "MGF1",
                mask,
                PSource.PSpecified.DEFAULT);
    }

    /** 03. SHA-512 with explicitly constructed matching MGF1 — NO ISSUE. */
    public OAEPParameterSpec test03Sha512() {
        MGF1ParameterSpec mask =
                new MGF1ParameterSpec("SHA-512");

        return new OAEPParameterSpec(
                "SHA-512",
                "MGF1",
                mask,
                PSource.PSpecified.DEFAULT);
    }

    /**
     * 04. Construct and discard the holder — NO ISSUE.
     * ORDER Con requires no getter, consumer, or terminal operation.
     * The MGF1 holder's constructor-only lifecycle is also complete.
     */
    public void test04ConstructionOnly() {
        MGF1ParameterSpec mask =
                new MGF1ParameterSpec("SHA-256");

        new OAEPParameterSpec(
                "SHA-256",
                "MGF1",
                mask,
                PSource.PSpecified.DEFAULT);
    }

    /**
     * 05. Local/interface aliases and repeated getters — NO ISSUE.
     * All references identify the same holder.
     * None of these reads consumes or advances a modeled lifecycle.
     */
    public boolean test05AliasesAndRepeatedGetters() {
        OAEPParameterSpec original = approvedSha256Specification();
        OAEPParameterSpec alias = original;
        AlgorithmParameterSpec genericAlias = alias;
        OAEPParameterSpec recovered =
                (OAEPParameterSpec) genericAlias;

        return "SHA-256".equals(original.getDigestAlgorithm())
                && "MGF1".equals(alias.getMGFAlgorithm())
                && alias.getMGFParameters() == recovered.getMGFParameters()
                && original.getPSource() == recovered.getPSource()
                && original.getDigestAlgorithm().equals(
                recovered.getDigestAlgorithm());
    }

    /**
     * 06. Explicit nonempty public OAEP context label — NO ISSUE.
     * The label is public protocol context, not key material.
     * The rule does not require randomized provenance or an empty label.
     */
    public OAEPParameterSpec test06PublicContextLabel() {
        byte[] label =
                "oaep-fixture-context".getBytes(StandardCharsets.UTF_8);
        PSource.PSpecified source =
                new PSource.PSpecified(label);

        MGF1ParameterSpec mask =
                new MGF1ParameterSpec("SHA-256");

        return new OAEPParameterSpec(
                "SHA-256",
                "MGF1",
                mask,
                source);
    }

    /**
     * 07. External non-null PSource without preparation proof — NO ISSUE.
     * The target rule has no REQUIRES predicate for pSrc.
     * Assume a provider-compatible PSource.PSpecified argument.
     */
    public OAEPParameterSpec test07ExternalPSource(PSource externalSource) {
        MGF1ParameterSpec mask =
                new MGF1ParameterSpec("SHA-256");

        return new OAEPParameterSpec(
                "SHA-256",
                "MGF1",
                mask,
                externalSource);
    }

    /**
     * 08. Mixed-case digest and MGF identifiers — NO ISSUE.
     * The pinned value evaluator compares allowlisted strings
     * case-insensitively.
     *
     * The identical digest spelling is supplied to both constructors;
     * no cross-case predicate-key matching is assumed.
     */
    public OAEPParameterSpec test08MixedCaseIdentifiers() {
        String digest = "sHa-256";
        MGF1ParameterSpec mask =
                new MGF1ParameterSpec(digest);

        return new OAEPParameterSpec(
                digest,
                "mGf1",
                mask,
                PSource.PSpecified.DEFAULT);
    }

    // =====================================================================
    // SECTION 2: EDGE CASES AND PREPARATION PROVENANCE — 09–24
    // =====================================================================

    /**
     * 09. SHA-1 for both OAEP and MGF1 — ISSUE.
     * Both constructors violate their digest allowlists.
     * The invalid MGF1 producer cannot supply approved preparedMGF1 proof.
     */
    public OAEPParameterSpec test09Sha1ForBothDigests() {
        MGF1ParameterSpec mask =
                new MGF1ParameterSpec("SHA-1"); // CC: GENERAL/InvalidValue "SHA-1"

        return new OAEPParameterSpec("SHA-1", "MGF1", mask, PSource.PSpecified.DEFAULT); // CC: GENERAL/InvalidValue "SHA-1", GENERAL/ImproperGenerated
    }

    /**
     * 10. MD5 OAEP digest with a compliant SHA-256 MGF1 holder — ISSUE.
     * MD5 is excluded, and the SHA-256 predicate does not match MD5.
     * The MGF1 constructor itself has NO ISSUE.
     */
    public OAEPParameterSpec test10Md5MessageDigest() {
        MGF1ParameterSpec mask =
                new MGF1ParameterSpec("SHA-256");

        return new OAEPParameterSpec("MD5", "MGF1", mask, PSource.PSpecified.DEFAULT); // CC: GENERAL/InvalidValue "MD5", GENERAL/ImproperGenerated
    }

    /**
     * 11. SHA-224 is outside the pinned digest allowlist — ISSUE.
     * This is a policy finding, not a claim that SHA-224 is universally broken.
     * The prepared SHA-256 mask also does not match the requested digest.
     */
    public OAEPParameterSpec test11ExcludedSha224() {
        MGF1ParameterSpec mask =
                new MGF1ParameterSpec("SHA-256");

        return new OAEPParameterSpec("SHA-224", "MGF1", mask, PSource.PSpecified.DEFAULT); // CC: GENERAL/InvalidValue "SHA-224", GENERAL/ImproperGenerated
    }

    /**
     * 12. SHA3-256 is outside the pinned digest allowlist — ISSUE.
     * Modern algorithm strength does not imply membership in this rule.
     * The prepared SHA-256 mask does not match SHA3-256.
     */
    public OAEPParameterSpec test12ExcludedSha3() {
        MGF1ParameterSpec mask =
                new MGF1ParameterSpec("SHA-256");

        return new OAEPParameterSpec("SHA3-256", "MGF1", mask, PSource.PSpecified.DEFAULT); // CC: GENERAL/InvalidValue "SHA3-256", GENERAL/ImproperGenerated
    }

    /**
     * 13. Bare SHA256 alias rather than SHA-256 — ISSUE.
     * The value constraint lists SHA-256, not every provider-recognized alias.
     * preparedMGF1[mask, "SHA-256"] does not prove the requested SHA256 key.
     */
    public OAEPParameterSpec test13BareDigestAlias() {
        MGF1ParameterSpec mask =
                new MGF1ParameterSpec("SHA-256");

        return new OAEPParameterSpec("SHA256", "MGF1", mask, PSource.PSpecified.DEFAULT); // CC: GENERAL/InvalidValue "SHA256", GENERAL/ImproperGenerated
    }

    /**
     * 14. Whitespace-padded digest identifier — ISSUE.
     * Case-insensitive comparison does not trim whitespace.
     * The prepared mask uses the unpadded digest name.
     */
    public OAEPParameterSpec test14WhitespacePaddedDigest() {
        MGF1ParameterSpec mask =
                new MGF1ParameterSpec("SHA-256");

        return new OAEPParameterSpec(" SHA-256 ", "MGF1", mask, PSource.PSpecified.DEFAULT); // CC: GENERAL/InvalidValue " SHA-256 ", GENERAL/ImproperGenerated
    }

    /**
     * 15. Unsupported mask-generation identifier — ISSUE.
     * The digest and preparedMGF1 predicate are otherwise compliant.
     * The constructor stores this non-null identifier without provider lookup.
     */
    public OAEPParameterSpec test15UnsupportedMaskGenerationFunction() {
        MGF1ParameterSpec mask =
                new MGF1ParameterSpec("SHA-256");

        return new OAEPParameterSpec("SHA-256", "MGF2", mask, PSource.PSpecified.DEFAULT); // CC: GENERAL/InvalidValue "MGF2"
    }

    /**
     * 16. Null message-digest name — ISSUE.
     * Null is outside the value allowlist and cannot match the SHA-256
     * predicate produced for mask.
     * Java additionally throws NullPointerException at construction.
     */
    public OAEPParameterSpec test16NullMessageDigestName() {
        MGF1ParameterSpec mask =
                new MGF1ParameterSpec("SHA-256");

        return new OAEPParameterSpec((String) null, "MGF1", mask, PSource.PSpecified.DEFAULT); // CC: GENERAL/InvalidValue "null", GENERAL/ImproperGenerated
    }

    /**
     * 17. Null mask-generation name — ISSUE.
     * The digest and mask preparation are otherwise compliant.
     * Java additionally throws NullPointerException at construction.
     */
    public OAEPParameterSpec test17NullMaskGenerationName() {
        MGF1ParameterSpec mask =
                new MGF1ParameterSpec("SHA-256");

        return new OAEPParameterSpec("SHA-256", (String) null, mask, PSource.PSpecified.DEFAULT); // CC: GENERAL/InvalidValue "null"
    }

    /**
     * 18. Null mask-generation parameters — ISSUE.
     * Java permits null here and getMGFParameters() would return null.
     * Null nevertheless cannot supply preparedMGF1[mgfSpec, "SHA-256"].
     */
    public OAEPParameterSpec test18NullMaskParameters() {
        return new OAEPParameterSpec("SHA-256", "MGF1", null, PSource.PSpecified.DEFAULT); // CC: GENERAL/ImproperGenerated
    }

    /**
     * 19. Independently approved but different OAEP/MGF digests — ISSUE.
     * SHA-384 construction establishes preparedMGF1[mask, "SHA-384"],
     * not preparedMGF1[mask, "SHA-256"].
     *
     * Neither digest has an InvalidValue finding.
     * This is the pinned matching requirement, not a general claim that
     * distinct approved digests are invalid Java OAEP parameters.
     */
    public OAEPParameterSpec test19MismatchedApprovedDigests() {
        MGF1ParameterSpec mask =
                new MGF1ParameterSpec("SHA-384");

        return new OAEPParameterSpec("SHA-256", "MGF1", mask, PSource.PSpecified.DEFAULT); // CC: GENERAL/ImproperGenerated
    }

    /**
     * 20. Strong OAEP digest with a SHA-1 MGF1 holder — ISSUE.
     * The MGF1 constructor violates its own rule.
     * A strong outer digest does not repair missing matching preparation.
     * The outer SHA-256 value itself is allowlisted.
     */
    public OAEPParameterSpec test20Sha1MaskWithSha256Oaep() {
        MGF1ParameterSpec mask =
                new MGF1ParameterSpec("SHA-1"); // CC: GENERAL/InvalidValue "SHA-1"

        return new OAEPParameterSpec("SHA-256", "MGF1", mask, PSource.PSpecified.DEFAULT); // CC: GENERAL/ImproperGenerated
    }

    /**
     * 21. External MGF1 holder without visible preparation proof — ISSUE.
     * Assume a runtime-compatible holder configured for SHA-256.
     * Its Java type alone does not establish preparedMGF1.
     */
    public OAEPParameterSpec test21UnprovenExternalMask(
            MGF1ParameterSpec externalMask) {
        return new OAEPParameterSpec("SHA-256", "MGF1", externalMask, PSource.PSpecified.DEFAULT); // CC: GENERAL/ImproperGenerated
    }

    /**
     * 22. Predefined MGF1ParameterSpec.SHA256 constant — ISSUE under the
     * stated opaque-library analysis model.
     *
     * The constant is correctly configured at runtime. However, its JDK
     * construction is not a source-visible modeled constructor event.
     * Do not annotate the field read as an InvalidValue finding.
     */
    public OAEPParameterSpec test22PredefinedMaskConstant() {
        MGF1ParameterSpec mask = MGF1ParameterSpec.SHA256;

        return new OAEPParameterSpec("SHA-256", "MGF1", mask, PSource.PSpecified.DEFAULT); // CC: GENERAL/ImproperGenerated
    }

    /**
     * 23. OAEPParameterSpec.DEFAULT consumed by AlgorithmParameters — ISSUE.
     * DEFAULT uses SHA-1 and MGF1ParameterSpec.SHA1.
     *
     * Reading the field or its getters is not an application-level
     * OAEPParameterSpec constructor event. The consuming init therefore
     * lacks source-visible preparedOAEP proof.
     * No constructor InvalidValue annotation belongs on the field read.
     */
    public AlgorithmParameters test23DefaultSpecificationUsedByParameters()
            throws GeneralSecurityException {
        OAEPParameterSpec specification = OAEPParameterSpec.DEFAULT;
        specification.getDigestAlgorithm();

        AlgorithmParameters parameters =
                AlgorithmParameters.getInstance("OAEP");

        parameters.init(specification); // CC: GENERAL/ImproperGenerated
        return parameters;
    }

    /**
     * 24. Null PSource — NO ISSUE in the inspected constructor rule;
     * explicit API/model gap.
     *
     * The digest, MGF identifier, and matching preparation satisfy the rule.
     * pSrc is unconstrained, but Java throws NullPointerException.
     * This is not a runnable success case or a promised clean exceptional scan.
     */
    public OAEPParameterSpec test24NullPSourceModelGap() {
        MGF1ParameterSpec mask =
                new MGF1ParameterSpec("SHA-256");

        return new OAEPParameterSpec(
                "SHA-256",
                "MGF1",
                mask,
                null); // No pSrc constraint; Java rejects null.
    }

    // =====================================================================
    // SECTION 3: COMPLEX DATAFLOW AND CONSUMERS — 25–36
    // =====================================================================

    /**
     * 25. Digest, mask construction, and OAEP construction across helpers
     * — NO ISSUE.
     * The same digest value keys the produced and required predicates.
     */
    public OAEPParameterSpec test25ApprovedConstructionAcrossHelpers() {
        String digest = approvedDigestName();
        MGF1ParameterSpec mask = newMaskInHelper(digest);

        return assembleInHelper(digest, mask);
    }

    /**
     * 26. Invalid construction inside a helper — ISSUE.
     * The annotation belongs on the actual OAEP constructor in the helper,
     * not on this helper invocation.
     */
    public OAEPParameterSpec test26InvalidConstructionInsideHelper() {
        return specificationWithRejectedMgfInHelper();
    }

    /**
     * 27. Digest, mask, label source, and holder through fields and aliases
     * — NO ISSUE.
     * Upcasting to AlgorithmParameterSpec does not create a new holder.
     */
    public OAEPParameterSpec test27FieldsAndInterfaceAlias() {
        SpecHolder holder = new SpecHolder();
        holder.digest = "SHA-384";
        holder.mask = new MGF1ParameterSpec(holder.digest);
        holder.source = PSource.PSpecified.DEFAULT;

        holder.specification = new OAEPParameterSpec(
                holder.digest,
                "MGF1",
                holder.mask,
                holder.source);

        AlgorithmParameterSpec alias = holder.specification;
        return (OAEPParameterSpec) alias;
    }

    /**
     * 28. Rejected scalar digest overwritten before either constructor
     * — NO ISSUE.
     * No modeled API call consumes the discarded SHA-1 value.
     */
    public OAEPParameterSpec test28RejectedDigestOverwritten() {
        String digest = "SHA-1";
        digest = "SHA-256";

        MGF1ParameterSpec mask =
                new MGF1ParameterSpec(digest);

        return new OAEPParameterSpec(
                digest,
                "MGF1",
                mask,
                PSource.PSpecified.DEFAULT);
    }

    /**
     * 29. Both branches select approved, matching digests — NO ISSUE.
     * Each path supplies the same digest to MGF1 and OAEP construction.
     * Actual branch-correlation precision still requires scanner validation.
     */
    public OAEPParameterSpec test29MatchingDigestOnBothBranches(
            boolean useSha512) {
        String digest = useSha512 ? "SHA-512" : "SHA-256";
        MGF1ParameterSpec mask =
                new MGF1ParameterSpec(digest);

        return new OAEPParameterSpec(
                digest,
                "MGF1",
                mask,
                PSource.PSpecified.DEFAULT);
    }

    /**
     * 30. One branch supplies a different approved MGF digest — ISSUE.
     * The finding applies only when useDifferentMaskDigest is true.
     * Both MGF constructor values are individually allowlisted.
     */
    public OAEPParameterSpec test30ConditionalMaskDigestMismatch(
            boolean useDifferentMaskDigest) {
        String maskDigest =
                useDifferentMaskDigest ? "SHA-384" : "SHA-256";
        MGF1ParameterSpec mask =
                new MGF1ParameterSpec(maskDigest);

        return new OAEPParameterSpec("SHA-256", "MGF1", mask, PSource.PSpecified.DEFAULT); // CC: GENERAL/ImproperGenerated
    }

    /**
     * 31. A fresh pair of parameter holders per loop iteration — NO ISSUE.
     * Each constructor completes its own lifecycle.
     * Zero iterations create no holder requiring follow-up operations.
     */
    public OAEPParameterSpec[] test31FreshSpecificationsPerIteration(
            int count) {
        if (count < 0) {
            throw new IllegalArgumentException("count must be nonnegative");
        }

        OAEPParameterSpec[] specifications =
                new OAEPParameterSpec[count];

        for (int i = 0; i < count; i++) {
            MGF1ParameterSpec mask =
                    new MGF1ParameterSpec("SHA-256");

            specifications[i] = new OAEPParameterSpec(
                    "SHA-256",
                    "MGF1",
                    mask,
                    PSource.PSpecified.DEFAULT);
        }

        return specifications;
    }

    /**
     * 32. Early return after compliant construction — NO ISSUE.
     * Skipping getters or downstream use does not make ORDER Con incomplete.
     */
    public OAEPParameterSpec test32EarlyReturnAfterConstruction(
            boolean skipInspection) {
        OAEPParameterSpec specification =
                approvedSha256Specification();

        if (skipInspection) {
            return specification;
        }

        specification.getDigestAlgorithm();
        specification.getMGFParameters();
        return specification;
    }

    /**
     * 33. MGF parameters extracted from an external OAEP holder — ISSUE.
     * Assume the external holder uses matching SHA-256 parameters.
     *
     * getMGFParameters() does not establish preparedMGF1 in the target rule.
     * With no existing visible preparation proof, the extracted object cannot
     * satisfy the new constructor's predicate requirement.
     */
    public OAEPParameterSpec test33GetterDoesNotEstablishMaskPreparation(
            OAEPParameterSpec externalSpecification) {
        AlgorithmParameterSpec extractedMask =
                externalSpecification.getMGFParameters();

        return new OAEPParameterSpec("SHA-256", "MGF1", extractedMask, PSource.PSpecified.DEFAULT); // CC: GENERAL/ImproperGenerated
    }

    /**
     * 34. External OAEP holder consumed without preparedOAEP proof — ISSUE.
     * Assume a non-null, provider-compatible specification.
     * Missing provenance is not proof that its actual configuration is weak.
     */
    public AlgorithmParameters test34UnprovenExternalOaepSpecification(
            OAEPParameterSpec externalSpecification)
            throws GeneralSecurityException {
        AlgorithmParameters parameters =
                AlgorithmParameters.getInstance("OAEP");

        parameters.init(externalSpecification); // CC: GENERAL/ImproperGenerated
        return parameters;
    }

    /**
     * 35. Prepared OAEP holder through a helper and interface alias,
     * then consumed and encoded — NO ISSUE.
     *
     * Compliant OAEP construction supplies preparedOAEP.
     * AlgorithmParameters follows Get, Init, GetEncoded exactly once.
     */
    public byte[] test35PreparedOaepUsedByParameters()
            throws GeneralSecurityException, IOException {
        OAEPParameterSpec concrete =
                approvedSha256Specification();
        AlgorithmParameterSpec specification = concrete;

        AlgorithmParameters parameters =
                AlgorithmParameters.getInstance("OAEP");

        parameters.init(specification);
        return parameters.getEncoded();
    }

    /**
     * 36. Invalid MGF identifier prevents preparedOAEP propagation — ISSUE.
     * The source constructor violates mgfName.
     * The consuming AlgorithmParameters.init consequently lacks approved
     * preparedOAEP provenance.
     *
     * Negative runtime behavior may prevent the later source call from
     * returning normally; these annotations concern the modeled trace.
     */
    public AlgorithmParameters test36InvalidSpecPropagatesToParameters()
            throws GeneralSecurityException {
        MGF1ParameterSpec mask =
                new MGF1ParameterSpec("SHA-256");

        OAEPParameterSpec specification = new OAEPParameterSpec("SHA-256", "MGF2", mask, PSource.PSpecified.DEFAULT); // CC: GENERAL/InvalidValue "MGF2"

        AlgorithmParameters parameters =
                AlgorithmParameters.getInstance("OAEP");

        parameters.init(specification); // CC: GENERAL/ImproperGenerated
        return parameters;
    }

    // =====================================================================
    // HELPERS — NOT ADDITIONAL NUMBERED FIXTURES
    // =====================================================================

    /**
     * Compliant construction used by tests05, 32, and 35.
     * Establishes the matching mask predicate and then preparedOAEP.
     */
    private static OAEPParameterSpec approvedSha256Specification() {
        MGF1ParameterSpec mask =
                new MGF1ParameterSpec("SHA-256");

        return new OAEPParameterSpec(
                "SHA-256",
                "MGF1",
                mask,
                PSource.PSpecified.DEFAULT);
    }

    /** Compile-time concatenation produces exactly SHA-256 for test25. */
    private static String approvedDigestName() {
        return "SHA-" + "256";
    }

    /** Called by test25 with its approved digest value. */
    private static MGF1ParameterSpec newMaskInHelper(String digest) {
        return new MGF1ParameterSpec(digest);
    }

    /**
     * Called by test25 with a mask prepared for this exact digest.
     * AlgorithmParameterSpec is an alias type, not a new parameter object.
     */
    private static OAEPParameterSpec assembleInHelper(
            String digest,
            AlgorithmParameterSpec mask) {
        return new OAEPParameterSpec(
                digest,
                "MGF1",
                mask,
                PSource.PSpecified.DEFAULT);
    }

    /** Actual constrained API finding location for test26. */
    private static OAEPParameterSpec specificationWithRejectedMgfInHelper() {
        MGF1ParameterSpec mask =
                new MGF1ParameterSpec("SHA-256");

        return new OAEPParameterSpec("SHA-256", "MGF2", mask, PSource.PSpecified.DEFAULT); // CC: GENERAL/InvalidValue "MGF2"
    }

    private static final class SpecHolder {
        private String digest;
        private AlgorithmParameterSpec mask;
        private PSource source;
        private OAEPParameterSpec specification;
    }
}