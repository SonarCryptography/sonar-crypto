package com.example.crypto;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECGenParameterSpec;

/**
 * 30 static-analysis fixtures for java.security.spec.ECGenParameterSpec.
 *
 * These are source fixtures, not a runnable JUnit suite.
 * Do not use the intentionally policy-excluded cases in production.
 *
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Inspected rules:
 * https://github.com/SonarCryptography/Crypto-API-Rules/blob/c946670c5d7bff23d8c5bdd9706bf14a29283646/JavaCryptographicArchitecture/src/ECGenParameterSpec.crysl
 * https://github.com/SonarCryptography/Crypto-API-Rules/blob/c946670c5d7bff23d8c5bdd9706bf14a29283646/JavaCryptographicArchitecture/src/KeyPairGenerator.crysl
 *
 * ECGenParameterSpec rule:
 * - Models ECGenParameterSpec(String stdName).
 * - ORDER: Con.
 * - Constrains stdName to an explicit curve-name/OID allowlist.
 * - Has no REQUIRES predicate.
 * - Establishes preparedEC[this] following compliant construction.
 * - Does not model getName().
 *
 * Diagnostic mapping:
 * - stdName constraint violations: GENERAL/InvalidValue.
 * - Missing preparedEC at a consumer: GENERAL/ImproperGenerated.
 *
 * Important distinctions:
 * - Curve names are public configuration identifiers, not secret material.
 *   An approved hardcoded name is therefore not a hardcoded-key finding.
 * - The constructor stores a non-null name without resolving its curve.
 * - Unknown names can be constructed; provider validation occurs at use.
 * - A policy-excluded curve is not automatically cryptographically broken.
 * - Rule approval does not imply support by every provider.
 * - Brainpool and P-224 fixtures below only construct parameter holders.
 * - Key-generation success cases use P-256, P-384, and P-521.
 *
 * "NO ISSUE" means no intended violation of the inspected rules, not a
 * current deployment recommendation or a guarantee of scanner precision.
 *
 * All constructor arguments are non-null. The external specification in
 * fixture 30 is assumed runtime-valid but deliberately lacks analyzer proof.
 *
 * CC annotations identify intended primary diagnostics at API call sites.
 * Helpers, fields, aliases, and branches require adequate analyzer precision.
 * Conditional annotations apply only to the violating path. Additional
 * predicate cascades and exact diagnostic locations require validation.
 *
 * Requires JDK 8+. Standard OpenJDK 17 EC support is assumed for generation.
 * Compilation, execution, and scanner validation were not performed.
 */
public class ECGenParameterSpecTests {

    // =========================================================================
    // SECTION 1: ALLOWLISTED NAMES, OIDS, AND CONSTRUCTOR BEHAVIOR
    // =========================================================================

    /** 01. Canonical P-256 name - NO ISSUE. */
    public ECGenParameterSpec test01Secp256r1() {
        return new ECGenParameterSpec("secp256r1");
    }

    /** 02. Canonical P-384 name - NO ISSUE. */
    public ECGenParameterSpec test02Secp384r1() {
        return new ECGenParameterSpec("secp384r1");
    }

    /** 03. Canonical P-521 name - NO ISSUE. */
    public ECGenParameterSpec test03Secp521r1() {
        return new ECGenParameterSpec("secp521r1");
    }

    /**
     * 04. Canonical P-224 name - NO ISSUE under the pinned policy.
     * Constructor approval does not establish provider support for generation.
     */
    public ECGenParameterSpec test04Secp224r1() {
        return new ECGenParameterSpec("secp224r1");
    }

    /**
     * 05. All four P-256 identifiers listed by the rule - NO ISSUE.
     * Spaces in the NIST and X9.62 aliases are intentional.
     */
    public ECGenParameterSpec[] test05AllApprovedP256Identifiers() {
        return new ECGenParameterSpec[] {
                new ECGenParameterSpec("secp256r1"),
                new ECGenParameterSpec("NIST P-256"),
                new ECGenParameterSpec("X9.62 prime256v1"),
                new ECGenParameterSpec("1.2.840.10045.3.1.7")
        };
    }

    /**
     * 06. Approved NIST aliases and OIDs for P-224, P-384, and P-521.
     * NO ISSUE. These are explicitly listed identifiers, not inferred aliases.
     */
    public ECGenParameterSpec[] test06OtherApprovedNistAliasesAndOids() {
        return new ECGenParameterSpec[] {
                new ECGenParameterSpec("NIST P-224"),
                new ECGenParameterSpec("1.3.132.0.33"),
                new ECGenParameterSpec("NIST P-384"),
                new ECGenParameterSpec("1.3.132.0.34"),
                new ECGenParameterSpec("NIST P-521"),
                new ECGenParameterSpec("1.3.132.0.35")
        };
    }

    /**
     * 07. Every Brainpool curve name listed by the rule - NO ISSUE.
     * This fixture does not request provider-specific key generation.
     */
    public ECGenParameterSpec[] test07AllApprovedBrainpoolNames() {
        return new ECGenParameterSpec[] {
                new ECGenParameterSpec("brainpoolP224r1"),
                new ECGenParameterSpec("brainpoolP256r1"),
                new ECGenParameterSpec("brainpoolP320r1"),
                new ECGenParameterSpec("brainpoolP384r1"),
                new ECGenParameterSpec("brainpoolP512r1")
        };
    }

    /**
     * 08. Every Brainpool OID listed by the rule - NO ISSUE.
     * The OIDs correspond to the r1 curves in fixture 07.
     */
    public ECGenParameterSpec[] test08AllApprovedBrainpoolOids() {
        return new ECGenParameterSpec[] {
                new ECGenParameterSpec("1.3.36.3.3.2.8.1.1.5"),
                new ECGenParameterSpec("1.3.36.3.3.2.8.1.1.7"),
                new ECGenParameterSpec("1.3.36.3.3.2.8.1.1.9"),
                new ECGenParameterSpec("1.3.36.3.3.2.8.1.1.11"),
                new ECGenParameterSpec("1.3.36.3.3.2.8.1.1.13")
        };
    }

    /**
     * 09. Construct and discard an approved holder - NO ISSUE.
     * ORDER Con does not require a getter or downstream consumer.
     */
    public void test09ConstructionWithoutFurtherCalls() {
        new ECGenParameterSpec("secp256r1");
    }

    /**
     * 10. Local/interface aliases and repeated getName calls - NO ISSUE.
     * All references identify the same holder; getters are unmodeled.
     */
    public boolean test10AliasesAndRepeatedNameReads() {
        ECGenParameterSpec original = new ECGenParameterSpec("secp256r1");
        ECGenParameterSpec alias = original;
        AlgorithmParameterSpec genericAlias = alias;
        ECGenParameterSpec recovered =
                (ECGenParameterSpec) genericAlias;

        return original == recovered
                && "secp256r1".equals(alias.getName())
                && alias.getName().equals(recovered.getName())
                && original.getName().equals(recovered.getName());
    }

    /** 11. Approved construction in a factory helper - NO ISSUE. */
    public ECGenParameterSpec test11ApprovedSpecificationFromHelper() {
        return approvedSpecification();
    }

    // =========================================================================
    // SECTION 2: POLICY-EXCLUDED CURVES AND IDENTIFIERS
    // =========================================================================

    /**
     * 12. Legacy 192-bit prime curve.
     * The holder accepts the name, but the pinned policy excludes it.
     */
    public ECGenParameterSpec test12ExcludedSecp192r1() {
        return new ECGenParameterSpec("secp192r1"); // CC: GENERAL/InvalidValue "secp192r1"
    }

    /** 13. Legacy 160-bit prime curve is outside the allowlist. */
    public ECGenParameterSpec test13ExcludedSecp160r1() {
        return new ECGenParameterSpec("secp160r1"); // CC: GENERAL/InvalidValue "secp160r1"
    }

    /**
     * 14. secp256k1 is outside the pinned allowlist.
     * POLICY FINDING, not a claim that every use of this curve is broken.
     */
    public ECGenParameterSpec test14ExcludedSecp256k1() {
        return new ECGenParameterSpec("secp256k1"); // CC: GENERAL/InvalidValue "secp256k1"
    }

    /**
     * 15. The secp256k1 OID is also outside the allowlist.
     * Using an OID does not bypass the curve-selection constraint.
     */
    public ECGenParameterSpec test15ExcludedSecp256k1Oid() {
        return new ECGenParameterSpec("1.3.132.0.10"); // CC: GENERAL/InvalidValue "1.3.132.0.10"
    }

    /**
     * 16. Brainpool's t1 variant is not listed.
     * Approval of brainpoolP256r1 does not approve brainpoolP256t1.
     */
    public ECGenParameterSpec test16ExcludedBrainpoolT1Variant() {
        return new ECGenParameterSpec("brainpoolP256t1"); // CC: GENERAL/InvalidValue "brainpoolP256t1"
    }

    /**
     * 17. A 283-bit binary-field curve is outside the allowlist.
     * The rule is a name whitelist, not merely a minimum-bit-length check.
     */
    public ECGenParameterSpec test17ExcludedBinaryFieldCurve() {
        return new ECGenParameterSpec("sect283r1"); // CC: GENERAL/InvalidValue "sect283r1"
    }

    /**
     * 18. Bare prime256v1 alias is not listed.
     * The rule explicitly lists "X9.62 prime256v1" instead.
     * Provider recognition of another spelling does not change this policy.
     */
    public ECGenParameterSpec test18BarePrime256v1Alias() {
        return new ECGenParameterSpec("prime256v1"); // CC: GENERAL/InvalidValue "prime256v1"
    }

    /**
     * 19. Short P-256 spelling is not listed.
     * Contrast with the explicitly approved "NIST P-256" spelling.
     */
    public ECGenParameterSpec test19ShortP256Alias() {
        return new ECGenParameterSpec("P-256"); // CC: GENERAL/InvalidValue "P-256"
    }

    /**
     * 20. Unknown, non-null name.
     * Construction stores the string; it does not perform provider lookup.
     * The name nevertheless violates the pinned constraint immediately.
     */
    public ECGenParameterSpec test20UnknownCurveName() {
        return new ECGenParameterSpec("FixtureUnknownCurve"); // CC: GENERAL/InvalidValue "FixtureUnknownCurve"
    }

    // =========================================================================
    // SECTION 3: DATAFLOW, FIELDS, BRANCHES, AND LOOPS
    // =========================================================================

    /**
     * 21. Compile-time concatenation produces an approved name - NO ISSUE.
     * The resulting identifier is exactly secp256r1.
     */
    public ECGenParameterSpec test21ApprovedConstantExpression() {
        String curveName = "secp" + "256" + "r1";
        return new ECGenParameterSpec(curveName);
    }

    /**
     * 22. An excluded name is returned by a scalar helper.
     * The finding belongs to the constructor that consumes that name.
     */
    public ECGenParameterSpec test22ExcludedNameReturnedByHelper() {
        String curveName = excludedCurveName();

        return new ECGenParameterSpec(curveName); // CC: GENERAL/InvalidValue "secp192r1"
    }

    /**
     * 23. An excluded name flows through a holder field.
     * Field assignment is not the constrained API event; construction is.
     */
    public ECGenParameterSpec test23ExcludedNameStoredInField() {
        CurveConfiguration configuration = new CurveConfiguration();
        configuration.curveName = "secp192r1";

        return new ECGenParameterSpec(configuration.curveName); // CC: GENERAL/InvalidValue "secp192r1"
    }

    /** 24. Both name-selection branches are approved - NO ISSUE. */
    public ECGenParameterSpec test24BothBranchesApproved(boolean useP384) {
        String curveName = useP384 ? "secp384r1" : "secp256r1";

        return new ECGenParameterSpec(curveName);
    }

    /**
     * 25. One branch selects a policy-excluded curve.
     * The annotation applies only when useExcludedCurve is true.
     */
    public ECGenParameterSpec test25ApprovedAndExcludedBranches(
            boolean useExcludedCurve) {
        String curveName = useExcludedCurve
                ? "secp256k1"
                : "secp256r1";

        return new ECGenParameterSpec(curveName); // CC: GENERAL/InvalidValue "secp256k1"
    }

    /**
     * 26. An excluded scalar is overwritten before construction - NO ISSUE.
     * No parameter holder was constructed from the discarded value.
     */
    public ECGenParameterSpec test26ExcludedNameOverwrittenBeforeUse() {
        String curveName = "secp192r1";
        curveName = "secp256r1";

        return new ECGenParameterSpec(curveName);
    }

    /**
     * 27. A possibly empty loop creates separate approved holders - NO ISSUE.
     * Each constructor completes its own lifecycle. Zero iterations create
     * no object requiring any follow-up operation.
     */
    public ECGenParameterSpec[] test27OptionalConstructionLoop(int count) {
        if (count < 0) {
            throw new IllegalArgumentException("count must not be negative");
        }

        ECGenParameterSpec[] specifications =
                new ECGenParameterSpec[count];

        for (int i = 0; i < count; i++) {
            specifications[i] = new ECGenParameterSpec("secp256r1");
        }

        return specifications;
    }

    // =========================================================================
    // SECTION 4: preparedEC PROPAGATION TO KeyPairGenerator
    // =========================================================================

    /**
     * 28. Approved P-256 specification, interface alias, and explicit RNG.
     * NO ISSUE. Construction supplies preparedEC, and the generator follows
     * exactly Get, Init, Gen.
     */
    public KeyPair test28ApprovedP256KeyGeneration()
            throws GeneralSecurityException {
        ECGenParameterSpec specification =
                new ECGenParameterSpec("secp256r1");
        AlgorithmParameterSpec alias = specification;

        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(alias, new SecureRandom());

        return generator.generateKeyPair();
    }

    /**
     * 29. Approved P-384 and P-521 named-specification generation - NO ISSUE.
     *
     * The rule's EC keysize={256} restriction concerns the keysize variable
     * bound by initialize(int, ...). These named-specification calls instead
     * bind params and require preparedEC. They do not supply an integer
     * keysize argument from which to derive a 384/521 size finding.
     *
     * Each independent generator is initialized and used exactly once.
     */
    public KeyPair[] test29ApprovedP384AndP521KeyGeneration()
            throws GeneralSecurityException {
        ECGenParameterSpec p384 =
                new ECGenParameterSpec("secp384r1");
        ECGenParameterSpec p521 =
                new ECGenParameterSpec("secp521r1");

        KeyPairGenerator first = KeyPairGenerator.getInstance("EC");
        first.initialize(p384);

        KeyPairGenerator second = KeyPairGenerator.getInstance("EC");
        second.initialize(p521);

        return new KeyPair[] {
                first.generateKeyPair(),
                second.generateKeyPair()
        };
    }

    /**
     * 30. External specification lacks analyzer-proven preparedEC.
     * Assume it is non-null and contains a provider-supported curve name.
     *
     * Missing provenance is not proof that its curve is insecure. The
     * finding belongs to the consuming generator's initialize call, not
     * to getName or to the external argument declaration.
     */
    public KeyPair test30UnprovenExternalSpecification(
            ECGenParameterSpec unprovenSpecification)
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");

        generator.initialize(unprovenSpecification); // CC: GENERAL/ImproperGenerated

        return generator.generateKeyPair();
    }

    // =========================================================================
    // HELPERS: NOT ADDITIONAL NUMBERED FIXTURES
    // =========================================================================

    /** Approved constructor used by fixture 11. */
    private static ECGenParameterSpec approvedSpecification() {
        return new ECGenParameterSpec("secp256r1");
    }

    /** Fixture 22 checks this value at its actual ECGenParameterSpec call. */
    private static String excludedCurveName() {
        return "secp192r1";
    }

    private static final class CurveConfiguration {
        private String curveName;
    }
}