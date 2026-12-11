package com.example.crypto;

import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidParameterException;
import java.security.KeyStore;
import java.security.cert.CertPathParameters;
import java.security.cert.CertSelector;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CertSelector;
import java.util.HashSet;
import java.util.Set;
import javax.net.ssl.CertPathTrustManagerParameters;

/**
 * 30 static-analysis source fixtures for
 * java.security.cert.PKIXBuilderParameters.
 *
 * These are source fixtures, not a runnable JUnit suite.
 * Target: Java 17.
 * DO NOT use deliberately noncompliant cases in production.
 *
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Inspected PKIXBuilderParameters rule:
 * - c1: PKIXBuilderParameters(keystore, targetConstraints).
 * - c2: PKIXBuilderParameters(trustAnchors, targetConstraints).
 * - Con := c1 | c2.
 * - ORDER: Con.
 * - REQUIRES: generatedKeyStore[keystore].
 * - ENSURES: generatedCertPathParameters[this].
 * - No value constraints or NEGATES predicates.
 *
 * Overload interpretation:
 * - c1 binds keystore and requires its generatedKeyStore provenance.
 * - c2 binds trustAnchors, not keystore. Do not apply generatedKeyStore
 *   to the Set argument.
 * - The rule's generatedTrustAnchor requirement is commented out.
 * - Getters, setters and clone() are not modeled events or predicate
 *   producers in this rule.
 * - Construction completes the lifecycle; build() is not required.
 *
 * Supporting rules inspected at the same revision:
 * - KeyStore: Get, Load, ((GetEntry?, GetKey) | (SetEntry, Store))*.
 *   A compliant Load supplies generatedKeyStore[this].
 *   PKCS12 and JKS are permitted types.
 * - CertPathTrustManagerParameters: Con.
 *   Requires generatedCertPathParameters[params].
 *
 * Intended diagnostic classification:
 * - Missing generatedKeyStore -> KEY_MATERIAL/ImproperGenerated.
 * - Missing generatedCertPathParameters -> GENERAL/ImproperGenerated.
 * - KeyStore Get without Load -> API_MISUSE/IncompleteOperation.
 *   This is a supporting KeyStore finding, not a PKIXBuilderParameters
 *   incomplete-operation finding.
 *
 * JCA distinctions:
 * - Anchor sets must be non-null and nonempty.
 * - The KeyStore constructor requires an initialized store containing
 *   at least one trusted X509Certificate certificate entry.
 * - A null target selector is accepted; it means no target constraints.
 * - The default maximum path length is 5.
 * - setMaxPathLength(-1) removes the configured maximum.
 * - Values below -1 throw InvalidParameterException.
 * - Revocation checking is enabled by default.
 * - Runtime rejection alone is not a finding under these CrySL rules.
 *
 * Analysis and input assumptions:
 * - Numbered methods are independent fixture entry points.
 * - Helpers are analyzed in their callers' contexts.
 * - Aliases, fresh holder fields and stated branch relationships are
 *   tracked accurately.
 * - Streams are caller-owned and contain correctly formatted stores
 *   with at least one trusted X509Certificate certificate entry.
 * - Passwords are correct caller-provided char arrays, neither
 *   hard-coded nor String-derived.
 * - Anchor sets and individual anchors are valid runtime inputs,
 *   except in explicitly identified rejection fixtures.
 * - External stores and parameters are usable but have no supplied
 *   analyzer-proven predicates.
 * - JDK implementation bodies are library code, not extra fixtures.
 * - No extra summary transfers generatedCertPathParameters to clone()
 *   results; fixture 30 depends on this explicit modeling assumption.
 *
 * ISSUE and NO ISSUE concern the inspected rules, not general security,
 * successful certificate-path construction or runtime correctness.
 * CC annotations identify intended primary findings, not exact counts.
 * Overload applicability, exception paths, clone modeling and analysis
 * precision require scanner validation.
 *
 * Compilation, execution and scanner validation were not performed.
 */
public class PKIXBuilderParametersTests {

    // =========================================================================
    // SECTION 1: CONSTRUCTORS AND CONSTRUCTOR-ONLY LIFECYCLE
    // =========================================================================

    /** 01. Loaded PKCS12 store supplies the required provenance - NO ISSUE. */
    public PKIXBuilderParameters test01LoadedPkcs12Store(
            InputStream input,
            char[] password,
            CertSelector selector)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(input, password);

        return new PKIXBuilderParameters(store, selector);
    }

    /** 02. Loaded JKS store supplies the required provenance - NO ISSUE. */
    public PKIXBuilderParameters test02LoadedJksStore(
            InputStream input,
            char[] password,
            CertSelector selector)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("JKS");
        store.load(input, password);

        return new PKIXBuilderParameters(store, selector);
    }

    /**
     * 03. Null target constraints with a proven loaded store - NO ISSUE.
     * JCA accepts null; the rule imposes no selector-value constraint.
     */
    public PKIXBuilderParameters test03NullTargetConstraints(
            InputStream input,
            char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore store = loadPkcs12TrustStore(input, password);

        return new PKIXBuilderParameters(store, null);
    }

    /**
     * 04. Valid external trust-anchor set - NO ISSUE.
     * The set overload has no active generatedTrustAnchor requirement.
     */
    public PKIXBuilderParameters test04TrustAnchorSetConstructor(
            Set<TrustAnchor> trustAnchors,
            CertSelector selector)
            throws InvalidAlgorithmParameterException {
        return new PKIXBuilderParameters(trustAnchors, selector);
    }

    /**
     * 05. Singleton anchor set and an empty X509 selector - NO ISSUE.
     * The selector is accepted, but may provide insufficient search
     * criteria for a later certificate-path builder.
     */
    public PKIXBuilderParameters test05SingletonAnchorAndX509Selector(
            TrustAnchor trustedAnchor)
            throws InvalidAlgorithmParameterException {
        return new PKIXBuilderParameters(
                Set.of(trustedAnchor),
                new X509CertSelector());
    }

    /**
     * 06. Modify the supplied set after construction - NO ISSUE.
     * JCA defensively copies the set; clearing this copy does not clear
     * the parameters' stored trust-anchor set.
     */
    public PKIXBuilderParameters test06DefensiveAnchorSetCopy(
            Set<TrustAnchor> trustAnchors,
            CertSelector selector)
            throws InvalidAlgorithmParameterException {
        Set<TrustAnchor> mutableAnchors = new HashSet<>(trustAnchors);

        PKIXBuilderParameters parameters =
                new PKIXBuilderParameters(mutableAnchors, selector);

        mutableAnchors.clear();
        return parameters;
    }

    /**
     * 07. Construct and discard parameters - NO ISSUE.
     * No getter, configuration call or build operation is mandatory.
     */
    public void test07ConstructorWithoutFurtherUse(
            Set<TrustAnchor> trustAnchors,
            CertSelector selector)
            throws InvalidAlgorithmParameterException {
        new PKIXBuilderParameters(trustAnchors, selector);
    }

    /**
     * 08. Reuse one loaded store for two independent objects - NO ISSUE.
     * Each constructor completes its own parameters object's lifecycle.
     * generatedKeyStore is not consumed by the first constructor.
     */
    public PKIXBuilderParameters[] test08TwoObjectsFromOneLoadedStore(
            InputStream input,
            char[] password,
            CertSelector firstSelector,
            CertSelector secondSelector)
            throws GeneralSecurityException, IOException {
        KeyStore store = loadPkcs12TrustStore(input, password);

        PKIXBuilderParameters first =
                new PKIXBuilderParameters(store, firstSelector);

        PKIXBuilderParameters second =
                new PKIXBuilderParameters(store, secondSelector);

        return new PKIXBuilderParameters[] {first, second};
    }

    // =========================================================================
    // SECTION 2: GETTERS, SETTERS AND RUNTIME-ONLY BOUNDARIES
    // =========================================================================

    /**
     * 09. Repeated metadata getters - NO ISSUE.
     * Getters are not modeled lifecycle events.
     */
    public int[] test09RepeatedGetters(
            Set<TrustAnchor> trustAnchors,
            CertSelector selector)
            throws InvalidAlgorithmParameterException {
        PKIXBuilderParameters parameters =
                new PKIXBuilderParameters(trustAnchors, selector);

        return new int[] {
                parameters.getMaxPathLength(),
                parameters.getMaxPathLength()
        };
    }

    /**
     * 10. Inspect the JCA defaults - NO ISSUE.
     * Maximum path length defaults to 5; revocation defaults to enabled.
     */
    public boolean test10DefaultSettings(
            Set<TrustAnchor> trustAnchors,
            CertSelector selector)
            throws InvalidAlgorithmParameterException {
        PKIXBuilderParameters parameters =
                new PKIXBuilderParameters(trustAnchors, selector);

        return parameters.getMaxPathLength() == 5
                && parameters.isRevocationEnabled();
    }

    /**
     * 11. Configure an unconstrained maximum path length - NO ISSUE.
     * JCA accepts -1; the pinned rule does not constrain this setting.
     */
    public PKIXBuilderParameters test11UnconstrainedMaximumPathLength(
            Set<TrustAnchor> trustAnchors,
            CertSelector selector)
            throws InvalidAlgorithmParameterException {
        PKIXBuilderParameters parameters =
                new PKIXBuilderParameters(trustAnchors, selector);

        parameters.setMaxPathLength(-1);
        return parameters;
    }

    /** 12. Configure maximum path length zero - NO ISSUE. */
    public PKIXBuilderParameters test12ZeroMaximumPathLength(
            Set<TrustAnchor> trustAnchors,
            CertSelector selector)
            throws InvalidAlgorithmParameterException {
        PKIXBuilderParameters parameters =
                new PKIXBuilderParameters(trustAnchors, selector);

        parameters.setMaxPathLength(0);
        return parameters;
    }

    /**
     * 13. Runtime-rejected maximum path length - NO ISSUE under these rules.
     * JCA throws InvalidParameterException for -2.
     * Do not invent a CC InvalidValue finding for an unmodeled setter.
     */
    public boolean test13InvalidMaximumPathLengthRejected(
            Set<TrustAnchor> trustAnchors,
            CertSelector selector)
            throws InvalidAlgorithmParameterException {
        PKIXBuilderParameters parameters =
                new PKIXBuilderParameters(trustAnchors, selector);

        try {
            parameters.setMaxPathLength(-2);
            return false;
        } catch (InvalidParameterException expected) {
            return true;
        }
    }

    /**
     * 14. Disable provider-default revocation checking - NO ISSUE under
     * the inspected rules.
     * This security-relevant setting is outside their constraints.
     * The label is not a recommendation to disable revocation checking.
     */
    public PKIXBuilderParameters test14RevocationSettingOutsideRuleScope(
            Set<TrustAnchor> trustAnchors,
            CertSelector selector)
            throws InvalidAlgorithmParameterException {
        PKIXBuilderParameters parameters =
                new PKIXBuilderParameters(trustAnchors, selector);

        parameters.setRevocationEnabled(false);
        return parameters;
    }

    /**
     * 15. Repeated target-selector configuration, ending with null -
     * NO ISSUE.
     * These setters do not introduce additional modeled constructor events.
     */
    public PKIXBuilderParameters test15RepeatedTargetConfiguration(
            Set<TrustAnchor> trustAnchors,
            CertSelector selector)
            throws InvalidAlgorithmParameterException {
        PKIXBuilderParameters parameters =
                new PKIXBuilderParameters(trustAnchors, selector);

        parameters.setTargetCertConstraints(selector);
        parameters.setTargetCertConstraints(null);

        return parameters;
    }

    /**
     * 16. Empty anchor set - NO ISSUE under the inspected CrySL rules.
     * JCA rejects it with InvalidAlgorithmParameterException.
     * This runtime condition is not a value constraint in the pinned rule.
     */
    public boolean test16EmptyTrustAnchorSetRejected(
            CertSelector selector) {
        try {
            new PKIXBuilderParameters(Set.<TrustAnchor>of(), selector);
            return false;
        } catch (InvalidAlgorithmParameterException expected) {
            return true;
        }
    }

    /**
     * 17. Null anchor set - NO ISSUE under the inspected CrySL rules.
     * JCA throws NullPointerException.
     * The typed variable selects the Set overload unambiguously.
     */
    public boolean test17NullTrustAnchorSetRejected(
            CertSelector selector)
            throws InvalidAlgorithmParameterException {
        Set<TrustAnchor> trustAnchors = null;

        try {
            new PKIXBuilderParameters(trustAnchors, selector);
            return false;
        } catch (NullPointerException expected) {
            return true;
        }
    }

    // =========================================================================
    // SECTION 3: ALIASES, HELPERS, FIELDS, BRANCHES AND LOOPS
    // =========================================================================

    /**
     * 18. KeyStore alias preserves loaded-store provenance - NO ISSUE.
     * Both references identify the same loaded object.
     */
    public PKIXBuilderParameters test18LoadedStoreAlias(
            InputStream input,
            char[] password,
            CertSelector selector)
            throws GeneralSecurityException, IOException {
        KeyStore original = loadPkcs12TrustStore(input, password);
        KeyStore alias = original;

        return new PKIXBuilderParameters(alias, selector);
    }

    /**
     * 19. Return parameters constructed inside a compliant helper -
     * NO ISSUE.
     * Both the store loading and the actual constructor are in the helper.
     */
    public PKIXBuilderParameters test19HelperConstructedParameters(
            InputStream input,
            char[] password,
            CertSelector selector)
            throws GeneralSecurityException, IOException {
        return createLoadedParameters(input, password, selector);
    }

    /**
     * 20. Loaded store stored in a fresh holder field - NO ISSUE.
     * Field storage preserves the required object provenance.
     */
    public PKIXBuilderParameters test20FieldStoredKeyStore(
            InputStream input,
            char[] password,
            CertSelector selector)
            throws GeneralSecurityException, IOException {
        StoreHolder holder = new StoreHolder();
        holder.store = loadPkcs12TrustStore(input, password);

        return new PKIXBuilderParameters(holder.store, selector);
    }

    /**
     * 21. Both branches load a store before construction - NO ISSUE.
     * Every path reaching the constructor supplies generatedKeyStore.
     */
    public PKIXBuilderParameters test21BothBranchesLoaded(
            InputStream firstInput,
            InputStream secondInput,
            char[] password,
            CertSelector selector,
            boolean useFirst)
            throws GeneralSecurityException, IOException {
        KeyStore store;

        if (useFirst) {
            store = loadPkcs12TrustStore(firstInput, password);
        } else {
            store = loadPkcs12TrustStore(secondInput, password);
        }

        return new PKIXBuilderParameters(store, selector);
    }

    /**
     * 22. Optional loop constructing independent parameters - NO ISSUE.
     * Zero iterations create no parameters object; each created object
     * completes ORDER Con with its own constructor.
     */
    public PKIXBuilderParameters[] test22OptionalConstructionLoop(
            InputStream input,
            char[] password,
            CertSelector selector,
            int count)
            throws GeneralSecurityException, IOException {
        if (count < 0) {
            throw new IllegalArgumentException("count must be nonnegative");
        }

        KeyStore store = loadPkcs12TrustStore(input, password);

        PKIXBuilderParameters[] parameters =
                new PKIXBuilderParameters[count];

        for (int i = 0; i < count; i++) {
            parameters[i] = new PKIXBuilderParameters(store, selector);
        }

        return parameters;
    }

    // =========================================================================
    // SECTION 4: MISSING generatedKeyStore PROVENANCE
    // =========================================================================

    /**
     * 23. External store without analyzer-proven loading - ISSUE.
     * Assume the store is actually initialized and usable.
     * Missing provenance is not proof that its trusted entries are unsafe.
     */
    public PKIXBuilderParameters test23UnprovenExternalStore(
            KeyStore externalStore,
            CertSelector selector)
            throws GeneralSecurityException {
        return new PKIXBuilderParameters(externalStore, selector); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 24. Object alias does not establish missing provenance - ISSUE.
     * Recovering the same external store through a cast does not load it
     * or supply generatedKeyStore.
     */
    public PKIXBuilderParameters test24UnprovenStoreThroughObjectAlias(
            KeyStore externalStore,
            CertSelector selector)
            throws GeneralSecurityException {
        Object objectAlias = externalStore;
        KeyStore recovered = (KeyStore) objectAlias;

        return new PKIXBuilderParameters(recovered, selector); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 25. Unproven external store passed to a constructor helper - ISSUE.
     * The CC annotation is on the actual constructor in that helper,
     * not on this ordinary helper invocation.
     */
    public PKIXBuilderParameters test25UnprovenStoreInHelper(
            KeyStore externalStore,
            CertSelector selector)
            throws GeneralSecurityException {
        return createParametersFromUnprovenStore(externalStore, selector);
    }

    /**
     * 26. Obtain a store but omit load() - ISSUE.
     * Supporting KeyStore lifecycle is incomplete, and the parameters
     * constructor lacks generatedKeyStore.
     * JCA also rejects the uninitialized store with KeyStoreException.
     * Source-level reporting depends on scanner exception modeling.
     */
    public PKIXBuilderParameters test26StoreWithoutLoad(
            CertSelector selector)
            throws GeneralSecurityException {
        KeyStore store = KeyStore.getInstance("PKCS12"); // CC: API_MISUSE/IncompleteOperation "java.security.KeyStore"

        return new PKIXBuilderParameters(store, selector); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 27. Conditionally omit loading - ISSUE when initialize is false.
     * That path has an incomplete KeyStore lifecycle and missing provenance.
     * The true path, after successful loading of the assumed valid input,
     * has NO ISSUE.
     */
    public PKIXBuilderParameters test27ConditionalStoreLoading(
            InputStream input,
            char[] password,
            CertSelector selector,
            boolean initialize)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12"); // CC: API_MISUSE/IncompleteOperation "java.security.KeyStore"

        if (initialize) {
            store.load(input, password);
        }

        return new PKIXBuilderParameters(store, selector); // CC: KEY_MATERIAL/ImproperGenerated
    }

    // =========================================================================
    // SECTION 5: generatedCertPathParameters PROPAGATION
    // =========================================================================

    /**
     * 28. Generated parameters passed through superclass/interface aliases
     * to CertPathTrustManagerParameters - NO ISSUE.
     * The references identify the same constructor-produced object.
     */
    public CertPathTrustManagerParameters test28GeneratedParametersAliases(
            InputStream input,
            char[] password,
            CertSelector selector)
            throws GeneralSecurityException, IOException {
        KeyStore store = loadPkcs12TrustStore(input, password);

        PKIXBuilderParameters parameters =
                new PKIXBuilderParameters(store, selector);

        PKIXParameters superclassAlias = parameters;
        CertPathParameters interfaceAlias = superclassAlias;

        return new CertPathTrustManagerParameters(interfaceAlias);
    }

    /**
     * 29. External parameters lack analyzer-proven construction - ISSUE.
     * This is a CertPathTrustManagerParameters requirement finding.
     * Assume the external parameters are otherwise valid runtime inputs.
     */
    public CertPathTrustManagerParameters test29UnprovenExternalParameters(
            PKIXBuilderParameters externalParameters) {
        return new CertPathTrustManagerParameters(externalParameters); // CC: GENERAL/ImproperGenerated
    }

    /**
     * 30. Clone result consumed without a predicate-transfer summary -
     * ISSUE under the stated application-only analysis assumptions.
     *
     * The original has generatedCertPathParameters. The clone is a distinct
     * object, and clone() is not a producer in the inspected rule.
     * With JDK bodies excluded and no additional summary, its provenance
     * is unproven at the wrapper constructor.
     *
     * JCA cloning is not inherently unsafe. A scanner analyzing the clone
     * implementation or supplying a suitable summary may report differently.
     */
    public CertPathTrustManagerParameters test30CloneWithoutSummary(
            Set<TrustAnchor> trustAnchors,
            CertSelector selector)
            throws InvalidAlgorithmParameterException {
        PKIXBuilderParameters original =
                new PKIXBuilderParameters(trustAnchors, selector);

        PKIXBuilderParameters copy =
                (PKIXBuilderParameters) original.clone();

        return new CertPathTrustManagerParameters(copy); // CC: GENERAL/ImproperGenerated
    }

    // =========================================================================
    // HELPERS: NOT ADDITIONAL NUMBERED FIXTURES
    // =========================================================================

    /**
     * Loads a fresh store and supplies generatedKeyStore - NO ISSUE.
     * The caller owns the input stream and supplies suitable store contents
     * and a non-hard-coded, non-String-derived password.
     */
    private static KeyStore loadPkcs12TrustStore(
            InputStream input,
            char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(input, password);

        return store;
    }

    /** Actual compliant construction for fixture 19 - NO ISSUE. */
    private static PKIXBuilderParameters createLoadedParameters(
            InputStream input,
            char[] password,
            CertSelector selector)
            throws GeneralSecurityException, IOException {
        KeyStore store = loadPkcs12TrustStore(input, password);

        return new PKIXBuilderParameters(store, selector);
    }

    /** Actual constructor finding location for fixture 25 - ISSUE. */
    private static PKIXBuilderParameters createParametersFromUnprovenStore(
            KeyStore externalStore,
            CertSelector selector)
            throws GeneralSecurityException {
        return new PKIXBuilderParameters(externalStore, selector); // CC: KEY_MATERIAL/ImproperGenerated
    }

    private static final class StoreHolder {
        private KeyStore store;
    }
}