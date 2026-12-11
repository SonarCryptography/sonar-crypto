package com.example.crypto;

import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.Set;

/**
 * 30 static-analysis source fixtures for java.security.cert.PKIXParameters.
 *
 * These are independent source fixtures, not a runnable JUnit suite.
 * Target: Java 17.
 * Do not use intentionally noncompliant examples in production.
 *
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Inspected rules:
 * - JavaCryptographicArchitecture/src/PKIXParameters.crysl
 * - JavaCryptographicArchitecture/src/KeyStore.crysl
 *
 * PKIXParameters rule:
 * - c1 models PKIXParameters(keyStore), binding a java.security.KeyStore.
 * - c2 models PKIXParameters(_) using a wildcard argument.
 * - Con := c1 | c2
 * - ORDER: Con
 * - REQUIRES: generatedKeyStore[keyStore]
 * - ENSURES: generatedCertPathParameters[this]
 * - There is no CONSTRAINTS section and no FORBIDDEN section.
 *
 * Overload distinctions:
 * - The KeyStore constructor binds keyStore and requires its generated
 *   predicate at construction.
 * - The Set<TrustAnchor> constructor is wildcard-modeled. It does not bind
 *   keyStore and has no declared predicate on the set or its TrustAnchors.
 * - A normally completed, compliant constructor reaches an accepting state.
 * - No setter, validation call, getter, or cleanup operation is mandatory.
 * - Setters, getters, and clone() are not modeled PKIXParameters events.
 * - Repeated setters therefore do not violate this rule's ORDER.
 * - clone() is not declared as a producer of generatedCertPathParameters
 *   for the returned copy.
 *
 * Supporting KeyStore preparation:
 * - getInstance("PKCS12") and getInstance("JKS") use allowlisted types.
 * - A successful modeled load establishes generatedKeyStore[this].
 * - Get, Load is an accepting KeyStore lifecycle.
 * - setCertificateEntry is not the modeled SetEntry event: the latter
 *   models setEntry. These fixtures therefore do not introduce a mandatory
 *   Store event by calling setCertificateEntry.
 * - An empty loaded store can satisfy the modeled generation requirement;
 *   certificate-entry presence is not a constraint in these two rules.
 *
 * CC annotation mapping:
 * - Missing generatedKeyStore: KEY_MATERIAL/ImproperGenerated.
 * - Disallowed KeyStore type: GENERAL/InvalidValue.
 *   The constrained rule object is named type, not algorithm.
 * - Missing mandatory KeyStore Load:
 *   API_MISUSE/IncompleteOperation "java.security.KeyStore".
 *
 * Scope and input assumptions:
 * - Each numbered public method is an independent fixture entry point.
 * - Private helpers are analyzed in their callers' contexts.
 * - Passwords are non-null, externally supplied char[] values, neither
 *   hardcoded nor derived from java.lang.String.
 * - trustedCa is a non-null, caller-selected X509Certificate suitable for
 *   installation as a trusted certificate entry.
 * - Except in explicitly runtime-invalid cases, anchor sets are non-null,
 *   nonempty, and contain valid non-null TrustAnchor objects.
 * - Supplied individual TrustAnchors are non-null.
 * - encodedTrustStore contains a valid PKCS12 store with at least one
 *   trusted X509Certificate entry, and password matches that store.
 * - External KeyStores are assumed runtime-initialized and populated with
 *   trusted X509Certificate entries, but deliberately lack visible
 *   generatedKeyStore proof at the isolated fixture boundary.
 * - Stock Java 17 support for PKCS12 and JKS is assumed.
 *
 * Label boundaries:
 * - NO ISSUE refers to the inspected CrySL rules, not general security,
 *   successful execution, or findings from other analyzers.
 * - Revocation, historical dates, policy choices, and trust-anchor
 *   authenticity are not validated by these rules.
 * - Tests12, 13, and 14 are intentionally runtime-invalid but have no
 *   corresponding violation in the inspected rule constraints.
 * - Negative examples can throw before subsequent source calls execute.
 * - No certificate-path validation is performed.
 * - Public keystore types, aliases, and policy identifiers are not secret
 *   key material; their hardcoding is not a hardcoded-key finding.
 *
 * CC annotations identify primary expected findings, not exact counts.
 * Invalid producers can cause downstream required-predicate failures.
 * Interprocedural, alias, field, branch, loop, and exception-path precision,
 * including diagnostic locations, requires scanner validation.
 *
 * Compilation, execution, and scanner validation were not performed.
 */
public class PKIXParametersTests {

    // =====================================================================
    // SECTION 1: BASIC COMPLIANT CASES — 01–06
    // =====================================================================

    /**
     * 01. Prepared PKCS12 store containing a trusted certificate — NO ISSUE.
     * Load establishes the required generatedKeyStore predicate.
     */
    public PKIXParameters test01PreparedPkcs12Store(
            char[] password,
            X509Certificate trustedCa)
            throws GeneralSecurityException, IOException {
        KeyStore store = preparedPkcs12TrustStore(password, trustedCa);
        return new PKIXParameters(store);
    }

    /** 02. Prepared JKS store — NO ISSUE. */
    public PKIXParameters test02PreparedJksStore(
            char[] password,
            X509Certificate trustedCa)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("JKS");
        store.load((InputStream) null, password);
        store.setCertificateEntry("fixture-ca", trustedCa);

        return new PKIXParameters(store);
    }

    /**
     * 03. Load a supplied trust store before construction — NO ISSUE.
     * The supplied contents must include a trusted X509Certificate entry;
     * merely containing a private-key entry is not the runtime assumption.
     */
    public PKIXParameters test03LoadEncodedTrustStore(
            InputStream encodedTrustStore,
            char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(encodedTrustStore, password);

        return new PKIXParameters(store);
    }

    /**
     * 04. Externally supplied nonempty trust-anchor set — NO ISSUE.
     * This overload has no declared trust-anchor-generation requirement.
     */
    public PKIXParameters test04SuppliedTrustAnchorSet(
            Set<TrustAnchor> anchors)
            throws GeneralSecurityException {
        return new PKIXParameters(anchors);
    }

    /**
     * 05. Wrap one supplied TrustAnchor in an immutable set — NO ISSUE.
     * No TrustAnchor construction or provenance claim is introduced here.
     */
    public PKIXParameters test05SingleSuppliedTrustAnchor(
            TrustAnchor anchor)
            throws GeneralSecurityException {
        return new PKIXParameters(Set.of(anchor));
    }

    /**
     * 06. Construct and discard the parameters — NO ISSUE.
     * Con alone is accepting; validation is not a mandatory terminal event.
     */
    public void test06ConstructionWithoutFurtherUse(
            Set<TrustAnchor> anchors)
            throws GeneralSecurityException {
        new PKIXParameters(anchors);
    }

    // =====================================================================
    // SECTION 2: UNMODELED SETTINGS AND RUNTIME EDGE CASES — 07–15
    // =====================================================================

    /**
     * 07. Disable the provider's default revocation mechanism — NO ISSUE
     * under the pinned rule.
     *
     * This setting has security consequences, but the rule does not
     * constrain it. NO ISSUE is not an endorsement of disabling revocation.
     */
    public PKIXParameters test07RevocationDisabled(
            Set<TrustAnchor> anchors)
            throws GeneralSecurityException {
        PKIXParameters parameters = new PKIXParameters(anchors);
        parameters.setRevocationEnabled(false);

        return parameters;
    }

    /**
     * 08. Repeat setters on one parameter object — NO ISSUE.
     * Neither setter is a modeled event; there is no setter-cardinality
     * restriction or additional constructor event.
     */
    public PKIXParameters test08RepeatedSetters(
            Set<TrustAnchor> anchors)
            throws GeneralSecurityException {
        PKIXParameters parameters = new PKIXParameters(anchors);

        parameters.setRevocationEnabled(false);
        parameters.setRevocationEnabled(true);
        parameters.setTrustAnchors(anchors);
        parameters.setTrustAnchors(anchors);

        return parameters;
    }

    /**
     * 09. Set a historical validation date — NO ISSUE under these rules.
     * The rule has no date constraint. This is not a claim that validating
     * a certificate path at this historical time is appropriate.
     */
    public PKIXParameters test09HistoricalValidationDate(
            Set<TrustAnchor> anchors)
            throws GeneralSecurityException {
        PKIXParameters parameters = new PKIXParameters(anchors);
        parameters.setDate(new Date(0L));
        parameters.getDate();

        return parameters;
    }

    /**
     * 10. Configure certificate-policy settings — NO ISSUE.
     * These setters and their values are outside the pinned rule's model.
     * No claim is made that a particular certificate path satisfies them.
     */
    public PKIXParameters test10PolicyConfiguration(
            Set<TrustAnchor> anchors)
            throws GeneralSecurityException {
        PKIXParameters parameters = new PKIXParameters(anchors);

        parameters.setInitialPolicies(Set.of("1.3.6.1.4.1.55555.1"));
        parameters.setExplicitPolicyRequired(true);
        parameters.setPolicyMappingInhibited(true);
        parameters.setAnyPolicyInhibited(true);
        parameters.setPolicyQualifiersRejected(false);

        return parameters;
    }

    /**
     * 11. Null values for optional settings — NO ISSUE.
     * Java permits these null values to select documented defaults or
     * remove optional settings. This does not include setTrustAnchors(null).
     */
    public PKIXParameters test11NullOptionalSettings(
            Set<TrustAnchor> anchors)
            throws GeneralSecurityException {
        PKIXParameters parameters = new PKIXParameters(anchors);

        parameters.setDate(null);
        parameters.setInitialPolicies(null);
        parameters.setTargetCertConstraints(null);
        parameters.setCertStores(null);
        parameters.setCertPathCheckers(null);
        parameters.setSigProvider(null);

        parameters.getTrustAnchors();
        parameters.isRevocationEnabled();
        parameters.getTargetCertConstraints();

        return parameters;
    }

    /**
     * 12. Empty trust-anchor set — NO ISSUE in the inspected CrySL rules,
     * but runtime-invalid.
     *
     * Java throws InvalidAlgorithmParameterException. The wildcard-modeled
     * overload has no nonempty-set constraint in PKIXParameters.crysl.
     */
    public PKIXParameters test12EmptyTrustAnchorSet()
            throws GeneralSecurityException {
        return new PKIXParameters(Set.<TrustAnchor>of());
    }

    /**
     * 13. Null trust-anchor set — NO ISSUE in the inspected CrySL rules,
     * but runtime-invalid.
     *
     * Java throws NullPointerException. The cast selects the Set overload;
     * an uncast new PKIXParameters(null) would be overload-ambiguous.
     */
    public PKIXParameters test13NullTrustAnchorSet()
            throws GeneralSecurityException {
        return new PKIXParameters((Set<TrustAnchor>) null);
    }

    /**
     * 14. Loaded but empty KeyStore — NO ISSUE in the inspected CrySL rules,
     * but runtime-invalid for PKIXParameters construction.
     *
     * Load establishes generatedKeyStore. Neither inspected rule requires
     * certificate entries, but Java rejects the absence of trust anchors
     * with InvalidAlgorithmParameterException.
     */
    public PKIXParameters test14EmptyLoadedKeyStore(
            char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load((InputStream) null, password);

        return new PKIXParameters(store);
    }

    /**
     * 15. Clone without a downstream predicate-requiring consumer — NO ISSUE.
     * clone() is not forbidden or an ORDER event in the pinned rule.
     *
     * This test does not assert that the rule establishes
     * generatedCertPathParameters for the returned copy.
     */
    public PKIXParameters test15CloneWithoutDownstreamConsumer(
            Set<TrustAnchor> anchors)
            throws GeneralSecurityException {
        PKIXParameters original = new PKIXParameters(anchors);
        return (PKIXParameters) original.clone();
    }

    // =====================================================================
    // SECTION 3: REQUIRED KEYSTORE GENERATION — 16–24
    // =====================================================================

    /**
     * 16. External KeyStore without visible preparation proof — ISSUE.
     * Runtime initialization and the Java type alone do not establish the
     * required predicate at this isolated analysis boundary.
     */
    public PKIXParameters test16UnprovenExternalKeyStore(
            KeyStore externalStore)
            throws GeneralSecurityException {
        return new PKIXParameters(externalStore); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 17. Acquire a KeyStore but never load it — ISSUE.
     * The supporting KeyStore lifecycle is incomplete, and the required
     * generatedKeyStore predicate is absent at parameter construction.
     * Java additionally rejects an uninitialized KeyStore.
     */
    public PKIXParameters test17MissingKeyStoreLoad()
            throws GeneralSecurityException {
        KeyStore store = KeyStore.getInstance("PKCS12"); // CC: API_MISUSE/IncompleteOperation "java.security.KeyStore"

        return new PKIXParameters(store); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 18. Construct parameters before the source-level Load — ISSUE.
     * A later Load cannot establish the predicate at an earlier call.
     *
     * Java throws at the constructor before reaching the subsequent Load.
     * No supporting incomplete-operation annotation is asserted for the
     * normal modeled source sequence that includes the later Load.
     */
    public PKIXParameters test18ConstructionBeforeLoad(
            char[] password,
            X509Certificate trustedCa)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12");

        PKIXParameters parameters = new PKIXParameters(store); // CC: KEY_MATERIAL/ImproperGenerated

        store.load((InputStream) null, password);
        store.setCertificateEntry("fixture-ca", trustedCa);

        return parameters;
    }

    /**
     * 19. Prepare one store but consume a different uninitialized store
     * — ISSUE.
     * Generation proof belongs to the prepared object, not every KeyStore.
     */
    public PKIXParameters test19DifferentStoreWasPrepared(
            char[] password,
            X509Certificate trustedCa)
            throws GeneralSecurityException, IOException {
        KeyStore prepared = preparedPkcs12TrustStore(password, trustedCa);
        KeyStore unprepared = KeyStore.getInstance("PKCS12"); // CC: API_MISUSE/IncompleteOperation "java.security.KeyStore"

        prepared.getType();

        return new PKIXParameters(unprepared); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 20. Supporting KeyStore uses a rejected type — ISSUE.
     * BKS is outside the pinned KeyStore allowlist. This is not a universal
     * claim that BKS is cryptographically insecure.
     *
     * The invalid producer cannot supply approved generatedKeyStore proof.
     * A stock Java installation can also reject the type during lookup.
     */
    public PKIXParameters test20RejectedKeyStoreType(
            char[] password,
            X509Certificate trustedCa)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("BKS"); // CC: GENERAL/InvalidValue "BKS"

        store.load((InputStream) null, password);
        store.setCertificateEntry("fixture-ca", trustedCa);

        return new PKIXParameters(store); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 21. Overwrite a prepared reference with an unproven external store
     * — ISSUE.
     * The constructor consumes the replacement object, not the prepared one.
     */
    public PKIXParameters test21PreparedStoreOverwritten(
            char[] password,
            X509Certificate trustedCa,
            KeyStore externalStore)
            throws GeneralSecurityException, IOException {
        KeyStore selected = preparedPkcs12TrustStore(password, trustedCa);
        selected = externalStore;

        return new PKIXParameters(selected); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 22. Pass an unproven store through a construction helper — ISSUE.
     * The CC annotation is on the actual constructor in the helper.
     */
    public PKIXParameters test22UnprovenStoreThroughHelper(
            KeyStore externalStore)
            throws GeneralSecurityException {
        return constructFromUnprovenStoreInHelper(externalStore);
    }

    /**
     * 23. Select a prepared or unproven store — ISSUE on the external branch.
     * The compliant branch consumes the visibly prepared store.
     * No incomplete KeyStore lifecycle is introduced for the prepared object.
     */
    public PKIXParameters test23MixedPreparationBranch(
            char[] password,
            X509Certificate trustedCa,
            KeyStore externalStore,
            boolean useExternal)
            throws GeneralSecurityException, IOException {
        KeyStore prepared = preparedPkcs12TrustStore(password, trustedCa);
        KeyStore selected = useExternal ? externalStore : prepared;

        return new PKIXParameters(selected); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 24. Skip Load on one branch — ISSUE when skipLoad is true.
     * That branch leaves the supporting lifecycle incomplete and consumes a
     * store lacking generatedKeyStore proof. The other branch is compliant.
     */
    public PKIXParameters test24ConditionalMissingLoad(
            char[] password,
            X509Certificate trustedCa,
            boolean skipLoad)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12"); // CC: API_MISUSE/IncompleteOperation "java.security.KeyStore"

        if (!skipLoad) {
            store.load((InputStream) null, password);
            store.setCertificateEntry("fixture-ca", trustedCa);
        }

        return new PKIXParameters(store); // CC: KEY_MATERIAL/ImproperGenerated
    }

    // =====================================================================
    // SECTION 4: COMPLEX COMPLIANT DATAFLOW — 25–30
    // =====================================================================

    /**
     * 25. Consume a local alias of the prepared KeyStore — NO ISSUE.
     * The alias refers to the same object whose Load established the predicate.
     */
    public PKIXParameters test25PreparedStoreAlias(
            char[] password,
            X509Certificate trustedCa)
            throws GeneralSecurityException, IOException {
        KeyStore store = preparedPkcs12TrustStore(password, trustedCa);
        KeyStore alias = store;

        return new PKIXParameters(alias);
    }

    /**
     * 26. Store and parameters flow through fields and aliases — NO ISSUE.
     * Field storage does not itself remove the prepared object's provenance.
     */
    public PKIXParameters test26FieldsAndAliases(
            char[] password,
            X509Certificate trustedCa)
            throws GeneralSecurityException, IOException {
        ParametersHolder holder = new ParametersHolder();
        holder.store = preparedPkcs12TrustStore(password, trustedCa);

        KeyStore storeAlias = holder.store;
        holder.parameters = new PKIXParameters(storeAlias);

        PKIXParameters parametersAlias = holder.parameters;
        parametersAlias.setRevocationEnabled(true);
        holder.parameters.getTrustAnchors();

        return holder.parameters;
    }

    /**
     * 27. Preparation and parameter construction occur in separate helpers
     * — NO ISSUE.
     * The constructor helper consumes the prepared object in its caller's
     * complete interprocedural trace.
     */
    public PKIXParameters test27PreparationAndConstructionAcrossHelpers(
            char[] password,
            X509Certificate trustedCa)
            throws GeneralSecurityException, IOException {
        KeyStore store = preparedPkcs12TrustStore(password, trustedCa);
        return constructFromPreparedStoreInHelper(store);
    }

    /**
     * 28. Both branches select an allowlisted KeyStore type — NO ISSUE.
     * Both paths load the acquired store and install a trusted certificate
     * before PKIXParameters construction.
     */
    public PKIXParameters test28ApprovedTypesOnBothBranches(
            char[] password,
            X509Certificate trustedCa,
            boolean useJks)
            throws GeneralSecurityException, IOException {
        String type = useJks ? "JKS" : "PKCS12";
        KeyStore store = KeyStore.getInstance(type);

        store.load((InputStream) null, password);
        store.setCertificateEntry("fixture-ca", trustedCa);

        return new PKIXParameters(store);
    }

    /**
     * 29. Overwrite an unproven external reference with a prepared store
     * before consumption — NO ISSUE.
     * No modeled constructor consumes the discarded external value.
     */
    public PKIXParameters test29ExternalReferenceOverwrittenWithPreparedStore(
            char[] password,
            X509Certificate trustedCa,
            KeyStore externalStore)
            throws GeneralSecurityException, IOException {
        KeyStore selected = externalStore;
        selected = preparedPkcs12TrustStore(password, trustedCa);

        return new PKIXParameters(selected);
    }

    /**
     * 30. Construct multiple independent parameter objects from one prepared
     * store in a loop — NO ISSUE.
     *
     * generatedKeyStore is not consumed by construction. Each iteration
     * constructs a new parameter object with its own accepting Con trace.
     * Zero iterations construct no PKIXParameters object.
     */
    public PKIXParameters[] test30MultipleParametersFromOneStore(
            char[] password,
            X509Certificate trustedCa,
            int count)
            throws GeneralSecurityException, IOException {
        if (count < 0) {
            throw new IllegalArgumentException("count must be nonnegative");
        }

        KeyStore store = preparedPkcs12TrustStore(password, trustedCa);
        PKIXParameters[] parameters = new PKIXParameters[count];

        for (int i = 0; i < count; i++) {
            parameters[i] = new PKIXParameters(store);
            parameters[i].setRevocationEnabled(true);
        }

        return parameters;
    }

    // =====================================================================
    // HELPERS — NOT ADDITIONAL NUMBERED FIXTURES
    // =====================================================================

    /**
     * Produces a modeled, loaded KeyStore and installs a trusted certificate
     * so that the KeyStore-based PKIXParameters constructor can also succeed
     * at runtime under the documented input assumptions.
     *
     * load(null, password) initializes an empty in-memory store.
     * setCertificateEntry then installs a trusted X509Certificate entry.
     * Certificate authenticity and trust suitability remain caller concerns.
     */
    private static KeyStore preparedPkcs12TrustStore(
            char[] password,
            X509Certificate trustedCa)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load((InputStream) null, password);
        store.setCertificateEntry("fixture-ca", trustedCa);

        return store;
    }

    /** Actual required-predicate finding location for test22. */
    private static PKIXParameters constructFromUnprovenStoreInHelper(
            KeyStore store)
            throws GeneralSecurityException {
        return new PKIXParameters(store); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * Constructor portion of test27's compliant caller-context trace.
     * This helper is used with visibly prepared KeyStore input.
     */
    private static PKIXParameters constructFromPreparedStoreInHelper(
            KeyStore store)
            throws GeneralSecurityException {
        return new PKIXParameters(store);
    }

    private static final class ParametersHolder {
        private KeyStore store;
        private PKIXParameters parameters;
    }
}