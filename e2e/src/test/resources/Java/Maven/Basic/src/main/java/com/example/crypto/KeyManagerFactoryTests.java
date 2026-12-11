package com.example.crypto;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Security;
import java.util.List;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.KeyStoreBuilderParameters;
import javax.net.ssl.ManagerFactoryParameters;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;

/**
 * 36 static-analysis source fixtures for javax.net.ssl.KeyManagerFactory.
 *
 * These are source fixtures, not a runnable JUnit suite.
 * Target: Java 17.
 *
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * KeyManagerFactory rule:
 * - ORDER: Get, Init, GetKeyMng?
 * - All three public getInstance overloads are matched.
 * - Both public init overloads are matched.
 * - Allowed algorithms: PKIX, SunX509.
 * - Passwords must satisfy notHardCoded and must not originate from String.
 * - init(KeyStore, char[]) requires generatedKeyStore.
 * - init(ManagerFactoryParameters) requires generatedManagerFactoryParameters.
 * - Init ensures generatedKeyManager[this].
 * - getKeyManagers ensures generatedKeyManagers[returnedArray].
 * - Provider arguments have no constraint in this rule.
 * - getAlgorithm, getProvider, and getDefaultAlgorithm are not lifecycle events.
 *
 * Supporting-rule details:
 * - KeyStore.load establishes generatedKeyStore.
 * - KeyStore's Get, Load sequence is complete without additional operations.
 * - KeyStoreBuilderParameters(KeyStore.Builder) establishes
 *   generatedManagerFactoryParameters.
 * - KeyStoreBuilderParameters(List<KeyStore.Builder>) is not modeled by
 *   the pinned KeyStoreBuilderParameters rule.
 *
 * Annotation mapping:
 * - Invalid algorithm: ALGORITHM/InvalidValue.
 * - String-derived password: KEY_MATERIAL/ForbiddenType.
 * - notHardCoded failure: GENERAL/Undefined in the current converter.
 * - Missing generatedKeyStore: KEY_MATERIAL/ImproperGenerated.
 * - Missing generatedManagerFactoryParameters: GENERAL/ImproperGenerated.
 * - Ordering violations: API_MISUSE/UnexpectedCall or IncompleteOperation.
 *
 * Each numbered method is an independent fixture entry point.
 * Private helpers are analyzed in their callers' contexts.
 *
 * External char[] password inputs are assumed non-null and runtime-sourced,
 * without hardcoded or String-derived provenance in the analyzed context.
 * External stores and parameter objects are assumed runtime-compatible,
 * but deliberately lack visible preparation proof where stated.
 *
 * Normal fixtures use empty, loaded PKCS12 stores and stock OpenJDK 17
 * SunJSSE support. Empty stores isolate API rules; they do not provide
 * usable TLS identities. No TLS connection is attempted.
 *
 * ISSUE and NO ISSUE describe the inspected source-level rules on modeled
 * normal-return traces, not general security or runtime correctness.
 * Fixture 22 deliberately demonstrates a rule/API compatibility gap.
 *
 * CC comments identify primary expected findings, not an exact diagnostic
 * count. Exception paths, cascades, locations, and analysis precision
 * require scanner validation.
 *
 * Compilation, execution, and scanner validation were not performed.
 */
public class KeyManagerFactoryTests {

    // =====================================================================
    // SECTION 1: BASIC AND COMPLIANT CASES — 01–08
    // =====================================================================

    /** 01. SunX509 with a loaded PKCS12 store — NO ISSUE. */
    public KeyManager[] test01SunX509(char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = newEmptyPkcs12Store(password);
        KeyManagerFactory factory =
                KeyManagerFactory.getInstance("SunX509");

        factory.init(keyStore, password);
        return factory.getKeyManagers();
    }

    /** 02. PKIX with a loaded PKCS12 store — NO ISSUE. */
    public KeyManager[] test02Pkix(char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = newEmptyPkcs12Store(password);
        KeyManagerFactory factory =
                KeyManagerFactory.getInstance("PKIX");

        factory.init(keyStore, password);
        return factory.getKeyManagers();
    }

    /**
     * 03. Factory overload accepting a provider name — NO ISSUE.
     * SunJSSE supports SunX509 in the assumed OpenJDK environment.
     */
    public KeyManager[] test03NamedProvider(char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = newEmptyPkcs12Store(password);
        KeyManagerFactory factory =
                KeyManagerFactory.getInstance("SunX509", "SunJSSE");

        factory.init(keyStore, password);
        return factory.getKeyManagers();
    }

    /**
     * 04. Factory overload accepting a Provider object — NO ISSUE.
     * The target rule does not require provider provenance.
     */
    public KeyManager[] test04ProviderObject(char[] password)
            throws GeneralSecurityException, IOException {
        Provider provider = sunJsseProvider();
        KeyStore keyStore = newEmptyPkcs12Store(password);
        KeyManagerFactory factory =
                KeyManagerFactory.getInstance("PKIX", provider);

        factory.init(keyStore, password);
        return factory.getKeyManagers();
    }

    /**
     * 05. Initialization without retrieval, using either overload — NO ISSUE.
     * GetKeyMng is optional; both branches complete the modeled lifecycle.
     */
    public void test05InitializationWithoutRetrieval(
            char[] password,
            boolean useManagerParameters)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = newEmptyPkcs12Store(password);
        KeyManagerFactory factory =
                KeyManagerFactory.getInstance("PKIX");

        if (useManagerParameters) {
            factory.init(preparedParameters(keyStore, password));
        } else {
            factory.init(keyStore, password);
        }
    }

    /**
     * 06. Mixed-case algorithm, metadata reads, and local alias — NO ISSUE.
     * JCA lookup and the pinned value evaluator are case-insensitive.
     * Metadata reads do not advance or invalidate the modeled lifecycle.
     */
    public KeyManager[] test06MixedCaseMetadataAndAlias(char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = newEmptyPkcs12Store(password);
        KeyManagerFactory original =
                KeyManagerFactory.getInstance("sUnX509");
        KeyManagerFactory alias = original;

        alias.getAlgorithm();
        original.getProvider();

        alias.init(keyStore, password);

        original.getAlgorithm();
        return original.getKeyManagers();
    }

    /**
     * 07. Prepared KeyStoreBuilderParameters through an interface alias
     * — NO ISSUE.
     * The single-builder constructor establishes the required predicate.
     */
    public KeyManager[] test07PreparedManagerParameters(char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = newEmptyPkcs12Store(password);
        KeyStore.Builder builder = builderFor(keyStore, password);

        ManagerFactoryParameters parameters =
                new KeyStoreBuilderParameters(builder);

        KeyManagerFactory factory =
                KeyManagerFactory.getInstance("PKIX");

        factory.init(parameters);
        return factory.getKeyManagers();
    }

    /**
     * 08. Default algorithm canonicalized to approved constants — NO ISSUE.
     * The configurable default is not blindly assumed to be allowlisted.
     * Unsupported defaults are rejected before creating a factory.
     */
    public KeyManager[] test08ValidatedDefaultAlgorithm(char[] password)
            throws GeneralSecurityException, IOException {
        String configured = KeyManagerFactory.getDefaultAlgorithm();
        String algorithm;

        if ("PKIX".equalsIgnoreCase(configured)) {
            algorithm = "PKIX";
        } else if ("SunX509".equalsIgnoreCase(configured)) {
            algorithm = "SunX509";
        } else {
            throw new IllegalStateException(
                    "Default KeyManagerFactory algorithm is not allowlisted");
        }

        KeyStore keyStore = newEmptyPkcs12Store(password);
        KeyManagerFactory factory =
                KeyManagerFactory.getInstance(algorithm);

        factory.init(keyStore, password);
        return factory.getKeyManagers();
    }

    // =====================================================================
    // SECTION 2: EDGE CASES AND PROVENANCE — 09–22
    // =====================================================================

    /**
     * 09. Provider-supported NewSunX509 identifier — ISSUE.
     * SunJSSE supports it, but the pinned allowlist names PKIX instead.
     * This is a policy finding, not a claim that NewSunX509 is broken.
     */
    public KeyManager[] test09ExcludedProviderSupportedIdentifier(
            char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = newEmptyPkcs12Store(password);
        KeyManagerFactory factory =
                KeyManagerFactory.getInstance("NewSunX509", "SunJSSE"); // CC: ALGORITHM/InvalidValue "NewSunX509"

        factory.init(keyStore, password);
        return factory.getKeyManagers();
    }

    /**
     * 10. Unknown algorithm identifier — ISSUE.
     * Provider rejection is a separate runtime concern.
     */
    public KeyManager[] test10UnknownAlgorithm(char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = newEmptyPkcs12Store(password);
        KeyManagerFactory factory =
                KeyManagerFactory.getInstance("FixtureUnknownKeyManagerFactory"); // CC: ALGORITHM/InvalidValue "FixtureUnknownKeyManagerFactory"

        factory.init(keyStore, password);
        return factory.getKeyManagers();
    }

    /**
     * 11. Whitespace-padded algorithm identifier — ISSUE.
     * Case-insensitive comparison does not trim whitespace.
     */
    public KeyManager[] test11WhitespacePaddedAlgorithm(char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = newEmptyPkcs12Store(password);
        KeyManagerFactory factory =
                KeyManagerFactory.getInstance(" SunX509 "); // CC: ALGORITHM/InvalidValue " SunX509 "

        factory.init(keyStore, password);
        return factory.getKeyManagers();
    }

    /**
     * 12. Null algorithm — ISSUE.
     * The value evaluator represents null as "null", outside the allowlist.
     * JCA also throws NullPointerException at the factory call.
     */
    public KeyManager[] test12NullAlgorithm(char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = newEmptyPkcs12Store(password);
        KeyManagerFactory factory =
                KeyManagerFactory.getInstance((String) null); // CC: ALGORITHM/InvalidValue "null"

        factory.init(keyStore, password);
        return factory.getKeyManagers();
    }

    /**
     * 13. Hardcoded char[] key password — ISSUE.
     * There is no String provenance, but notHardCoded fails.
     * The store password remains an external input to isolate this finding.
     */
    public KeyManager[] test13HardcodedCharacterPassword(
            char[] storePassword)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = newEmptyPkcs12Store(storePassword);
        char[] keyPassword = {'t', 'e', 's', 't'};

        KeyManagerFactory factory =
                KeyManagerFactory.getInstance("SunX509");

        factory.init(keyStore, keyPassword); // CC: GENERAL/Undefined
        return factory.getKeyManagers();
    }

    /**
     * 14. Literal String converted into a password array — ISSUE.
     * Both String provenance and hardcoding violate the password constraints.
     */
    public KeyManager[] test14LiteralStringPassword(char[] storePassword)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = newEmptyPkcs12Store(storePassword);
        char[] keyPassword = "fixture-password".toCharArray();

        KeyManagerFactory factory =
                KeyManagerFactory.getInstance("SunX509");

        factory.init(keyStore, keyPassword); // CC: KEY_MATERIAL/ForbiddenType "java.lang.String", GENERAL/Undefined
        return factory.getKeyManagers();
    }

    /**
     * 15. Runtime-supplied String converted into a password array — ISSUE.
     * Not hardcoded in this fixture, but still forbidden String provenance.
     */
    public KeyManager[] test15ExternalStringPassword(
            char[] storePassword,
            String externalPassword)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = newEmptyPkcs12Store(storePassword);
        char[] keyPassword = externalPassword.toCharArray();

        KeyManagerFactory factory =
                KeyManagerFactory.getInstance("SunX509");

        factory.init(keyStore, keyPassword); // CC: KEY_MATERIAL/ForbiddenType "java.lang.String"
        return factory.getKeyManagers();
    }

    /**
     * 16. Locally allocated empty password array — ISSUE.
     * The pinned notHardCoded evaluator treats array allocation as hardcoded.
     * This is not a password-length constraint; no minimum length is modeled.
     */
    public KeyManager[] test16EmptyAllocatedPassword(char[] storePassword)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = newEmptyPkcs12Store(storePassword);
        KeyManagerFactory factory =
                KeyManagerFactory.getInstance("SunX509");

        factory.init(keyStore, new char[0]); // CC: GENERAL/Undefined
        return factory.getKeyManagers();
    }

    /**
     * 17. External loaded store without visible generatedKeyStore — ISSUE.
     * Runtime initialization of the supplied store is not analyzer proof.
     */
    public KeyManager[] test17UnprovenExternalKeyStore(
            KeyStore externalKeyStore,
            char[] password)
            throws GeneralSecurityException {
        KeyManagerFactory factory =
                KeyManagerFactory.getInstance("SunX509");

        factory.init(externalKeyStore, password); // CC: KEY_MATERIAL/ImproperGenerated
        return factory.getKeyManagers();
    }

    /**
     * 18. Null store, permitted by the Java API — ISSUE under the rule.
     * Null does not supply generatedKeyStore provenance.
     */
    public KeyManager[] test18NullKeyStore(char[] password)
            throws GeneralSecurityException {
        KeyManagerFactory factory =
                KeyManagerFactory.getInstance("SunX509");

        factory.init((KeyStore) null, password); // CC: KEY_MATERIAL/ImproperGenerated
        return factory.getKeyManagers();
    }

    /**
     * 19. Locally created store is never loaded — ISSUE.
     * Its own lifecycle is incomplete, and it cannot supply generatedKeyStore.
     * The provider may reject the uninitialized store at runtime.
     */
    public KeyManager[] test19UnloadedLocalKeyStore(char[] password)
            throws GeneralSecurityException {
        KeyStore keyStore =
                KeyStore.getInstance("PKCS12"); // CC: API_MISUSE/IncompleteOperation "java.security.KeyStore"

        KeyManagerFactory factory =
                KeyManagerFactory.getInstance("SunX509");

        factory.init(keyStore, password); // CC: KEY_MATERIAL/ImproperGenerated
        return factory.getKeyManagers();
    }

    /**
     * 20. External ManagerFactoryParameters without preparation proof — ISSUE.
     * Assume a provider-compatible KeyStoreBuilderParameters object.
     */
    public KeyManager[] test20UnprovenExternalManagerParameters(
            ManagerFactoryParameters externalParameters)
            throws GeneralSecurityException {
        KeyManagerFactory factory =
                KeyManagerFactory.getInstance("PKIX");

        factory.init(externalParameters); // CC: GENERAL/ImproperGenerated
        return factory.getKeyManagers();
    }

    /**
     * 21. List-based KeyStoreBuilderParameters construction — ISSUE at use.
     * The Java constructor is valid, but the pinned supporting rule models
     * only the single-builder constructor and therefore supplies no proof.
     */
    public KeyManager[] test21ListConstructorPreparationGap(char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = newEmptyPkcs12Store(password);
        List<KeyStore.Builder> builders =
                List.of(builderFor(keyStore, password));

        KeyStoreBuilderParameters parameters =
                new KeyStoreBuilderParameters(builders);

        KeyManagerFactory factory =
                KeyManagerFactory.getInstance("PKIX");

        factory.init(parameters); // CC: GENERAL/ImproperGenerated
        return factory.getKeyManagers();
    }

    /**
     * 22. Prepared parameters supplied to SunX509 — NO ISSUE in the
     * target rule's modeled normal-return trace, but runtime-incompatible.
     *
     * The rule does not relate the algorithm to the selected init overload.
     * SunJSSE SunX509 rejects ManagerFactoryParameters with
     * InvalidAlgorithmParameterException.
     * This is a modeling gap, not a runnable success case.
     */
    public KeyManager[] test22SunX509ParameterCompatibilityGap(
            char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = newEmptyPkcs12Store(password);
        KeyStoreBuilderParameters parameters =
                preparedParameters(keyStore, password);

        KeyManagerFactory factory =
                KeyManagerFactory.getInstance("SunX509");

        factory.init(parameters); // Prepared predicate holds; SunJSSE rejects this overload.
        return factory.getKeyManagers();
    }

    // =====================================================================
    // SECTION 3: ORDERING AND COMPLEX DATAFLOW — 23–36
    // =====================================================================

    /**
     * 23. Factory created and abandoned without initialization — ISSUE.
     * Get alone does not complete the required lifecycle.
     */
    public void test23FactoryOnly()
            throws GeneralSecurityException {
        KeyManagerFactory unused =
                KeyManagerFactory.getInstance("SunX509"); // CC: API_MISUSE/IncompleteOperation "javax.net.ssl.KeyManagerFactory"
    }

    /**
     * 24. Retrieve managers before initialization — ISSUE.
     * Java also rejects this call on an uninitialized factory.
     */
    public KeyManager[] test24RetrievalBeforeInitialization()
            throws GeneralSecurityException {
        KeyManagerFactory factory =
                KeyManagerFactory.getInstance("SunX509");

        return factory.getKeyManagers(); // CC: API_MISUSE/UnexpectedCall "KeyManagerFactory.getKeyManagers"
    }

    /**
     * 25. Repeated key-store initialization before retrieval — ISSUE.
     * Java permits reinitialization, but the pinned ORDER permits one Init.
     */
    public KeyManager[] test25RepeatedKeyStoreInitialization(char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = newEmptyPkcs12Store(password);
        KeyManagerFactory factory =
                KeyManagerFactory.getInstance("SunX509");

        factory.init(keyStore, password);
        factory.init(keyStore, password); // CC: API_MISUSE/UnexpectedCall "KeyManagerFactory.init"

        return factory.getKeyManagers();
    }

    /**
     * 26. Repeated initialization across both overloads — ISSUE.
     * Both overloads belong to the same single Init event.
     */
    public KeyManager[] test26RepeatedInitializationAcrossOverloads(
            char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = newEmptyPkcs12Store(password);
        KeyStoreBuilderParameters parameters =
                preparedParameters(keyStore, password);

        KeyManagerFactory factory =
                KeyManagerFactory.getInstance("PKIX");

        factory.init(keyStore, password);
        factory.init(parameters); // CC: API_MISUSE/UnexpectedCall "KeyManagerFactory.init"

        return factory.getKeyManagers();
    }

    /**
     * 27. Retrieve managers twice — ISSUE under the pinned rule.
     * Java permits repeated reads, but GetKeyMng? permits at most one call.
     */
    public KeyManager[][] test27RepeatedRetrieval(char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = newEmptyPkcs12Store(password);
        KeyManagerFactory factory =
                KeyManagerFactory.getInstance("SunX509");

        factory.init(keyStore, password);

        KeyManager[] first = factory.getKeyManagers();
        KeyManager[] second = factory.getKeyManagers(); // CC: API_MISUSE/UnexpectedCall "KeyManagerFactory.getKeyManagers"

        return new KeyManager[][] {first, second};
    }

    /**
     * 28. Reinitialize after retrieval completed the lifecycle — ISSUE.
     * This is legal Java API reuse, outside the pinned single-cycle ORDER.
     */
    public KeyManager[] test28InitializationAfterRetrieval(char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = newEmptyPkcs12Store(password);
        KeyManagerFactory factory =
                KeyManagerFactory.getInstance("SunX509");

        factory.init(keyStore, password);
        KeyManager[] managers = factory.getKeyManagers();

        factory.init(keyStore, password); // CC: API_MISUSE/UnexpectedCall "KeyManagerFactory.init"
        return managers;
    }

    /**
     * 29. Factory, initialization, and retrieval across helpers — NO ISSUE.
     * The complete caller-context sequence is Get, Init, GetKeyMng.
     */
    public KeyManager[] test29LifecycleAcrossHelpers(char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = newEmptyPkcs12Store(password);
        KeyManagerFactory factory = newSunX509Factory();

        initializeInHelper(factory, keyStore, password);
        return keyManagersInHelper(factory);
    }

    /**
     * 30. Store, password, algorithm, and factory flow through holder fields
     * — NO ISSUE.
     * The alias and field reference identify the same initialized factory.
     */
    public KeyManager[] test30HolderFieldsAndAliases(char[] password)
            throws GeneralSecurityException, IOException {
        FactoryHolder holder = new FactoryHolder();
        holder.password = password;
        holder.algorithm = "SunX509";
        holder.keyStore = newEmptyPkcs12Store(holder.password);
        holder.factory =
                KeyManagerFactory.getInstance(holder.algorithm);

        KeyManagerFactory alias = holder.factory;
        alias.init(holder.keyStore, holder.password);

        return holder.factory.getKeyManagers();
    }

    /**
     * 31. Branch chooses approved PKIX or excluded NewSunX509 — ISSUE.
     * The finding applies only when useExcludedAlias is true.
     * Exercises the algorithm constraint on the Provider-object overload.
     */
    public KeyManager[] test31ConditionalAlgorithmWithProvider(
            char[] password,
            boolean useExcludedAlias)
            throws GeneralSecurityException, IOException {
        String algorithm = useExcludedAlias ? "NewSunX509" : "PKIX";
        Provider provider = sunJsseProvider();
        KeyStore keyStore = newEmptyPkcs12Store(password);

        KeyManagerFactory factory =
                KeyManagerFactory.getInstance(algorithm, provider); // CC: ALGORITHM/InvalidValue "NewSunX509"

        factory.init(keyStore, password);
        return factory.getKeyManagers();
    }

    /**
     * 32. Initialization occurs on only one branch — ISSUE.
     * Retrieval is unexpected when performInitialization is false.
     * The initialized branch, considered alone, has NO ISSUE.
     */
    public KeyManager[] test32ConditionalMissingInitialization(
            char[] password,
            boolean performInitialization)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = newEmptyPkcs12Store(password);
        KeyManagerFactory factory =
                KeyManagerFactory.getInstance("SunX509");

        if (performInitialization) {
            factory.init(keyStore, password);
        }

        return factory.getKeyManagers(); // CC: API_MISUSE/UnexpectedCall "KeyManagerFactory.getKeyManagers"
    }

    /**
     * 33. Early return abandons the factory before initialization — ISSUE.
     * The finding applies only when stopBeforeInitialization is true.
     * Get is the last modeled call on that incomplete path.
     */
    public void test33ConditionalIncompleteLifecycle(
            char[] password,
            boolean stopBeforeInitialization)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = newEmptyPkcs12Store(password);
        KeyManagerFactory factory =
                KeyManagerFactory.getInstance("SunX509"); // CC: API_MISUSE/IncompleteOperation "javax.net.ssl.KeyManagerFactory"

        if (stopBeforeInitialization) {
            return;
        }

        factory.init(keyStore, password);
        factory.getKeyManagers();
    }

    /**
     * 34. A fresh factory completes its lifecycle per iteration — NO ISSUE.
     * Zero iterations create no factory requiring initialization.
     * The loaded store can be supplied to independent factories.
     */
    public KeyManager[][] test34FreshFactoryPerIteration(
            char[] password,
            int count)
            throws GeneralSecurityException, IOException {
        if (count < 0) {
            throw new IllegalArgumentException("count must be nonnegative");
        }

        KeyStore keyStore = newEmptyPkcs12Store(password);
        KeyManager[][] results = new KeyManager[count][];

        for (int i = 0; i < count; i++) {
            KeyManagerFactory factory =
                    KeyManagerFactory.getInstance("SunX509");

            factory.init(keyStore, password);
            results[i] = factory.getKeyManagers();
        }

        return results;
    }

    /**
     * 35. Only one of two independent factories is initialized — ISSUE.
     * Completing one object's lifecycle must not complete the other.
     */
    public KeyManager[] test35CompletesOnlyOneFactory(char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = newEmptyPkcs12Store(password);

        KeyManagerFactory completed =
                KeyManagerFactory.getInstance("SunX509");
        KeyManagerFactory forgotten =
                KeyManagerFactory.getInstance("PKIX"); // CC: API_MISUSE/IncompleteOperation "javax.net.ssl.KeyManagerFactory"

        completed.init(keyStore, password);
        return completed.getKeyManagers();
    }

    /**
     * 36. Generated manager-array predicate flows into SSLContext — NO ISSUE.
     * TrustManagerFactory independently establishes the trust-array proof.
     * SSLContext follows Get, Init; its Engine event is optional.
     *
     * Empty stores isolate predicate propagation. This does not establish
     * a usable TLS identity or demonstrate a successful TLS handshake.
     */
    public SSLContext test36ManagerArrayUsedBySslContext(char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = newEmptyPkcs12Store(password);

        KeyManagerFactory keyFactory =
                KeyManagerFactory.getInstance("SunX509");
        keyFactory.init(keyStore, password);
        KeyManager[] keyManagers = keyFactory.getKeyManagers();

        TrustManagerFactory trustFactory =
                TrustManagerFactory.getInstance("PKIX");
        trustFactory.init(keyStore);
        TrustManager[] trustManagers = trustFactory.getTrustManagers();

        SSLContext context = SSLContext.getInstance("TLSv1.3");
        context.init(keyManagers, trustManagers, new SecureRandom());

        return context;
    }

    // =====================================================================
    // HELPERS — NOT ADDITIONAL NUMBERED FIXTURES
    // =====================================================================

    /**
     * Get followed by Load completes the store lifecycle and establishes
     * generatedKeyStore. The supplied password has external char[] provenance.
     */
    private static KeyStore newEmptyPkcs12Store(char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(null, password);
        return keyStore;
    }

    /** Builds a runtime-compatible builder around an already loaded store. */
    private static KeyStore.Builder builderFor(
            KeyStore keyStore,
            char[] password) {
        return KeyStore.Builder.newInstance(
                keyStore,
                new KeyStore.PasswordProtection(password));
    }

    /**
     * The modeled single-builder constructor establishes
     * generatedManagerFactoryParameters on the returned object.
     */
    private static KeyStoreBuilderParameters preparedParameters(
            KeyStore keyStore,
            char[] password) {
        return new KeyStoreBuilderParameters(
                builderFor(keyStore, password));
    }

    /**
     * Used by test29, whose caller initializes and retrieves managers.
     * Returning an uninitialized factory is not inherently incomplete.
     */
    private static KeyManagerFactory newSunX509Factory()
            throws GeneralSecurityException {
        return KeyManagerFactory.getInstance("Sun" + "X509");
    }

    /** Initialization helper used within test29's complete caller trace. */
    private static void initializeInHelper(
            KeyManagerFactory factory,
            KeyStore keyStore,
            char[] password)
            throws GeneralSecurityException {
        factory.init(keyStore, password);
    }

    /** Retrieval helper; test29 has already initialized this factory. */
    private static KeyManager[] keyManagersInHelper(
            KeyManagerFactory factory) {
        return factory.getKeyManagers();
    }

    /** Obtains the assumed stock provider without silently accepting null. */
    private static Provider sunJsseProvider() {
        Provider provider = Security.getProvider("SunJSSE");

        if (provider == null) {
            throw new IllegalStateException("This fixture requires SunJSSE");
        }

        return provider;
    }

    private static final class FactoryHolder {
        private String algorithm;
        private char[] password;
        private KeyStore keyStore;
        private KeyManagerFactory factory;
    }
}