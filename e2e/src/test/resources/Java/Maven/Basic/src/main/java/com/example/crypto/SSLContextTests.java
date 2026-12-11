package com.example.crypto;

import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Security;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;

/**
 * 40 static-analysis source fixtures for javax.net.ssl.SSLContext.
 *
 * These are independent source fixtures, not a runnable JUnit suite.
 * Target: Java 17.
 * Do not use intentionally noncompliant examples in production.
 *
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Inspected rules under JavaCryptographicArchitecture/src:
 * - SSLContext.crysl
 * - SSLEngine.crysl
 * - KeyManagerFactory.crysl
 * - TrustManagerFactory.crysl
 * - KeyStore.crysl
 * - SecureRandom.crysl
 *
 * SSLContext rule:
 * - Get models getInstance(String), getInstance(String, String), and
 *   getInstance(String, Provider). The second argument is unconstrained.
 * - Init models init(KeyManager[], TrustManager[], SecureRandom).
 * - Engine models both createSSLEngine overloads.
 * - ORDER: Get, Init, Engine?
 * - protocol must be TLSv1.2 or TLSv1.3.
 * - getDefault() is forbidden; Get is the suggested alternative.
 * - Init requires generatedKeyManagers[km],
 *   generatedTrustManagers[tm], and randomized[random].
 * - Valid Init establishes generatedSSLContext[this].
 * - Valid Engine establishes generatedSSLEngine[eng].
 *
 * Lifecycle distinctions:
 * - Init is mandatory even if no engine is created.
 * - Engine is optional, but may occur at most once.
 * - A second Init, a second Engine, or Init after Engine violates ORDER.
 * - These restrictions describe the pinned rule, not every legal Java usage.
 * - Metadata getters and socket-factory getters are not modeled events.
 * - No handshake, getter, cleanup, or terminal operation is required by
 *   the SSLContext rule after Init.
 *
 * Diagnostic mapping used by CC annotations:
 * - protocol allowlist violation: GENERAL/InvalidValue.
 *   The rule object is named protocol, not algorithm.
 * - Missing generatedKeyManagers: KEY_MATERIAL/ImproperGenerated.
 * - Missing generatedTrustManagers: GENERAL/ImproperGenerated.
 * - Missing randomized: KEY_MATERIAL/ImproperGenerated.
 * - Invalid modeled call order: API_MISUSE/UnexpectedCall.
 * - Missing mandatory Init: API_MISUSE/IncompleteOperation.
 * - getDefault(): FORBIDDEN_METHOD/ForbiddenMethod.
 *
 * Supporting preparation:
 * - KeyStore.getInstance("PKCS12"), followed by load, establishes
 *   generatedKeyStore for the manager factories.
 * - Initialized SunX509 KeyManagerFactory.getKeyManagers() establishes
 *   generatedKeyManagers on the returned array.
 * - Initialized PKIX TrustManagerFactory.getTrustManagers() establishes
 *   generatedTrustManagers on the returned array.
 * - new SecureRandom() establishes randomized[this] immediately under
 *   the pinned rule. A preliminary nextBytes call is not required.
 * - SecureRandom.getInstanceStrong() is also a modeled producer.
 * - Merely having the Java type of a required input is not preparation proof.
 *
 * Supporting engine configuration:
 * - Every created engine on a modeled trace receives both required setters.
 * - TLSv1.2 uses TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256.
 * - TLSv1.3 uses TLS_AES_128_GCM_SHA256.
 * - Each engine receives each modeled setter exactly once.
 * - setUseClientMode(true) is explicit Java configuration, not a modeled
 *   SSLEngine event in this revision.
 *
 * Scope and assumptions:
 * - Each numbered public method is an independent fixture entry point.
 * - Private helpers are analyzed in their callers' contexts.
 * - Caller-supplied passwords are non-null char[] values obtained externally,
 *   not hardcoded and not derived from java.lang.String.
 * - External manager arrays and random objects are non-null and runtime-
 *   compatible, but deliberately lack visible preparation proof where stated.
 * - Stock OpenJDK 17 providers are assumed, including SunJSSE, SunX509,
 *   PKIX, PKCS12, and support for the selected engine cipher suites.
 * - preparedInputs creates an empty keystore solely to demonstrate modeled
 *   provenance. It installs no identity or trusted certificate.
 * - No fixture performs a handshake. NO ISSUE is not approval of a usable
 *   production trust configuration, hostname verification, or complete TLS
 *   security.
 * - Public protocol, provider, hostname, and cipher-suite identifiers are not
 *   secret key material. Their hardcoding is not a hardcoded-key finding.
 * - Java permits null Init arguments to select defaults. The pinned rule has
 *   no explicit null/default exemption for its required predicates.
 * - Value comparisons in the pinned CryptoAnalysis evaluator are
 *   case-insensitive; whitespace is not trimmed.
 * - NO ISSUE describes the inspected rules on normal modeled traces.
 *   It does not promise successful execution or a clean exceptional scan.
 * - Negative examples can throw before later source calls execute.
 *
 * CC annotations identify primary rule-derived findings, not exact finding
 * counts. Invalid producers can also cause dependent predicate failures.
 * Branch, loop, alias, helper, exception-path, and diagnostic-location
 * precision require scanner validation.
 *
 * Compilation, execution, and scanner validation were not performed.
 */
public class SSLContextTests {

    // =====================================================================
    // SECTION 1: BASIC AND COMPLIANT CASES — 01–08
    // =====================================================================

    /**
     * 01. TLSv1.2 with prepared inputs and no engine — NO ISSUE.
     * Get, Init is an accepting lifecycle.
     */
    public SSLContext test01Tls12InitializedWithoutEngine(char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);
        SSLContext context = SSLContext.getInstance("TLSv1.2");

        context.init(inputs.keyManagers, inputs.trustManagers, inputs.random);
        return context;
    }

    /** 02. TLSv1.3 with prepared inputs — NO ISSUE. */
    public SSLContext test02Tls13InitializedWithoutEngine(char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);
        SSLContext context = SSLContext.getInstance("TLSv1.3");

        context.init(inputs.keyManagers, inputs.trustManagers, inputs.random);
        return context;
    }

    /**
     * 03. Explicit provider-name overload — NO ISSUE.
     * The provider identifier has no value constraint in the target rule.
     */
    public SSLContext test03ProviderNameOverload(char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);
        SSLContext context = SSLContext.getInstance("TLSv1.2", "SunJSSE");

        context.init(inputs.keyManagers, inputs.trustManagers, inputs.random);
        return context;
    }

    /**
     * 04. Explicit Provider-object overload — NO ISSUE.
     * Assume the installed SunJSSE provider is available and non-null.
     */
    public SSLContext test04ProviderObjectOverload(char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);
        Provider provider = Security.getProvider("SunJSSE");
        SSLContext context = SSLContext.getInstance("TLSv1.3", provider);

        context.init(inputs.keyManagers, inputs.trustManagers, inputs.random);
        return context;
    }

    /**
     * 05. No-argument engine creation after Init — NO ISSUE.
     * Both the context and the engine complete their modeled lifecycles.
     */
    public SSLEngine test05NoArgumentEngineCreation(char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);
        SSLContext context = SSLContext.getInstance("TLSv1.2");

        context.init(inputs.keyManagers, inputs.trustManagers, inputs.random);
        SSLEngine engine = context.createSSLEngine();
        configureTls12Engine(engine);

        return engine;
    }

    /**
     * 06. Engine creation with advisory peer information — NO ISSUE.
     * A peer-host hint does not establish hostname verification.
     */
    public SSLEngine test06EngineCreationWithPeerHints(char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);
        SSLContext context = SSLContext.getInstance("TLSv1.3");

        context.init(inputs.keyManagers, inputs.trustManagers, inputs.random);
        SSLEngine engine = context.createSSLEngine("tls-fixture.example", 443);
        configureTls13Engine(engine);

        return engine;
    }

    /**
     * 07. Metadata and socket-factory getters after Init — NO ISSUE.
     * These reads are not Engine events and do not advance the target ORDER.
     */
    public SSLContext test07GettersAfterInitialization(char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);
        SSLContext context = SSLContext.getInstance("TLSv1.2");

        context.init(inputs.keyManagers, inputs.trustManagers, inputs.random);

        context.getProtocol();
        context.getProtocol();
        context.getProvider();
        context.getSocketFactory();
        context.getServerSocketFactory();

        return context;
    }

    /**
     * 08. Explicit getInstanceStrong random producer — NO ISSUE.
     * No manual seed or preliminary random-output operation is required.
     */
    public SSLContext test08StrongRandomProducer(char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);
        SecureRandom random = SecureRandom.getInstanceStrong();
        SSLContext context = SSLContext.getInstance("TLSv1.3");

        context.init(inputs.keyManagers, inputs.trustManagers, random);
        return context;
    }

    // =====================================================================
    // SECTION 2: PROTOCOL VALUE AND IDENTIFIER EDGE CASES — 09–15
    // =====================================================================

    /** 09. SSLv3 is outside the pinned protocol allowlist — ISSUE. */
    public SSLContext test09SslV3Protocol(char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);

        SSLContext context = SSLContext.getInstance("SSLv3"); // CC: GENERAL/InvalidValue "SSLv3"

        context.init(inputs.keyManagers, inputs.trustManagers, inputs.random);
        return context;
    }

    /**
     * 10. Generic TLS identifier — ISSUE.
     * A provider can support secure versions through this identifier, but
     * the pinned rule permits only explicit TLSv1.2 and TLSv1.3 identifiers.
     */
    public SSLContext test10GenericTlsIdentifier(char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);

        SSLContext context = SSLContext.getInstance("TLS"); // CC: GENERAL/InvalidValue "TLS"

        context.init(inputs.keyManagers, inputs.trustManagers, inputs.random);
        return context;
    }

    /** 11. TLSv1 is outside the pinned protocol allowlist — ISSUE. */
    public SSLContext test11TlsV1Protocol(char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);

        SSLContext context = SSLContext.getInstance("TLSv1"); // CC: GENERAL/InvalidValue "TLSv1"

        context.init(inputs.keyManagers, inputs.trustManagers, inputs.random);
        return context;
    }

    /** 12. TLSv1.1 is outside the pinned protocol allowlist — ISSUE. */
    public SSLContext test12TlsV11Protocol(char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);

        SSLContext context = SSLContext.getInstance("TLSv1.1"); // CC: GENERAL/InvalidValue "TLSv1.1"

        context.init(inputs.keyManagers, inputs.trustManagers, inputs.random);
        return context;
    }

    /**
     * 13. DTLSv1.2 is outside this rule's allowlist — ISSUE.
     * This is a pinned-policy finding, not a claim that DTLSv1.2 is
     * universally cryptographically insecure.
     */
    public SSLContext test13ExcludedDtlsProtocol(char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);

        SSLContext context = SSLContext.getInstance("DTLSv1.2"); // CC: GENERAL/InvalidValue "DTLSv1.2"

        context.init(inputs.keyManagers, inputs.trustManagers, inputs.random);
        return context;
    }

    /**
     * 14. Whitespace-padded approved identifier — ISSUE.
     * Case-insensitive evaluation does not trim whitespace.
     * Java/provider lookup can additionally reject this name.
     */
    public SSLContext test14WhitespacePaddedProtocol(char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);

        SSLContext context = SSLContext.getInstance(" TLSv1.2 "); // CC: GENERAL/InvalidValue " TLSv1.2 "

        context.init(inputs.keyManagers, inputs.trustManagers, inputs.random);
        return context;
    }

    /**
     * 15. Mixed-case approved identifier — NO ISSUE.
     * This follows the pinned evaluator's case-insensitive value comparison.
     */
    public SSLContext test15MixedCaseApprovedProtocol(char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);
        SSLContext context = SSLContext.getInstance("tLsV1.2");

        context.init(inputs.keyManagers, inputs.trustManagers, inputs.random);
        return context;
    }

    // =====================================================================
    // SECTION 3: LIFECYCLE AND FORBIDDEN METHOD CASES — 16–23
    // =====================================================================

    /**
     * 16. Acquire and abandon an uninitialized context — ISSUE.
     * Get alone is not an accepting lifecycle.
     */
    public void test16MissingInitialization()
            throws GeneralSecurityException {
        SSLContext context = SSLContext.getInstance("TLSv1.2"); // CC: API_MISUSE/IncompleteOperation "javax.net.ssl.SSLContext"
    }

    /**
     * 17. Engine before Init — ISSUE.
     * Java can additionally throw IllegalStateException.
     * Engine setters below complete the supporting rule on the modeled trace.
     */
    public SSLEngine test17EngineBeforeInitialization()
            throws GeneralSecurityException {
        SSLContext context = SSLContext.getInstance("TLSv1.2");

        SSLEngine engine = context.createSSLEngine(); // CC: API_MISUSE/UnexpectedCall "SSLContext.createSSLEngine"
        configureTls12Engine(engine);

        return engine;
    }

    /**
     * 18. Initialize the same context twice — ISSUE.
     * The second Init is not permitted by Get, Init, Engine?.
     */
    public SSLContext test18RepeatedInitialization(char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);
        SSLContext context = SSLContext.getInstance("TLSv1.2");

        context.init(inputs.keyManagers, inputs.trustManagers, inputs.random);
        context.init(inputs.keyManagers, inputs.trustManagers, inputs.random); // CC: API_MISUSE/UnexpectedCall "SSLContext.init"

        return context;
    }

    /**
     * 19. Create two engines from one context — ISSUE.
     * Java permits this; the pinned Engine? permits only one occurrence.
     * Each separate engine is configured once.
     */
    public SSLEngine[] test19TwoEnginesFromOneContext(char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);
        SSLContext context = SSLContext.getInstance("TLSv1.2");

        context.init(inputs.keyManagers, inputs.trustManagers, inputs.random);

        SSLEngine first = context.createSSLEngine();
        configureTls12Engine(first);

        SSLEngine second = context.createSSLEngine("tls-fixture.example", 443); // CC: API_MISUSE/UnexpectedCall "SSLContext.createSSLEngine"
        configureTls12Engine(second);

        return new SSLEngine[] {first, second};
    }

    /**
     * 20. Reinitialize after engine creation — ISSUE.
     * The completed Get, Init, Engine trace has no transition back to Init.
     */
    public SSLContext test20InitializationAfterEngine(char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);
        SSLContext context = SSLContext.getInstance("TLSv1.3");

        context.init(inputs.keyManagers, inputs.trustManagers, inputs.random);
        SSLEngine engine = context.createSSLEngine();
        configureTls13Engine(engine);

        context.init(inputs.keyManagers, inputs.trustManagers, inputs.random); // CC: API_MISUSE/UnexpectedCall "SSLContext.init"
        return context;
    }

    /**
     * 21. Two loop iterations reuse one context for engine creation — ISSUE.
     * The annotated call is allowed in the first iteration and violates
     * Engine? in the second iteration.
     */
    public SSLEngine[] test21RepeatedEngineCreationInLoop(char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);
        SSLContext context = SSLContext.getInstance("TLSv1.2");

        context.init(inputs.keyManagers, inputs.trustManagers, inputs.random);
        SSLEngine[] engines = new SSLEngine[2];

        for (int i = 0; i < engines.length; i++) {
            SSLEngine engine = context.createSSLEngine(); // CC: API_MISUSE/UnexpectedCall "SSLContext.createSSLEngine"
            configureTls12Engine(engine);
            engines[i] = engine;
        }

        return engines;
    }

    /**
     * 22. Obtain the default context — ISSUE.
     * Java returns an immediately usable context, but getDefault is forbidden
     * by the pinned rule. Do not invent an application-level "Default"
     * getInstance value finding on this source call.
     */
    public SSLContext test22ForbiddenDefaultContext()
            throws GeneralSecurityException {
        return SSLContext.getDefault(); // CC: FORBIDDEN_METHOD/ForbiddenMethod "SSLContext.getDefault"
    }

    /**
     * 23. Return before mandatory Init on one branch — ISSUE.
     * The incomplete-operation expectation applies when skipInitialization
     * is true. No later caller initialization is assumed.
     */
    public SSLContext test23ConditionalMissingInitialization(
            char[] password,
            boolean skipInitialization)
            throws GeneralSecurityException, IOException {
        SSLContext context = SSLContext.getInstance("TLSv1.2"); // CC: API_MISUSE/IncompleteOperation "javax.net.ssl.SSLContext"

        if (skipInitialization) {
            return context;
        }

        PreparedInputs inputs = preparedInputs(password);
        context.init(inputs.keyManagers, inputs.trustManagers, inputs.random);
        return context;
    }

    // =====================================================================
    // SECTION 4: REQUIRED INPUT PREPARATION AND PROVENANCE — 24–31
    // =====================================================================

    /**
     * 24. Null key-manager array — ISSUE.
     * Java allows default selection; the pinned generatedKeyManagers
     * requirement has no explicit exemption for null.
     */
    public SSLContext test24NullKeyManagers(char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);
        SSLContext context = SSLContext.getInstance("TLSv1.2");

        context.init(null, inputs.trustManagers, inputs.random); // CC: KEY_MATERIAL/ImproperGenerated
        return context;
    }

    /**
     * 25. Null trust-manager array — ISSUE.
     * This is missing generatedTrustManagers proof, not a finding that
     * Java's default trust configuration necessarily trusts every peer.
     */
    public SSLContext test25NullTrustManagers(char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);
        SSLContext context = SSLContext.getInstance("TLSv1.2");

        context.init(inputs.keyManagers, null, inputs.random); // CC: GENERAL/ImproperGenerated
        return context;
    }

    /**
     * 26. Null random source — ISSUE.
     * Java permits its default implementation, but the pinned rule requires
     * randomized proof for the supplied random argument.
     */
    public SSLContext test26NullRandomSource(char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);
        SSLContext context = SSLContext.getInstance("TLSv1.3");

        context.init(inputs.keyManagers, inputs.trustManagers, null); // CC: KEY_MATERIAL/ImproperGenerated
        return context;
    }

    /**
     * 27. External key-manager array without visible generation — ISSUE.
     * Runtime-compatible manager elements and the correct array type do not
     * establish generatedKeyManagers.
     */
    public SSLContext test27UnprovenExternalKeyManagers(
            char[] password,
            KeyManager[] externalKeyManagers)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);
        SSLContext context = SSLContext.getInstance("TLSv1.2");

        context.init(externalKeyManagers, inputs.trustManagers, inputs.random); // CC: KEY_MATERIAL/ImproperGenerated
        return context;
    }

    /**
     * 28. External trust-manager array without visible generation — ISSUE.
     * Missing preparation proof is not proof of a trust-all implementation.
     */
    public SSLContext test28UnprovenExternalTrustManagers(
            char[] password,
            TrustManager[] externalTrustManagers)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);
        SSLContext context = SSLContext.getInstance("TLSv1.2");

        context.init(inputs.keyManagers, externalTrustManagers, inputs.random); // CC: GENERAL/ImproperGenerated
        return context;
    }

    /**
     * 29. External SecureRandom without visible preparation — ISSUE.
     * The Java type alone does not establish randomized[externalRandom].
     */
    public SSLContext test29UnprovenExternalRandom(
            char[] password,
            SecureRandom externalRandom)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);
        SSLContext context = SSLContext.getInstance("TLSv1.3");

        context.init(inputs.keyManagers, inputs.trustManagers, externalRandom); // CC: KEY_MATERIAL/ImproperGenerated
        return context;
    }

    /**
     * 30. Allocate manager arrays instead of obtaining factory outputs — ISSUE.
     * Neither array has its required generated predicate.
     * The directly constructed random source is compliant.
     */
    public SSLContext test30FreshEmptyManagerArrays()
            throws GeneralSecurityException {
        KeyManager[] keyManagers = new KeyManager[0];
        TrustManager[] trustManagers = new TrustManager[0];
        SecureRandom random = new SecureRandom();
        SSLContext context = SSLContext.getInstance("TLSv1.2");

        context.init(keyManagers, trustManagers, random); // CC: KEY_MATERIAL/ImproperGenerated, GENERAL/ImproperGenerated
        return context;
    }

    /**
     * 31. Random producer receives an unprepared constant seed — ISSUE.
     * SecureRandom.setSeed requires randomized[lSeed].
     * An invalid producer cannot supply approved randomized proof at Init.
     *
     * This is not a claim that setSeed necessarily replaces existing entropy
     * or makes every provider's output fully predictable.
     */
    public SSLContext test31ConstantSeedPropagatesToInitialization(
            char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);
        SecureRandom random = new SecureRandom();

        random.setSeed(7L); // CC: KEY_MATERIAL/ImproperGenerated

        SSLContext context = SSLContext.getInstance("TLSv1.2");
        context.init(inputs.keyManagers, inputs.trustManagers, random); // CC: KEY_MATERIAL/ImproperGenerated

        return context;
    }

    // =====================================================================
    // SECTION 5: COMPLEX DATAFLOW, BRANCHES, AND LOOPS — 32–40
    // =====================================================================

    /**
     * 32. Acquisition and initialization across helpers — NO ISSUE.
     * The returned context is initialized in the same caller's modeled trace.
     * The acquisition helper is not an independent fixture entry point.
     */
    public SSLContext test32LifecycleAcrossHelpers(char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);
        SSLContext context = acquireTls12InHelper();

        initializeInHelper(context, inputs);
        return context;
    }

    /**
     * 33. Context through a field and a local alias — NO ISSUE.
     * Init on the alias applies to the same acquired context.
     */
    public SSLContext test33FieldAndLocalAlias(char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);
        ContextHolder holder = new ContextHolder();

        holder.context = SSLContext.getInstance("TLSv1.3");
        SSLContext alias = holder.context;

        alias.init(inputs.keyManagers, inputs.trustManagers, inputs.random);
        holder.context.getProtocol();

        return holder.context;
    }

    /**
     * 34. Rejected scalar identifier overwritten before acquisition
     * — NO ISSUE.
     * No modeled API call consumes the discarded SSL value.
     */
    public SSLContext test34RejectedProtocolOverwritten(char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);
        String protocol = "SSL";
        protocol = "TLSv1.3";

        SSLContext context = SSLContext.getInstance(protocol);
        context.init(inputs.keyManagers, inputs.trustManagers, inputs.random);

        return context;
    }

    /**
     * 35. Both branches select allowlisted protocols — NO ISSUE.
     * Both paths initialize the acquired context exactly once.
     */
    public SSLContext test35ApprovedProtocolOnBothBranches(
            char[] password,
            boolean useTls13)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);
        String protocol = useTls13 ? "TLSv1.3" : "TLSv1.2";

        SSLContext context = SSLContext.getInstance(protocol);
        context.init(inputs.keyManagers, inputs.trustManagers, inputs.random);

        return context;
    }

    /**
     * 36. One branch selects the excluded generic TLS identifier — ISSUE.
     * The finding applies when useGenericTls is true.
     * Both paths otherwise complete the required context lifecycle.
     */
    public SSLContext test36ConditionalRejectedProtocol(
            char[] password,
            boolean useGenericTls)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);
        String protocol = useGenericTls ? "TLS" : "TLSv1.3";

        SSLContext context = SSLContext.getInstance(protocol); // CC: GENERAL/InvalidValue "TLS"
        context.init(inputs.keyManagers, inputs.trustManagers, inputs.random);

        return context;
    }

    /**
     * 37. A fresh context and one fresh engine per iteration — NO ISSUE.
     * Prepared manager arrays and the random source may be reused: the
     * predicates are not consumed by Init.
     * Zero iterations create no context requiring initialization.
     */
    public SSLEngine[] test37FreshContextPerIteration(
            char[] password,
            int count)
            throws GeneralSecurityException, IOException {
        if (count < 0) {
            throw new IllegalArgumentException("count must be nonnegative");
        }

        PreparedInputs inputs = preparedInputs(password);
        SSLEngine[] engines = new SSLEngine[count];

        for (int i = 0; i < count; i++) {
            SSLContext context = SSLContext.getInstance("TLSv1.2");
            context.init(inputs.keyManagers, inputs.trustManagers, inputs.random);

            SSLEngine engine = context.createSSLEngine();
            configureTls12Engine(engine);
            engines[i] = engine;
        }

        return engines;
    }

    /**
     * 38. Early return after Init, optionally skipping Engine — NO ISSUE.
     * Both Get, Init and Get, Init, Engine are accepting traces.
     */
    public SSLContext test38EarlyReturnAfterInitialization(
            char[] password,
            boolean skipEngine)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);
        SSLContext context = SSLContext.getInstance("TLSv1.3");

        context.init(inputs.keyManagers, inputs.trustManagers, inputs.random);

        if (skipEngine) {
            return context;
        }

        SSLEngine engine = context.createSSLEngine();
        configureTls13Engine(engine);

        return context;
    }

    /**
     * 39. Randomized seed flows into a second random producer — NO ISSUE.
     * generateSeed establishes randomized[seed], satisfying the seeded
     * SecureRandom constructor's requirement.
     * The second producer then establishes randomized[random] for Init.
     */
    public SSLContext test39RandomizedSeedAcrossProducers(char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);

        SecureRandom seedSource = new SecureRandom();
        byte[] seed = seedSource.generateSeed(32);
        SecureRandom random = new SecureRandom(seed);

        SSLContext context = SSLContext.getInstance("TLSv1.3");
        context.init(inputs.keyManagers, inputs.trustManagers, random);

        return context;
    }

    /**
     * 40. Rejected protocol originates at an API call inside a helper — ISSUE.
     * The CC annotation is on the actual getInstance call in the helper,
     * not on this helper invocation.
     */
    public SSLContext test40RejectedProtocolInsideHelper(char[] password)
            throws GeneralSecurityException, IOException {
        PreparedInputs inputs = preparedInputs(password);
        SSLContext context = acquireRejectedProtocolInHelper();

        initializeInHelper(context, inputs);
        return context;
    }

    // =====================================================================
    // HELPERS — NOT ADDITIONAL NUMBERED FIXTURES
    // =====================================================================

    /**
     * Produces all three required SSLContext Init inputs.
     *
     * The empty store demonstrates lifecycle/provenance only. It contains no
     * private-key identity or trusted certificate and is not a production
     * TLS configuration.
     *
     * password is caller-supplied char[] data with the provenance assumptions
     * stated in the class documentation.
     */
    private static PreparedInputs preparedInputs(char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load((InputStream) null, password);

        KeyManagerFactory keyFactory =
                KeyManagerFactory.getInstance("SunX509");
        keyFactory.init(store, password);
        KeyManager[] keyManagers = keyFactory.getKeyManagers();

        TrustManagerFactory trustFactory =
                TrustManagerFactory.getInstance("PKIX");
        trustFactory.init(store);
        TrustManager[] trustManagers = trustFactory.getTrustManagers();

        SecureRandom random = new SecureRandom();

        return new PreparedInputs(keyManagers, trustManagers, random);
    }

    /**
     * Completes the supporting SSLEngine rule in the
     * EnableProtocol, EnableCipher order.
     */
    private static void configureTls12Engine(SSLEngine engine) {
        engine.setUseClientMode(true);

        engine.setEnabledProtocols(new String[] {"TLSv1.2"});
        engine.setEnabledCipherSuites(
                new String[] {"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"});
    }

    /**
     * Completes the supporting SSLEngine rule in the
     * EnableCipher, EnableProtocol order.
     */
    private static void configureTls13Engine(SSLEngine engine) {
        engine.setUseClientMode(true);

        engine.setEnabledCipherSuites(
                new String[] {"TLS_AES_128_GCM_SHA256"});
        engine.setEnabledProtocols(new String[] {"TLSv1.3"});
    }

    /** Acquisition portion of test32's complete caller-context lifecycle. */
    private static SSLContext acquireTls12InHelper()
            throws GeneralSecurityException {
        return SSLContext.getInstance("TLSv1.2");
    }

    /** Initialization portion of tests32 and 40. */
    private static void initializeInHelper(
            SSLContext context,
            PreparedInputs inputs)
            throws GeneralSecurityException {
        context.init(inputs.keyManagers, inputs.trustManagers, inputs.random);
    }

    /** Actual constrained API finding location for test40. */
    private static SSLContext acquireRejectedProtocolInHelper()
            throws GeneralSecurityException {
        return SSLContext.getInstance("TLSv1.1"); // CC: GENERAL/InvalidValue "TLSv1.1"
    }

    private static final class PreparedInputs {
        private final KeyManager[] keyManagers;
        private final TrustManager[] trustManagers;
        private final SecureRandom random;

        private PreparedInputs(
                KeyManager[] keyManagers,
                TrustManager[] trustManagers,
                SecureRandom random) {
            this.keyManagers = keyManagers;
            this.trustManagers = trustManagers;
            this.random = random;
        }
    }

    private static final class ContextHolder {
        private SSLContext context;
    }
}