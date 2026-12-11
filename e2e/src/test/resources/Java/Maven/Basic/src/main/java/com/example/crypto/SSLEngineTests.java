package com.example.crypto;

import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.SecureRandom;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;

/**
 * 30 static-analysis source fixtures for javax.net.ssl.SSLEngine.
 *
 * These are source fixtures, not a runnable JUnit suite.
 * Target: Java 17.
 * DO NOT use deliberately noncompliant cases in production.
 *
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * SSLEngine is abstract, not directly instantiated by these fixtures.
 *
 * Inspected SSLEngine rule:
 * - EnableCipher: setEnabledCipherSuites(cipherSuites).
 * - EnableProtocol: setEnabledProtocols(protocols).
 * - ORDER: (EnableCipher, EnableProtocol)
 *          | (EnableProtocol, EnableCipher).
 * - ENSURES: generatedSSLEngine[this].
 * - No REQUIRES, FORBIDDEN or NEGATES clauses.
 *
 * Each engine must receive exactly one of each modeled setter, in either
 * order. Repetition is not permitted by this ORDER, even though the JCA
 * API permits reconfiguration.
 *
 * Value constraints:
 * - Protocol elements must be TLSv1.2 or TLSv1.3.
 * - For TLSv1.2-only protocol arrays, cipher elements must belong to:
 *   TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
 *   TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
 *   TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
 *   TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
 *   TLS_DHE_DSS_WITH_AES_128_GCM_SHA256
 *   TLS_DHE_DSS_WITH_AES_256_GCM_SHA384
 *   TLS_DHE_RSA_WITH_AES_128_GCM_SHA256
 *   TLS_DHE_RSA_WITH_AES_256_GCM_SHA384
 *   TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256
 *   TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384
 *   TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256
 *   TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384
 * - For TLSv1.3-only protocol arrays, cipher elements must belong to:
 *   TLS_AES_128_GCM_SHA256
 *   TLS_AES_256_GCM_SHA384
 * - There is no explicit nonempty-array constraint.
 *
 * Mixed-protocol interpretation:
 * The inspected SonarCrypto repository pins CryptoAnalysis revision
 * 2468bf9a48e6997b9a9825b21f2c9f08eea2de7b.
 * Its ValueConstraint evaluator rejects membership when any extracted
 * array element is outside the allowed set. Its BinaryConstraint evaluator
 * treats an implication with a false antecedent as satisfied.
 *
 * Therefore, for an array containing both TLSv1.2 and TLSv1.3, both
 * singleton-version antecedents are false. Fixture 30 deliberately exposes
 * the resulting constraint gap.
 *
 * Supporting rules inspected at the same ruleset revision:
 * - KeyStore: compliant Get, Load supplies generatedKeyStore.
 * - KeyManagerFactory: compliant Get, Init, GetKeyMng supplies
 *   generatedKeyManagers for the returned array.
 * - TrustManagerFactory: compliant Get, Init, GetTrustMng supplies
 *   generatedTrustManagers for the returned array.
 * - SecureRandom: default construction supplies randomized[this].
 * - SSLContext: Get, Init, Engine?; TLSv1.3 is an allowed instance protocol.
 *   Init consumes proven manager arrays and a proven random source.
 *   Each fixture creates at most one engine per fresh context.
 * - SSLParameters: its two-array constructor completes its own ORDER.
 *   Fixture 18 uses compliant values for that separate rule.
 *
 * Intended diagnostic classification:
 * - Invalid protocol or cipher-suite values -> GENERAL/InvalidValue.
 *   The rule variables are protocols and cipherSuites, not algorithm.
 * - An unfinished setter trace -> API_MISUSE/IncompleteOperation.
 * - A repeated modeled setter -> API_MISUSE/UnexpectedCall.
 *
 * JCA and analysis distinctions:
 * - Successful setters do not establish a successful TLS handshake.
 * - Handshake, wrap/unwrap, client/server mode, endpoint identification,
 *   client authentication and orderly closure are outside this rule.
 * - No handshake or transport is performed by these fixtures.
 * - Supported names may nevertheless be disabled by security policy.
 * - Unsupported names or null setter arrays can cause runtime rejection.
 *   Runtime rejection is not itself a finding under this CrySL rule.
 * - ChaCha20-Poly1305 is excluded by this pinned TLSv1.3 allowlist.
 *   That exclusion is not a claim that ChaCha20-Poly1305 is insecure.
 * - SSLContext's generatedSSLEngine predicate does not replace the
 *   SSLEngine rule's own setter-order obligation.
 *
 * Explicit assumptions:
 * - Numbered methods are independent fixture entry points.
 * - Private helpers are analyzed in their callers' contexts.
 * - Inputs supply fresh, non-null, caller-owned streams containing usable
 *   PKCS12 stores and correct external char[] passwords.
 * - Passwords are neither hard-coded nor derived from String values.
 * - The key store contains suitable private-key/certificate entries; the
 *   trust store contains suitable trusted X.509 certificates.
 * - Streams remain caller-owned and are not closed here.
 * - For normal-return traces, the provider supports the selected names.
 *   The TLSv1.3 context is assumed also to support TLSv1.2, as in the
 *   intended Java 17 SunJSSE configuration.
 * - Arrays are extracted completely. Aliases, fields, branches and fresh
 *   per-iteration objects are tracked with sufficient precision.
 * - JDK implementation bodies are library code. No summary expands
 *   setSSLParameters into the two modeled engine setter events.
 *   Fixture 18 depends on this application-only analysis scope.
 *
 * ISSUE and NO ISSUE denote rule-derived expectations, not security
 * guarantees or verified scanner output.
 *
 * CC annotations identify intended primary findings, not exact counts.
 * Incomplete-operation markers are placed at the engine-producing call;
 * scanner reporting locations may differ. Cascading findings, exception
 * paths and analysis precision require validation with the target scanner.
 *
 * Compilation, execution and scanner validation were not performed.
 */
public class SSLEngineTests {

    // =========================================================================
    // SECTION 1: BASIC COMPLIANT CONFIGURATIONS
    // =========================================================================

    /** 01. TLSv1.2, cipher setter followed by protocol setter - NO ISSUE. */
    public SSLEngine test01Tls12CipherThenProtocol(Inputs inputs)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine engine = context.createSSLEngine();
        engine.setUseClientMode(true);

        engine.setEnabledCipherSuites(
                new String[] {"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"});
        engine.setEnabledProtocols(new String[] {"TLSv1.2"});

        return engine;
    }

    /** 02. TLSv1.2, protocol setter followed by cipher setter - NO ISSUE. */
    public SSLEngine test02Tls12ProtocolThenCipher(Inputs inputs)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine engine = context.createSSLEngine("example.test", 443);
        engine.setUseClientMode(true);

        engine.setEnabledProtocols(new String[] {"TLSv1.2"});
        engine.setEnabledCipherSuites(
                new String[] {"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"});

        return engine;
    }

    /** 03. TLSv1.3 with the listed AES-128 suite, cipher first - NO ISSUE. */
    public SSLEngine test03Tls13CipherThenProtocol(Inputs inputs)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine engine = context.createSSLEngine();
        engine.setUseClientMode(true);

        engine.setEnabledCipherSuites(new String[] {"TLS_AES_128_GCM_SHA256"});
        engine.setEnabledProtocols(new String[] {"TLSv1.3"});

        return engine;
    }

    /** 04. TLSv1.3 with the listed AES-256 suite, protocol first - NO ISSUE. */
    public SSLEngine test04Tls13ProtocolThenCipher(Inputs inputs)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine engine = context.createSSLEngine("example.test", 443);
        engine.setUseClientMode(true);

        engine.setEnabledProtocols(new String[] {"TLSv1.3"});
        engine.setEnabledCipherSuites(new String[] {"TLS_AES_256_GCM_SHA384"});

        return engine;
    }

    /** 05. Multiple listed TLSv1.2 cipher suites in one setter - NO ISSUE. */
    public SSLEngine test05MultipleTls12Suites(Inputs inputs)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine engine = context.createSSLEngine();
        engine.setUseClientMode(true);

        engine.setEnabledProtocols(new String[] {"TLSv1.2"});
        engine.setEnabledCipherSuites(new String[] {
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
        });

        return engine;
    }

    /** 06. Both listed TLSv1.3 cipher suites in one setter - NO ISSUE. */
    public SSLEngine test06BothTls13Suites(Inputs inputs)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine engine = context.createSSLEngine();
        engine.setUseClientMode(true);

        engine.setEnabledCipherSuites(new String[] {
                "TLS_AES_128_GCM_SHA256",
                "TLS_AES_256_GCM_SHA384"
        });
        engine.setEnabledProtocols(new String[] {"TLSv1.3"});

        return engine;
    }

    // =========================================================================
    // SECTION 2: COMPLIANT EDGE AND INTERPROCEDURAL CASES
    // =========================================================================

    /**
     * 07. Getter calls between the two setters - NO ISSUE.
     * Getters neither advance nor reset the modeled setter lifecycle.
     */
    public SSLEngine test07MetadataInterleaving(Inputs inputs)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine engine = context.createSSLEngine();
        engine.setUseClientMode(true);

        engine.setEnabledCipherSuites(new String[] {"TLS_AES_128_GCM_SHA256"});
        engine.getEnabledCipherSuites();
        engine.getEnabledProtocols();
        engine.setEnabledProtocols(new String[] {"TLSv1.3"});
        engine.getEnabledProtocols();

        return engine;
    }

    /**
     * 08. Both configuration arrays are empty - NO ISSUE under the pinned
     * membership constraints and stated extraction assumptions.
     *
     * Both setter events occur; there are no disallowed array elements.
     * This deliberately unusable configuration cannot negotiate a TLS
     * connection. NO ISSUE must not be interpreted as secure configuration.
     */
    public SSLEngine test08EmptyConfigurationArrays(Inputs inputs)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine engine = context.createSSLEngine();
        engine.setUseClientMode(true);

        engine.setEnabledCipherSuites(new String[0]);
        engine.setEnabledProtocols(new String[0]);

        return engine;
    }

    /**
     * 09. Compile-time String concatenations produce permitted values -
     * NO ISSUE. These expressions are constant-folded by the Java compiler.
     */
    public SSLEngine test09CompileTimeConstantExpressions(Inputs inputs)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine engine = context.createSSLEngine();
        engine.setUseClientMode(true);

        engine.setEnabledProtocols(new String[] {"TLSv1." + "3"});
        engine.setEnabledCipherSuites(
                new String[] {"TLS_AES_128_GCM_" + "SHA256"});

        return engine;
    }

    /**
     * 10. Complete the setter pair through two aliases - NO ISSUE.
     * Both references denote the same engine instance.
     */
    public SSLEngine test10AliasConfiguration(Inputs inputs)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine original = context.createSSLEngine();
        original.setUseClientMode(true);
        SSLEngine alias = original;

        original.setEnabledCipherSuites(new String[] {"TLS_AES_128_GCM_SHA256"});
        alias.setEnabledProtocols(new String[] {"TLSv1.3"});

        return alias;
    }

    /**
     * 11. Configure an engine held in a fresh object's field - NO ISSUE.
     * Field accesses preserve the identity of the one created engine.
     */
    public SSLEngine test11FieldStoredEngine(Inputs inputs)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        EngineHolder holder = new EngineHolder();
        holder.engine = context.createSSLEngine();
        holder.engine.setUseClientMode(true);

        holder.engine.setEnabledProtocols(new String[] {"TLSv1.3"});
        holder.engine.setEnabledCipherSuites(
                new String[] {"TLS_AES_256_GCM_SHA384"});

        return holder.engine;
    }

    /**
     * 12. The second setter is in a private helper - NO ISSUE.
     * The caller's cipher event and the helper's protocol event form one
     * valid trace on the same engine.
     */
    public SSLEngine test12CompletionInHelper(Inputs inputs)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine engine = context.createSSLEngine();
        engine.setUseClientMode(true);

        engine.setEnabledCipherSuites(new String[] {"TLS_AES_128_GCM_SHA256"});
        enableTls13Protocol(engine);

        return engine;
    }

    /**
     * 13. Each branch completes the pair in a permitted order - NO ISSUE.
     * The selected TLSv1.3 suite is permitted on both branches.
     */
    public SSLEngine test13BothOrdersInBranches(
            Inputs inputs, boolean protocolFirst)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine engine = context.createSSLEngine();
        engine.setUseClientMode(true);

        if (protocolFirst) {
            engine.setEnabledProtocols(new String[] {"TLSv1.3"});
            engine.setEnabledCipherSuites(new String[] {"TLS_AES_128_GCM_SHA256"});
        } else {
            engine.setEnabledCipherSuites(new String[] {"TLS_AES_256_GCM_SHA384"});
            engine.setEnabledProtocols(new String[] {"TLSv1.3"});
        }

        return engine;
    }

    /**
     * 14. A fresh context and engine in each loop iteration - NO ISSUE.
     * Each array entry supplies independent input streams.
     *
     * Zero iterations create no engine. The setter pair is repeated across
     * different engines, not on a single engine.
     */
    public SSLEngine[] test14FreshEnginesInLoop(Inputs[] inputsPerEngine)
            throws GeneralSecurityException, IOException {
        SSLEngine[] engines = new SSLEngine[inputsPerEngine.length];

        for (int i = 0; i < inputsPerEngine.length; i++) {
            SSLContext context = initializedContext(inputsPerEngine[i]);
            SSLEngine engine = context.createSSLEngine();
            engine.setUseClientMode(true);

            engine.setEnabledProtocols(new String[] {"TLSv1.3"});
            engine.setEnabledCipherSuites(new String[] {"TLS_AES_128_GCM_SHA256"});
            engines[i] = engine;
        }

        return engines;
    }

    // =========================================================================
    // SECTION 3: INCOMPLETE AND REPEATED MODELED OPERATIONS
    // =========================================================================

    /**
     * 15. Set only cipher suites - ISSUE.
     * EnableProtocol is still required when the local engine's trace ends.
     */
    public void test15OnlyCipherSuites(Inputs inputs)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine engine = context.createSSLEngine(); // CC: API_MISUSE/IncompleteOperation "javax.net.ssl.SSLEngine"
        engine.setUseClientMode(true);

        engine.setEnabledCipherSuites(new String[] {"TLS_AES_128_GCM_SHA256"});
    }

    /**
     * 16. Set only protocols - ISSUE.
     * EnableCipher is still required when the local engine's trace ends.
     */
    public void test16OnlyProtocols(Inputs inputs)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine engine = context.createSSLEngine(); // CC: API_MISUSE/IncompleteOperation "javax.net.ssl.SSLEngine"
        engine.setUseClientMode(true);

        engine.setEnabledProtocols(new String[] {"TLSv1.3"});
    }

    /**
     * 17. Use provider defaults without either modeled setter - ISSUE.
     * The engine is seeded by SSLContext.createSSLEngine.
     *
     * Client mode and getters do not replace the required setter events.
     * This finding is not proof that the provider defaults are unsafe.
     */
    public void test17ProviderDefaultsDoNotCompleteOrder(Inputs inputs)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine engine = context.createSSLEngine(); // CC: API_MISUSE/IncompleteOperation "javax.net.ssl.SSLEngine"
        engine.setUseClientMode(true);

        engine.getEnabledCipherSuites();
        engine.getEnabledProtocols();
    }

    /**
     * 18. Configure only through SSLParameters - ISSUE under the stated
     * application-only analysis scope.
     *
     * The SSLParameters constructor is compliant, but setSSLParameters is
     * not an event in SSLEngine.crysl. No explicit engine setter pair occurs.
     *
     * JCA applies the configuration. This is a modeling limitation, not an
     * assertion that using SSLParameters is inherently insecure.
     */
    public void test18SslParametersOnly(Inputs inputs)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine engine = context.createSSLEngine(); // CC: API_MISUSE/IncompleteOperation "javax.net.ssl.SSLEngine"
        engine.setUseClientMode(true);

        SSLParameters parameters = new SSLParameters(
                new String[] {"TLS_AES_128_GCM_SHA256"},
                new String[] {"TLSv1.3"});
        engine.setSSLParameters(parameters);
    }

    /**
     * 19. Repeat the cipher setter before setting protocols - ISSUE.
     * After the first EnableCipher, only EnableProtocol is permitted.
     */
    public void test19RepeatedCipherBeforeProtocol(Inputs inputs)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine engine = context.createSSLEngine();
        engine.setUseClientMode(true);

        engine.setEnabledCipherSuites(new String[] {"TLS_AES_128_GCM_SHA256"});
        engine.setEnabledCipherSuites(new String[] {"TLS_AES_256_GCM_SHA384"}); // CC: API_MISUSE/UnexpectedCall "SSLEngine.setEnabledCipherSuites"
        engine.setEnabledProtocols(new String[] {"TLSv1.3"});
    }

    /**
     * 20. Repeat the protocol setter before setting cipher suites - ISSUE.
     * Repeating an identical value still repeats the modeled event.
     */
    public void test20RepeatedProtocolBeforeCipher(Inputs inputs)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine engine = context.createSSLEngine();
        engine.setUseClientMode(true);

        engine.setEnabledProtocols(new String[] {"TLSv1.3"});
        engine.setEnabledProtocols(new String[] {"TLSv1.3"}); // CC: API_MISUSE/UnexpectedCall "SSLEngine.setEnabledProtocols"
        engine.setEnabledCipherSuites(new String[] {"TLS_AES_128_GCM_SHA256"});
    }

    /**
     * 21. Add a third modeled setter after a complete pair - ISSUE.
     * The accepted trace has no outgoing transition for another setter.
     */
    public void test21ThirdSetterAfterCompletePair(Inputs inputs)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine engine = context.createSSLEngine();
        engine.setUseClientMode(true);

        engine.setEnabledCipherSuites(new String[] {"TLS_AES_128_GCM_SHA256"});
        engine.setEnabledProtocols(new String[] {"TLSv1.3"});
        engine.setEnabledProtocols(new String[] {"TLSv1.3"}); // CC: API_MISUSE/UnexpectedCall "SSLEngine.setEnabledProtocols"
    }

    /**
     * 22. Repeat a setter through an alias after completion - ISSUE.
     * A different reference does not reset the engine's modeled state.
     */
    public void test22RepeatedCipherThroughAlias(Inputs inputs)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine original = context.createSSLEngine();
        original.setUseClientMode(true);
        SSLEngine alias = original;

        original.setEnabledProtocols(new String[] {"TLSv1.3"});
        original.setEnabledCipherSuites(new String[] {"TLS_AES_128_GCM_SHA256"});
        alias.setEnabledCipherSuites(new String[] {"TLS_AES_128_GCM_SHA256"}); // CC: API_MISUSE/UnexpectedCall "SSLEngine.setEnabledCipherSuites"
    }

    /**
     * 23. A loop repeats the protocol setter on the same engine - ISSUE.
     * The first iteration completes the pair; the second violates ORDER.
     * The CC marker identifies the second-iteration finding at this line.
     */
    public void test23RepeatedProtocolInLoop(Inputs inputs)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine engine = context.createSSLEngine();
        engine.setUseClientMode(true);
        engine.setEnabledCipherSuites(new String[] {"TLS_AES_128_GCM_SHA256"});

        for (int i = 0; i < 2; i++) {
            engine.setEnabledProtocols(new String[] {"TLSv1.3"}); // CC: API_MISUSE/UnexpectedCall "SSLEngine.setEnabledProtocols"
        }
    }

    /**
     * 24. Complete the pair only conditionally - ISSUE when configureProtocol
     * is false. The true branch, considered alone, has NO ISSUE.
     */
    public void test24ConditionalCompletion(
            Inputs inputs, boolean configureProtocol)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine engine = context.createSSLEngine(); // CC: API_MISUSE/IncompleteOperation "javax.net.ssl.SSLEngine"
        engine.setUseClientMode(true);
        engine.setEnabledCipherSuites(new String[] {"TLS_AES_128_GCM_SHA256"});

        if (configureProtocol) {
            engine.setEnabledProtocols(new String[] {"TLSv1.3"});
        }
    }

    // =========================================================================
    // SECTION 4: VALUE VIOLATIONS AND A MIXED-PROTOCOL CONSTRAINT GAP
    // =========================================================================

    /**
     * 25. Select TLSv1.1 - ISSUE.
     * The two-event order is complete, but the protocol is outside the
     * pinned allowlist. Provider support does not make it rule-compliant.
     */
    public void test25LegacyProtocol(Inputs inputs)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine engine = context.createSSLEngine();
        engine.setUseClientMode(true);

        engine.setEnabledProtocols(new String[] {"TLSv1.1"}); // CC: GENERAL/InvalidValue "TLSv1.1"
        engine.setEnabledCipherSuites(
                new String[] {"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"});
    }

    /**
     * 26. Include one legacy protocol beside a permitted protocol - ISSUE.
     * A permitted element does not excuse a disallowed array element.
     */
    public void test26MixedPermittedAndLegacyProtocols(Inputs inputs)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine engine = context.createSSLEngine();
        engine.setUseClientMode(true);

        engine.setEnabledProtocols(new String[] {"TLSv1.3", "TLSv1.1"}); // CC: GENERAL/InvalidValue "TLSv1.1"
        engine.setEnabledCipherSuites(new String[] {"TLS_AES_128_GCM_SHA256"});
    }

    /**
     * 27. TLSv1.2 with a CBC suite outside the listed GCM suites - ISSUE.
     * This is an allowlist violation, not a MODE finding: cipherSuites is
     * classified as GENERAL by the inspected converter.
     */
    public void test27Tls12SuiteOutsideAllowlist(Inputs inputs)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine engine = context.createSSLEngine();
        engine.setUseClientMode(true);

        engine.setEnabledProtocols(new String[] {"TLSv1.2"});
        engine.setEnabledCipherSuites(new String[] {"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"}); // CC: GENERAL/InvalidValue "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"
    }

    /**
     * 28. TLSv1.3 with ChaCha20-Poly1305 - ISSUE under this pinned allowlist.
     * The rule permits only the two named AES-GCM suites for TLSv1.3-only
     * configuration. This is not a general security judgment on ChaCha20.
     */
    public void test28Tls13ChaChaExcludedByPinnedRule(Inputs inputs)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine engine = context.createSSLEngine();
        engine.setUseClientMode(true);

        engine.setEnabledProtocols(new String[] {"TLSv1.3"});
        engine.setEnabledCipherSuites(new String[] {"TLS_CHACHA20_POLY1305_SHA256"}); // CC: GENERAL/InvalidValue "TLS_CHACHA20_POLY1305_SHA256"
    }

    /**
     * 29. TLSv1.3-only protocols with a listed TLSv1.2 suite - ISSUE.
     * Membership in the TLSv1.2 list does not satisfy the TLSv1.3 implication.
     */
    public void test29ProtocolSuiteMismatch(Inputs inputs)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine engine = context.createSSLEngine();
        engine.setUseClientMode(true);

        engine.setEnabledProtocols(new String[] {"TLSv1.3"});
        engine.setEnabledCipherSuites(new String[] {"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}); // CC: GENERAL/InvalidValue "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
    }

    /**
     * 30. Both permitted protocol versions with an unlisted CBC suite -
     * NO ISSUE under the pinned evaluator and complete array extraction.
     *
     * The general protocol constraint passes. The TLSv1.2-only antecedent
     * fails because TLSv1.3 is present; the TLSv1.3-only antecedent fails
     * because TLSv1.2 is present. Both suite implications are therefore
     * satisfied without enforcing either cipher-suite allowlist.
     *
     * This deliberately exposes a rule-coverage gap. It is not a recommended
     * TLS configuration or a claim of security. A revised ruleset or a
     * different evaluator may produce a different result.
     */
    public SSLEngine test30MixedProtocolImplicationGap(Inputs inputs)
            throws GeneralSecurityException, IOException {
        SSLContext context = initializedContext(inputs);
        SSLEngine engine = context.createSSLEngine();
        engine.setUseClientMode(true);

        engine.setEnabledProtocols(new String[] {"TLSv1.2", "TLSv1.3"});
        engine.setEnabledCipherSuites(
                new String[] {"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"});

        return engine;
    }

    // =========================================================================
    // HELPERS AND INPUT HOLDER: NOT ADDITIONAL NUMBERED FIXTURES
    // =========================================================================

    /**
     * Produces an initialized context using compliant supporting API traces -
     * NO ISSUE under the stated input and interprocedural assumptions.
     *
     * Each returned context is used for at most one createSSLEngine call.
     * The engine-producing call remains in each numbered fixture so that
     * incomplete-operation annotations can be placed at that call site.
     */
    private static SSLContext initializedContext(Inputs inputs)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(inputs.keyStoreInput(), inputs.keyStorePassword());

        KeyManagerFactory keyFactory = KeyManagerFactory.getInstance("SunX509");
        keyFactory.init(keyStore, inputs.privateKeyPassword());
        KeyManager[] keyManagers = keyFactory.getKeyManagers();

        KeyStore trustStore = KeyStore.getInstance("PKCS12");
        trustStore.load(inputs.trustStoreInput(), inputs.trustStorePassword());

        TrustManagerFactory trustFactory = TrustManagerFactory.getInstance("PKIX");
        trustFactory.init(trustStore);
        TrustManager[] trustManagers = trustFactory.getTrustManagers();

        SecureRandom random = new SecureRandom();
        SSLContext context = SSLContext.getInstance("TLSv1.3");
        context.init(keyManagers, trustManagers, random);

        return context;
    }

    /**
     * Completes fixture 12's cipher-first trace - NO ISSUE in that caller's
     * context. This helper is not an independent fixture entry point.
     */
    private static void enableTls13Protocol(SSLEngine engine) {
        engine.setEnabledProtocols(new String[] {"TLSv1.3"});
    }

    private static final class EngineHolder {
        private SSLEngine engine;
    }

    /**
     * External test inputs, not embedded credentials or a production API.
     *
     * Supply independent, freshly opened streams for each fixture execution
     * and each iteration of fixture 14. No driver or sample passwords are
     * supplied, avoiding unrelated hard-coded-password findings.
     */
    public record Inputs(
            InputStream keyStoreInput,
            char[] keyStorePassword,
            char[] privateKeyPassword,
            InputStream trustStoreInput,
            char[] trustStorePassword) {
    }
}