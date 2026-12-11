package com.example.crypto;

import javax.net.ssl.SSLParameters;

/**
 * 30 independent static-analysis source fixtures for SSLParameters.
 *
 * Target: Java 17. These are source fixtures, not a runnable JUnit suite.
 * Intentionally noncompliant examples must not be used in production.
 *
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Inspected rule:
 * JavaCryptographicArchitecture/src/SSLParameters.crysl
 *
 * Modeled events:
 * - Con1: SSLParameters()
 * - Con2: SSLParameters(cipherSuites)
 * - Con3: SSLParameters(cipherSuites, protocols)
 * - CipherSuite: setCipherSuites(cipherSuites)
 * - SetProtocol: setProtocols(protocols)
 *
 * Exact ORDER:
 * (Con1, ((CipherSuite, SetProtocol) | (SetProtocol, CipherSuite)))
 * | (Con2, SetProtocol)
 * | Con3
 *
 * Consequently:
 * - Con1 requires exactly one of each modeled setter, in either order.
 * - Con2 requires SetProtocol directly afterward.
 * - Con3 is already accepting.
 * - No repetition of either modeled setter is permitted.
 * - Constructor implementation details are not additional source events.
 * - Getters and other SSLParameters setters are not modeled ORDER events.
 *
 * Constraints:
 * - Every protocol element must belong to {"TLSv1.2", "TLSv1.3"}.
 * - If every protocol element belongs to {"TLSv1.2"}, every cipher-suite
 *   element must belong to the 12-entry allowlist exercised by test06.
 * - If every protocol element belongs to {"TLSv1.3"}, every cipher-suite
 *   element must be TLS_AES_128_GCM_SHA256 or TLS_AES_256_GCM_SHA384.
 * - An array containing both TLSv1.2 and TLSv1.3 satisfies neither
 *   single-version antecedent. Neither cipher-suite implication applies.
 * - Neither array has an explicit nonempty constraint.
 *
 * Predicates:
 * - There is no REQUIRES section.
 * - A compliant accepting trace ensures generatedSSLParameters[this].
 * - There is no FORBIDDEN section.
 *
 * CC annotation mapping:
 * - Invalid protocol or cipher suite: GENERAL/InvalidValue.
 *   The rule-object names protocols and cipherSuites map to GENERAL,
 *   not ALGORITHM.
 * - Missing mandatory setter:
 *   API_MISUSE/IncompleteOperation "javax.net.ssl.SSLParameters".
 * - Extra or incorrectly ordered modeled setter:
 *   API_MISUSE/UnexpectedCall "SSLParameters.<method>".
 *
 * Analysis boundaries:
 * - Each numbered public method is an independent fixture entry point.
 * - Private helpers are analyzed in their callers' contexts.
 * - No parameters are applied to a socket or engine, and no TLS handshake
 *   or downstream predicate-requiring operation is performed.
 * - NO ISSUE refers only to this pinned rule, not overall TLS security,
 *   provider support, runtime success, or findings from other analyzers.
 * - The pinned allowlists are not a complete list of secure JSSE suites.
 * - CC markers identify primary expected violations and representative
 *   source locations, not exact diagnostic counts.
 * - Branch, alias, field, helper, and loop precision requires scanner
 *   validation.
 *
 * Compilation, execution, and scanner validation were not performed.
 */
public class SSLParametersTests {

    // =====================================================================
    // SECTION 1: BASIC COMPLIANT CONSTRUCTOR TRACES — 01–06
    // =====================================================================

    /**
     * 01. Default constructor, cipher suites, then protocols — NO ISSUE.
     * Trace: Con1, CipherSuite, SetProtocol.
     */
    public SSLParameters test01DefaultCipherThenProtocol() {
        SSLParameters parameters = new SSLParameters();

        parameters.setCipherSuites(
                new String[] {"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"});
        parameters.setProtocols(new String[] {"TLSv1.2"}); // NO ISSUE

        return parameters;
    }

    /**
     * 02. Default constructor, protocols, then cipher suites — NO ISSUE.
     * Trace: Con1, SetProtocol, CipherSuite.
     */
    public SSLParameters test02DefaultProtocolThenCipher() {
        SSLParameters parameters = new SSLParameters();

        parameters.setProtocols(new String[] {"TLSv1.3"});
        parameters.setCipherSuites(
                new String[] {"TLS_AES_128_GCM_SHA256"}); // NO ISSUE

        return parameters;
    }

    /**
     * 03. Cipher-only constructor followed by protocols — NO ISSUE.
     * Trace: Con2, SetProtocol.
     */
    public SSLParameters test03CipherConstructorThenProtocol() {
        SSLParameters parameters = new SSLParameters(
                new String[] {"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"});

        parameters.setProtocols(new String[] {"TLSv1.2"}); // NO ISSUE

        return parameters;
    }

    /**
     * 04. Two-array constructor with TLS 1.2 suites — NO ISSUE.
     * Con3 alone is accepting; no subsequent setter is required.
     */
    public SSLParameters test04TwoArrayConstructorTls12() {
        return new SSLParameters(
                new String[] {
                        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
                },
                new String[] {"TLSv1.2"}); // NO ISSUE
    }

    /**
     * 05. Both cipher suites in the pinned TLS 1.3 allowlist — NO ISSUE.
     */
    public SSLParameters test05TwoArrayConstructorTls13() {
        return new SSLParameters(
                new String[] {
                        "TLS_AES_128_GCM_SHA256",
                        "TLS_AES_256_GCM_SHA384"
                },
                new String[] {"TLSv1.3"}); // NO ISSUE
    }

    /**
     * 06. Exercise the entire pinned TLS 1.2 cipher allowlist — NO ISSUE.
     *
     * This is rule coverage, not a recommendation to enable every entry.
     * Some entries may be unsupported by a particular Java 17 provider.
     */
    public SSLParameters test06AllPinnedTls12CipherSuites() {
        return new SSLParameters(
                new String[] {
                        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
                        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
                        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                        "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256",
                        "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384",
                        "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
                        "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
                        "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256",
                        "TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384",
                        "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256",
                        "TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384"
                },
                new String[] {"TLSv1.2"}); // NO ISSUE
    }

    // =====================================================================
    // SECTION 2: ARRAY EDGES AND UNMODELED SETTINGS — 07–11
    // =====================================================================

    /**
     * 07. Both allowed protocol versions and suites for each — NO ISSUE.
     * Both protocol values satisfy the unconditional protocol allowlist.
     * Neither single-version cipher-suite implication applies.
     */
    public SSLParameters test07MixedAllowedProtocols() {
        return new SSLParameters(
                new String[] {
                        "TLS_AES_128_GCM_SHA256",
                        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
                },
                new String[] {"TLSv1.3", "TLSv1.2"}); // NO ISSUE
    }

    /**
     * 08. Mixed protocols with a suite excluded from the TLS 1.2 allowlist
     * — NO ISSUE under this pinned rule.
     *
     * Intentional rule gap: both single-version antecedents are false.
     * This label is not an endorsement of this configuration.
     */
    public SSLParameters test08MixedProtocolsCipherConstraintGap() {
        return new SSLParameters(
                new String[] {"TLS_RSA_WITH_AES_128_CBC_SHA"},
                new String[] {"TLSv1.2", "TLSv1.3"}); // NO ISSUE
    }

    /**
     * 09. Duplicate allowed array elements — NO ISSUE.
     * Array duplication is not repetition of a modeled method event.
     */
    public SSLParameters test09DuplicateArrayElements() {
        return new SSLParameters(
                new String[] {
                        "TLS_AES_128_GCM_SHA256",
                        "TLS_AES_128_GCM_SHA256"
                },
                new String[] {"TLSv1.3", "TLSv1.3"}); // NO ISSUE
    }

    /**
     * 10. Empty protocol and cipher-suite arrays — NO ISSUE in this rule.
     *
     * Con3 completes ORDER. There are no nonempty-array constraints,
     * and membership checks have no disallowed elements to report.
     * This does not establish a usable TLS handshake configuration.
     */
    public SSLParameters test10EmptyArrays() {
        return new SSLParameters(
                new String[0],
                new String[0]); // NO ISSUE
    }

    /**
     * 11. Configure settings outside the event model — NO ISSUE.
     *
     * Endpoint identification, client authentication, ALPN, and cipher
     * preference are not constrained by this rule. Clearing endpoint
     * identification is not a security recommendation; verification
     * requirements or enforcement elsewhere are outside this fixture.
     */
    public SSLParameters test11UnmodeledSettings() {
        SSLParameters parameters = new SSLParameters(
                new String[] {"TLS_AES_128_GCM_SHA256"},
                new String[] {"TLSv1.3"});

        parameters.setEndpointIdentificationAlgorithm(null);
        parameters.setNeedClientAuth(false);
        parameters.setApplicationProtocols(
                new String[] {"h2", "http/1.1"});
        parameters.setUseCipherSuitesOrder(true);

        parameters.getProtocols();
        parameters.getApplicationProtocols();

        return parameters; // NO ISSUE
    }

    // =====================================================================
    // SECTION 3: VALUE-CONSTRAINT VIOLATIONS — 12–17
    // These fixtures complete an ORDER trace but violate value constraints.
    // =====================================================================

    /**
     * 12. TLS 1.1 is outside the protocol allowlist — ISSUE.
     * The expected finding concerns protocols, not constructor ordering.
     */
    public SSLParameters test12RejectedTls11Protocol() {
        return new SSLParameters(
                new String[] {"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
                new String[] {"TLSv1.1"}); // CC: GENERAL/InvalidValue "TLSv1.1"
    }

    /**
     * 13. One allowed protocol does not excuse another disallowed element
     * — ISSUE.
     * Trace Con2, SetProtocol is otherwise complete.
     */
    public SSLParameters test13OneDisallowedProtocolElement() {
        SSLParameters parameters = new SSLParameters(
                new String[] {"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"});

        parameters.setProtocols(
                new String[] {"TLSv1.2", "TLSv1.1"}); // CC: GENERAL/InvalidValue "TLSv1.1"

        return parameters;
    }

    /**
     * 14. TLS 1.2 with a suite outside its pinned allowlist — ISSUE.
     * Protocol-first setter ordering is legal; the cipher value is not.
     */
    public SSLParameters test14Tls12SuiteOutsideAllowlist() {
        SSLParameters parameters = new SSLParameters();

        parameters.setProtocols(new String[] {"TLSv1.2"});
        parameters.setCipherSuites(
                new String[] {"TLS_RSA_WITH_AES_128_CBC_SHA"}); // CC: GENERAL/InvalidValue "TLS_RSA_WITH_AES_128_CBC_SHA"

        return parameters;
    }

    /**
     * 15. Standard TLS 1.3 ChaCha20 suite omitted by the pinned rule — ISSUE.
     *
     * This finding is solely an allowlist violation. It is not a claim
     * that TLS_CHACHA20_POLY1305_SHA256 is inherently insecure.
     */
    public SSLParameters test15Tls13ChaChaExcludedByPinnedRule() {
        return new SSLParameters(
                new String[] {"TLS_CHACHA20_POLY1305_SHA256"},
                new String[] {"TLSv1.3"}); // CC: GENERAL/InvalidValue "TLS_CHACHA20_POLY1305_SHA256"
    }

    /**
     * 16. A pinned TLS 1.2 suite with TLS 1.3 only — ISSUE.
     * The suite is not in the active TLS 1.3 allowlist.
     */
    public SSLParameters test16Tls12SuiteWithTls13() {
        return new SSLParameters(
                new String[] {"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
                new String[] {"TLSv1.3"}); // CC: GENERAL/InvalidValue "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
    }

    /**
     * 17. A pinned TLS 1.3 suite with TLS 1.2 only — ISSUE.
     * The suite is not in the active TLS 1.2 allowlist.
     */
    public SSLParameters test17Tls13SuiteWithTls12() {
        return new SSLParameters(
                new String[] {"TLS_AES_128_GCM_SHA256"},
                new String[] {"TLSv1.2"}); // CC: GENERAL/InvalidValue "TLS_AES_128_GCM_SHA256"
    }

    // =====================================================================
    // SECTION 4: INCOMPLETE AND INVALID EVENT TRACES — 18–24
    // =====================================================================

    /**
     * 18. Default construction without either modeled setter — ISSUE.
     * Con1 is not an accepting trace.
     */
    public void test18DefaultConstructionOnly() {
        new SSLParameters(); // CC: API_MISUSE/IncompleteOperation "javax.net.ssl.SSLParameters"
    }

    /**
     * 19. Default construction followed only by cipher suites — ISSUE.
     * SetProtocol remains mandatory.
     */
    public void test19MissingProtocolsAfterCipherSetter() {
        SSLParameters parameters = new SSLParameters();

        parameters.setCipherSuites(
                new String[] {"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}); // CC: API_MISUSE/IncompleteOperation "javax.net.ssl.SSLParameters"
    }

    /**
     * 20. Default construction followed only by protocols — ISSUE.
     * CipherSuite remains mandatory.
     */
    public void test20MissingCipherSuitesAfterProtocolSetter() {
        SSLParameters parameters = new SSLParameters();

        parameters.setProtocols(
                new String[] {"TLSv1.3"}); // CC: API_MISUSE/IncompleteOperation "javax.net.ssl.SSLParameters"
    }

    /**
     * 21. Cipher-only construction without SetProtocol — ISSUE.
     * Con2 is not accepting by itself.
     */
    public void test21CipherConstructorWithoutProtocols() {
        new SSLParameters(
                new String[] {"TLS_AES_128_GCM_SHA256"}); // CC: API_MISUSE/IncompleteOperation "javax.net.ssl.SSLParameters"
    }

    /**
     * 22. Set protocols after the accepting two-array constructor — ISSUE.
     *
     * Java permits this setter, but Con3 has no subsequent modeled
     * transition in the pinned ORDER. The repeated value is still allowed.
     */
    public SSLParameters test22ProtocolSetterAfterTwoArrayConstructor() {
        SSLParameters parameters = new SSLParameters(
                new String[] {"TLS_AES_128_GCM_SHA256"},
                new String[] {"TLSv1.3"});

        parameters.setProtocols(
                new String[] {"TLSv1.3"}); // CC: API_MISUSE/UnexpectedCall "SSLParameters.setProtocols"

        return parameters;
    }

    /**
     * 23. Repeat a cipher setter after a complete default-constructor trace
     * — ISSUE.
     * Allowed values do not make the extra modeled event legal.
     */
    public SSLParameters test23RepeatedCipherSetterAfterCompletion() {
        SSLParameters parameters = new SSLParameters();

        parameters.setCipherSuites(
                new String[] {"TLS_AES_128_GCM_SHA256"});
        parameters.setProtocols(new String[] {"TLSv1.3"});

        parameters.setCipherSuites(
                new String[] {"TLS_AES_128_GCM_SHA256"}); // CC: API_MISUSE/UnexpectedCall "SSLParameters.setCipherSuites"

        return parameters;
    }

    /**
     * 24. Set cipher suites again after Con2 instead of proceeding directly
     * to SetProtocol — ISSUE.
     *
     * The marker identifies the first unexpected event. Providing protocols
     * later does not make the complete source trace conform to ORDER.
     */
    public SSLParameters test24CipherSetterBetweenCon2AndProtocol() {
        SSLParameters parameters = new SSLParameters(
                new String[] {"TLS_AES_128_GCM_SHA256"});

        parameters.setCipherSuites(
                new String[] {"TLS_AES_128_GCM_SHA256"}); // CC: API_MISUSE/UnexpectedCall "SSLParameters.setCipherSuites"

        parameters.setProtocols(new String[] {"TLSv1.3"});

        return parameters;
    }

    // =====================================================================
    // SECTION 5: COMPLEX DATAFLOW AND CONTROL FLOW — 25–30
    // =====================================================================

    /**
     * 25. Complete configuration through two aliases — NO ISSUE.
     * Both references identify the same object and its single event trace.
     */
    public SSLParameters test25SettersThroughAliases() {
        SSLParameters parameters = new SSLParameters();
        SSLParameters alias = parameters;

        alias.setCipherSuites(
                new String[] {"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"});
        parameters.setProtocols(new String[] {"TLSv1.2"});

        return alias; // NO ISSUE
    }

    /**
     * 26. Store the object in a field and configure it through a field read
     * — NO ISSUE.
     * The holder is fresh and local to this fixture.
     */
    public SSLParameters test26FieldFlow() {
        ParametersHolder holder = new ParametersHolder();

        holder.parameters = new SSLParameters(
                new String[] {"TLS_AES_128_GCM_SHA256"});

        holder.parameters.setProtocols(new String[] {"TLSv1.3"});
        holder.parameters.getCipherSuites();

        return holder.parameters; // NO ISSUE
    }

    /**
     * 27. Cipher-array production and protocol configuration cross helpers
     * — NO ISSUE.
     *
     * In the caller's complete interprocedural trace, Con2 receives known
     * allowed suites and is followed by SetProtocol in the helper.
     */
    public SSLParameters test27ConfigurationAcrossHelpers() {
        SSLParameters parameters = new SSLParameters(
                tls13CipherSuitesInHelper());

        configureTls13ProtocolsInHelper(parameters);

        return parameters; // NO ISSUE
    }

    /**
     * 28. Both branches complete an allowed setter order — NO ISSUE.
     *
     * The TLS 1.2 branch uses CipherSuite, SetProtocol.
     * The TLS 1.3 branch uses SetProtocol, CipherSuite.
     * Each concrete path configures both arrays exactly once.
     */
    public SSLParameters test28CompleteConfigurationOnBothBranches(
            boolean useTls12) {
        SSLParameters parameters = new SSLParameters();

        if (useTls12) {
            parameters.setCipherSuites(
                    new String[] {"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"});
            parameters.setProtocols(new String[] {"TLSv1.2"});
        } else {
            parameters.setProtocols(new String[] {"TLSv1.3"});
            parameters.setCipherSuites(
                    new String[] {"TLS_AES_128_GCM_SHA256"});
        }

        return parameters; // NO ISSUE
    }

    /**
     * 29. Early return skips the mandatory protocol setter — ISSUE when
     * stopEarly is true.
     *
     * The other branch completes Con1, CipherSuite, SetProtocol.
     */
    public void test29EarlyReturnBeforeProtocol(boolean stopEarly) {
        SSLParameters parameters = new SSLParameters();

        parameters.setCipherSuites(
                new String[] {"TLS_AES_128_GCM_SHA256"});

        if (stopEarly) {
            return; // CC: API_MISUSE/IncompleteOperation "javax.net.ssl.SSLParameters"
        }

        parameters.setProtocols(new String[] {"TLSv1.3"});
    }

    /**
     * 30. Construct a fresh, fully configured object per loop iteration
     * — NO ISSUE.
     *
     * Every object has its own accepting Con3 trace. This does not repeat
     * configuration events on one object. Zero iterations create no
     * SSLParameters objects.
     */
    public SSLParameters[] test30IndependentObjectsInLoop(int count) {
        if (count < 0) {
            throw new IllegalArgumentException("count must be nonnegative");
        }

        SSLParameters[] parameters = new SSLParameters[count];

        for (int i = 0; i < count; i++) {
            parameters[i] = new SSLParameters(
                    new String[] {"TLS_AES_128_GCM_SHA256"},
                    new String[] {"TLSv1.3"}); // NO ISSUE
        }

        return parameters;
    }

    // =====================================================================
    // HELPERS — NOT ADDITIONAL NUMBERED FIXTURES
    // =====================================================================

    /** Supplies test27 with both suites allowed for TLS 1.3. */
    private static String[] tls13CipherSuitesInHelper() {
        return new String[] {
                "TLS_AES_128_GCM_SHA256",
                "TLS_AES_256_GCM_SHA384"
        };
    }

    /** Completes the Con2 trace of the object supplied by test27. */
    private static void configureTls13ProtocolsInHelper(
            SSLParameters parameters) {
        parameters.setProtocols(new String[] {"TLSv1.3"});
    }

    private static final class ParametersHolder {
        private SSLParameters parameters;
    }
}