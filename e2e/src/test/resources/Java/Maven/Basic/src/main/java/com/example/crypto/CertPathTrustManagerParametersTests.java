package com.example.crypto;

import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.Provider;
import java.security.Security;
import java.security.cert.CertPathParameters;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CertSelector;
import java.util.Collections;
import java.util.Set;
import javax.net.ssl.CertPathTrustManagerParameters;
import javax.net.ssl.ManagerFactoryParameters;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;

/**
 * 30 static-analysis source fixtures: 10 base, 10 edge, 10 complex.
 * These are not a runnable JUnit suite.
 *
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * CertPathTrustManagerParameters.crysl:
 * - ORDER: Con
 * - REQUIRES: generatedCertPathParameters[params]
 * - ENSURES: generatedManagerFactoryParameters[this]
 * - No value constraints, getters, or required consumer lifecycle.
 *
 * Supporting pinned rules:
 * - PKIXParameters and PKIXBuilderParameters constructors establish
 *   generatedCertPathParameters on their constructed objects.
 * - Their KeyStore constructor paths require generatedKeyStore.
 * - Their Set constructor paths do not require generatedTrustAnchor.
 * - KeyStore.load establishes generatedKeyStore.
 * - TrustManagerFactory ORDER is Get, Init, GetTrustMng?.
 *
 * Preconditions, except where a fixture deliberately violates them:
 * - anchors is non-null, non-empty, and contains intended TrustAnchor objects.
 * - Input streams contain valid PKCS12 stores with at least one trusted
 *   X.509 certificate entry; passwords are supplied char[] values, not
 *   hardcoded or created from Strings in these fixtures.
 * - The caller owns and closes supplied InputStreams.
 * - External unproven parameters are non-null and implement clone correctly,
 *   but have no visible generatedCertPathParameters proof at fixture entry.
 * - Consumer cases use JDK 17 SunJSSE. Test08 assumes the default PKIX
 *   provider selected by getInstance is SunJSSE.
 *
 * NO ISSUE means no expected violation of the relevant pinned rules under
 * these preconditions, not a production-security or handshake guarantee.
 * API-only ISSUE cases explicitly say that no rule finding is asserted.
 * Clone probes have no producer ENSURES for their returned copies in these
 * rules; actual findings depend on the analyzer's clone/alias modeling.
 * CC comments describe expected findings, not scanner-specific error codes
 * or an exact diagnostic count. Interprocedural, field, branch, and loop
 * cases depend on analysis precision. Negative cases may throw before later
 * statements execute. Not compiled, executed, or scanner-verified.
 */
public class CertPathTrustManagerParametersTests {

    // =========================================================================
    // SECTION 1: BASE CASES - 01-10
    // =========================================================================

    /**
     * 01. Prepared PKIXParameters, constructor only - NO ISSUE.
     * Construction completes the target lifecycle. Neither getParameters()
     * nor consumption by TrustManagerFactory is required by the target rule.
     */
    public CertPathTrustManagerParameters test01PkixConstructorOnly(
            Set<TrustAnchor> anchors) throws GeneralSecurityException {
        PKIXParameters path = new PKIXParameters(anchors);
        return new CertPathTrustManagerParameters(path);
    }

    /**
     * 02. Prepared PKIXBuilderParameters from trust anchors - NO ISSUE.
     * The supporting constructor supplies generatedCertPathParameters.
     */
    public CertPathTrustManagerParameters test02BuilderFromTrustAnchors(
            Set<TrustAnchor> anchors) throws GeneralSecurityException {
        PKIXBuilderParameters path =
                new PKIXBuilderParameters(anchors, new X509CertSelector());
        return new CertPathTrustManagerParameters(path);
    }

    /**
     * 03. PKIXParameters from a loaded trust store - NO ISSUE.
     * load establishes generatedKeyStore; the PKIX constructor establishes
     * generatedCertPathParameters. See the stream/password preconditions.
     */
    public CertPathTrustManagerParameters test03PkixFromLoadedTrustStore(
            InputStream input, char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore trustStore = KeyStore.getInstance("PKCS12");
        trustStore.load(input, password);

        PKIXParameters path = new PKIXParameters(trustStore);
        return new CertPathTrustManagerParameters(path);
    }

    /**
     * 04. PKIXBuilderParameters from a loaded trust store - NO ISSUE.
     * Covers the builder's KeyStore constructor rather than its Set overload.
     */
    public CertPathTrustManagerParameters test04BuilderFromLoadedTrustStore(
            InputStream input, char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore trustStore = KeyStore.getInstance("PKCS12");
        trustStore.load(input, password);

        PKIXBuilderParameters path =
                new PKIXBuilderParameters(trustStore, new X509CertSelector());
        return new CertPathTrustManagerParameters(path);
    }

    /**
     * 05. Superclass and interface aliases - NO ISSUE.
     * Upcasting the same object does not remove its preparation proof.
     * The wrapper can also be referenced as ManagerFactoryParameters.
     */
    public ManagerFactoryParameters test05SuperclassAndInterfaceAliases(
            Set<TrustAnchor> anchors) throws GeneralSecurityException {
        PKIXBuilderParameters builder =
                new PKIXBuilderParameters(anchors, new X509CertSelector());
        PKIXParameters superclassAlias = builder;
        CertPathParameters interfaceAlias = superclassAlias;

        CertPathTrustManagerParameters wrapper =
                new CertPathTrustManagerParameters(interfaceAlias);
        ManagerFactoryParameters factoryAlias = wrapper;
        return factoryAlias;
    }

    /**
     * 06. Repeated getParameters calls - NO ISSUE.
     * The getter is not an event in the target rule, so there is no modeled
     * one-read limit. Each Java call returns a clone; none is rewrapped here.
     */
    public CertPathParameters test06RepeatedParameterReads(
            Set<TrustAnchor> anchors) throws GeneralSecurityException {
        PKIXParameters path = new PKIXParameters(anchors);
        CertPathTrustManagerParameters wrapper =
                new CertPathTrustManagerParameters(path);

        wrapper.getParameters();
        wrapper.getParameters();
        return wrapper.getParameters();
    }

    /**
     * 07. Two wrappers from the same prepared input - NO ISSUE.
     * The predicate is not consumed by the first wrapper construction.
     * Java independently clones the input for each wrapper.
     */
    public CertPathTrustManagerParameters[] test07TwoWrappersFromOneInput(
            Set<TrustAnchor> anchors) throws GeneralSecurityException {
        PKIXParameters path = new PKIXParameters(anchors);
        return new CertPathTrustManagerParameters[] {
            new CertPathTrustManagerParameters(path),
            new CertPathTrustManagerParameters(path)
        };
    }

    /**
     * 08. PKIX factory initialized and read once - NO ISSUE.
     * Uses PKIXBuilderParameters, which SunJSSE requires for this overload.
     * Assumes getInstance("PKIX") selects SunJSSE.
     */
    public TrustManager[] test08DefaultPkixFactory(
            Set<TrustAnchor> anchors) throws GeneralSecurityException {
        PKIXBuilderParameters path =
                new PKIXBuilderParameters(anchors, new X509CertSelector());
        CertPathTrustManagerParameters wrapper =
                new CertPathTrustManagerParameters(path);

        TrustManagerFactory factory = TrustManagerFactory.getInstance("PKIX");
        factory.init(wrapper);
        return factory.getTrustManagers();
    }

    /**
     * 09. Named provider, initialization without retrieval - NO ISSUE.
     * GetTrustMng is optional in the supporting TrustManagerFactory rule.
     */
    public TrustManagerFactory test09NamedProviderWithoutRetrieval(
            Set<TrustAnchor> anchors) throws GeneralSecurityException {
        PKIXBuilderParameters path =
                new PKIXBuilderParameters(anchors, new X509CertSelector());
        CertPathTrustManagerParameters wrapper =
                new CertPathTrustManagerParameters(path);

        TrustManagerFactory factory =
                TrustManagerFactory.getInstance("PKIX", "SunJSSE");
        factory.init(wrapper);
        return factory;
    }

    /**
     * 10. Provider-object factory overload - NO ISSUE.
     * The provider guard runs before any modeled cryptographic construction.
     */
    public TrustManager[] test10ProviderObjectOverload(
            Set<TrustAnchor> anchors) throws GeneralSecurityException {
        Provider provider = Security.getProvider("SunJSSE");
        if (provider == null) {
            throw new IllegalStateException("This fixture requires SunJSSE");
        }

        PKIXBuilderParameters path =
                new PKIXBuilderParameters(anchors, new X509CertSelector());
        CertPathTrustManagerParameters wrapper =
                new CertPathTrustManagerParameters(path);

        TrustManagerFactory factory =
                TrustManagerFactory.getInstance("PKIX", provider);
        factory.init(wrapper);
        return factory.getTrustManagers();
    }

    // =========================================================================
    // SECTION 2: EDGE CASES - 11-20
    // =========================================================================

    /**
     * 11. Null constructor argument - ISSUE (Java API).
     * The constructor throws NullPointerException. The target rule has no
     * explicit null constraint; no particular scanner finding is asserted.
     */
    public CertPathTrustManagerParameters test11NullConstructorArgument() {
        return new CertPathTrustManagerParameters(null); // API: NullPointerException.
    }

    /**
     * 12. External CertPathParameters without visible proof - ISSUE (rule).
     * Java may accept this input, but interface compatibility alone does
     * not establish generatedCertPathParameters at this fixture entry.
     */
    public CertPathTrustManagerParameters test12UnprovenExternalParameters(
            CertPathParameters unproven) {
        return new CertPathTrustManagerParameters(unproven); // CC (expected): missing generatedCertPathParameters.
    }

    /**
     * 13. External PKIXBuilderParameters without visible proof - ISSUE (rule).
     * Even the provider-compatible concrete type is not a preparation proof.
     */
    public CertPathTrustManagerParameters test13UnprovenExternalBuilder(
            PKIXBuilderParameters unproven) {
        return new CertPathTrustManagerParameters(unproven); // CC (expected): missing generatedCertPathParameters.
    }

    /**
     * 14. Locally constructed custom CertPathParameters - ISSUE (rule).
     * Its clone implementation conforms to the Java interface contract.
     * No pinned producer rule establishes generatedCertPathParameters on it.
     * This test wraps it only; it does not pass it to a PKIX factory.
     */
    public CertPathTrustManagerParameters test14CustomParameterImplementation() {
        LocalPathParameters path = new LocalPathParameters(1);
        return new CertPathTrustManagerParameters(path); // CC (expected): missing generatedCertPathParameters.
    }

    /**
     * 15. Wrapping a PKIXParameters.clone result - ISSUE (rule-model probe).
     * Java permits this. The pinned producer rule does not ENSURE the
     * predicate on clone's returned object; actual detection depends on
     * whether the analyzer separately models clone/predicate propagation.
     */
    public CertPathTrustManagerParameters test15CloneWithoutModeledProof(
            Set<TrustAnchor> anchors) throws GeneralSecurityException {
        PKIXParameters original = new PKIXParameters(anchors);
        CertPathParameters copy = (CertPathParameters) original.clone();

        return new CertPathTrustManagerParameters(copy); // CC (probe): no modeled generatedCertPathParameters on copy.
    }

    /**
     * 16. Rewrapping a getParameters result - ISSUE (rule-model probe).
     * The getter returns a Java clone, but the target rule does not ENSURE
     * generatedCertPathParameters on that result. Detection depends on
     * clone/alias handling; Java permits this second wrapper construction.
     */
    public CertPathTrustManagerParameters test16RewrapGetterResult(
            Set<TrustAnchor> anchors) throws GeneralSecurityException {
        PKIXBuilderParameters path =
                new PKIXBuilderParameters(anchors, new X509CertSelector());
        CertPathTrustManagerParameters first =
                new CertPathTrustManagerParameters(path);
        CertPathParameters copy = first.getParameters();

        return new CertPathTrustManagerParameters(copy); // CC (probe): no modeled generatedCertPathParameters on copy.
    }

    /**
     * 17. Empty trust-anchor set - ISSUE (Java API, before wrapping).
     * PKIXParameters throws InvalidAlgorithmParameterException, so the
     * wrapper is never constructed. The pinned PKIX rule has no explicit
     * empty-set constraint; no particular scanner finding is asserted.
     */
    public CertPathTrustManagerParameters test17EmptyTrustAnchorSet()
            throws GeneralSecurityException {
        Set<TrustAnchor> empty = Collections.emptySet();
        PKIXParameters path = new PKIXParameters(empty); // API: InvalidAlgorithmParameterException.
        return new CertPathTrustManagerParameters(path);
    }

    /**
     * 18. Uninitialized KeyStore supplied to the builder - ISSUE (rule/API).
     * KeyStore.load is missing: generatedKeyStore is unavailable and the
     * KeyStore lifecycle is incomplete. Java throws KeyStoreException in
     * the builder constructor, before the target wrapper is constructed.
     */
    public CertPathTrustManagerParameters test18UninitializedTrustStore()
            throws GeneralSecurityException {
        KeyStore trustStore = KeyStore.getInstance("PKCS12"); // CC (expected): incomplete KeyStore lifecycle; Load is missing.

        PKIXBuilderParameters path =
                new PKIXBuilderParameters(trustStore, new X509CertSelector()); // CC (expected): missing generatedKeyStore. API: KeyStoreException.
        return new CertPathTrustManagerParameters(path);
    }

    /**
     * 19. Null target certificate selector - NO ISSUE.
     * PKIXBuilderParameters permits null target constraints. Neither the
     * producer nor target rule requires a non-null selector. This is not
     * a claim that later path building or a TLS handshake will succeed.
     */
    public CertPathTrustManagerParameters test19NullTargetSelector(
            Set<TrustAnchor> anchors) throws GeneralSecurityException {
        PKIXBuilderParameters path = new PKIXBuilderParameters(anchors, null);
        return new CertPathTrustManagerParameters(path);
    }

    /**
     * 20. Maximum-path-length boundary values - NO ISSUE on both branches.
     * -1 means no maximum; 0 means no non-self-issued intermediate
     * certificates are allowed by this setting. Both values are API-valid.
     * The pinned rules do not constrain this setter.
     */
    public CertPathTrustManagerParameters test20PathLengthBoundaries(
            Set<TrustAnchor> anchors, boolean unlimited)
            throws GeneralSecurityException {
        PKIXBuilderParameters path =
                new PKIXBuilderParameters(anchors, new X509CertSelector());
        path.setMaxPathLength(unlimited ? -1 : 0);
        return new CertPathTrustManagerParameters(path);
    }

    // =========================================================================
    // SECTION 3: COMPLEX CASES - 21-30
    // =========================================================================

    /**
     * 21. Mutating the source after wrapper construction - NO ISSUE.
     * The wrapper clones the source. Changing the source's maximum path
     * length does not alter the value held by the wrapper.
     */
    public CertPathTrustManagerParameters test21SourceMutationIsolation(
            Set<TrustAnchor> anchors) throws GeneralSecurityException {
        PKIXBuilderParameters path =
                new PKIXBuilderParameters(anchors, new X509CertSelector());
        path.setMaxPathLength(0);

        CertPathTrustManagerParameters wrapper =
                new CertPathTrustManagerParameters(path);
        path.setMaxPathLength(-1);

        PKIXBuilderParameters snapshot =
                (PKIXBuilderParameters) wrapper.getParameters();
        if (snapshot.getMaxPathLength() != 0) {
            throw new AssertionError("Source mutation affected the wrapper");
        }
        return wrapper;
    }

    /**
     * 22. Mutating a getter result - NO ISSUE.
     * getParameters returns another clone. Mutating that clone does not
     * affect the wrapper or a subsequent getter result. No copy is rewrapped.
     */
    public PKIXBuilderParameters test22GetterMutationIsolation(
            Set<TrustAnchor> anchors) throws GeneralSecurityException {
        PKIXBuilderParameters path =
                new PKIXBuilderParameters(anchors, new X509CertSelector());
        path.setMaxPathLength(0);

        CertPathTrustManagerParameters wrapper =
                new CertPathTrustManagerParameters(path);
        PKIXBuilderParameters firstCopy =
                (PKIXBuilderParameters) wrapper.getParameters();
        firstCopy.setMaxPathLength(-1);

        PKIXBuilderParameters secondCopy =
                (PKIXBuilderParameters) wrapper.getParameters();
        if (secondCopy.getMaxPathLength() != 0) {
            throw new AssertionError("Getter-result mutation affected the wrapper");
        }
        return secondCopy;
    }

    /**
     * 23. Default revocation checking disabled - NO ISSUE under pinned rules.
     * This disables the provider's default revocation mechanism. These
     * rules do not inspect that flag or require alternative checking.
     * A rule-coverage probe, not a recommended security configuration.
     */
    public CertPathTrustManagerParameters test23DisabledDefaultRevocation(
            Set<TrustAnchor> anchors) throws GeneralSecurityException {
        PKIXBuilderParameters path =
                new PKIXBuilderParameters(anchors, new X509CertSelector());
        path.setRevocationEnabled(false);
        return new CertPathTrustManagerParameters(path);
    }

    /**
     * 24. Prepared versus unproven input after a branch merge - ISSUE (rule)
     * on the external-input branch only. The locally constructed branch
     * has generatedCertPathParameters and is otherwise compliant.
     */
    public CertPathTrustManagerParameters test24MixedPreparationBranches(
            Set<TrustAnchor> anchors,
            CertPathParameters unproven,
            boolean usePrepared) throws GeneralSecurityException {
        CertPathParameters selected;
        if (usePrepared) {
            selected =
                    new PKIXBuilderParameters(anchors, new X509CertSelector());
        } else {
            selected = unproven;
        }

        return new CertPathTrustManagerParameters(selected); // CC (expected): missing generatedCertPathParameters only when usePrepared is false.
    }

    /**
     * 25. Helpers, holder fields, and interface aliases - NO ISSUE on the
     * complete interprocedural trace. The prepared path reaches the wrapper
     * helper; the prepared wrapper reaches TrustManagerFactory.init.
     * Actual scanner behavior depends on interprocedural/field precision.
     */
    public TrustManager[] test25HelpersFieldsAndAliases(
            Set<TrustAnchor> anchors) throws GeneralSecurityException {
        ParametersHolder holder = new ParametersHolder();
        holder.path = buildInHelper(anchors);

        CertPathParameters pathAlias = holder.path;
        holder.wrapper = wrapInHelper(pathAlias);
        ManagerFactoryParameters factoryAlias = holder.wrapper;

        TrustManagerFactory factory =
                TrustManagerFactory.getInstance("PKIX", "SunJSSE");
        factory.init(factoryAlias);
        return factory.getTrustManagers();
    }

    /**
     * 26. Creating wrappers inside a loop - NO ISSUE on each iteration.
     * Each iteration constructs a new wrapper with its complete Con trace.
     * Reusing the prepared input is permitted; it is not a single-use token.
     */
    public CertPathTrustManagerParameters[] test26WrapperConstructionLoop(
            Set<TrustAnchor> anchors) throws GeneralSecurityException {
        PKIXBuilderParameters path =
                new PKIXBuilderParameters(anchors, new X509CertSelector());
        CertPathTrustManagerParameters[] wrappers =
                new CertPathTrustManagerParameters[2];

        for (int i = 0; i < wrappers.length; i++) {
            wrappers[i] = new CertPathTrustManagerParameters(path);
        }
        return wrappers;
    }

    /**
     * 27. One wrapper initializes two independent factories - NO ISSUE.
     * The wrapper predicate is reusable. Each factory has its own
     * Get -> Init -> GetTrustMng trace, with one retrieval per factory.
     */
    public TrustManager[][] test27TwoFactoriesShareOneWrapper(
            Set<TrustAnchor> anchors) throws GeneralSecurityException {
        PKIXBuilderParameters path =
                new PKIXBuilderParameters(anchors, new X509CertSelector());
        CertPathTrustManagerParameters wrapper =
                new CertPathTrustManagerParameters(path);

        TrustManagerFactory first =
                TrustManagerFactory.getInstance("PKIX", "SunJSSE");
        TrustManagerFactory second =
                TrustManagerFactory.getInstance("PKIX", "SunJSSE");
        first.init(wrapper);
        second.init(wrapper);

        TrustManager[] firstManagers = first.getTrustManagers();
        TrustManager[] secondManagers = second.getTrustManagers();
        return new TrustManager[][] { firstManagers, secondManagers };
    }

    /**
     * 28. Plain PKIXParameters passed to SunJSSE PKIX - ISSUE (provider API).
     * The wrapper is valid, but this SunJSSE factory overload requires
     * PKIXBuilderParameters inside it and rejects plain PKIXParameters.
     * Both pinned rules allow this trace; no rule finding is asserted.
     */
    public TrustManagerFactory test28SunJsseRejectsPlainPkixParameters(
            Set<TrustAnchor> anchors) throws GeneralSecurityException {
        PKIXParameters path = new PKIXParameters(anchors);
        CertPathTrustManagerParameters wrapper =
                new CertPathTrustManagerParameters(path);

        TrustManagerFactory factory =
                TrustManagerFactory.getInstance("PKIX", "SunJSSE");
        factory.init(wrapper); // API: InvalidAlgorithmParameterException; not modeled by these pinned rules.
        return factory;
    }

    /**
     * 29. Prepared wrapper passed to SunJSSE SunX509 - ISSUE (provider API).
     * SunX509 is allowlisted by the supporting rule, but this SunJSSE
     * implementation rejects ManagerFactoryParameters altogether.
     * No rule finding is asserted for this otherwise compliant trace.
     */
    public TrustManagerFactory test29SunX509RejectsManagerParameters(
            Set<TrustAnchor> anchors) throws GeneralSecurityException {
        PKIXBuilderParameters path =
                new PKIXBuilderParameters(anchors, new X509CertSelector());
        CertPathTrustManagerParameters wrapper =
                new CertPathTrustManagerParameters(path);

        TrustManagerFactory factory =
                TrustManagerFactory.getInstance("SunX509", "SunJSSE");
        factory.init(wrapper); // API: InvalidAlgorithmParameterException; not modeled by these pinned rules.
        return factory;
    }

    /**
     * 30. Reading trust managers before factory initialization - ISSUE
     * (consumer rule/API). The wrapper itself is correctly prepared.
     * GetTrustMng before Init violates TrustManagerFactory ORDER and Java
     * throws IllegalStateException before the later init call can execute.
     */
    public TrustManager[] test30ConsumerReadBeforeInitialization(
            Set<TrustAnchor> anchors) throws GeneralSecurityException {
        PKIXBuilderParameters path =
                new PKIXBuilderParameters(anchors, new X509CertSelector());
        CertPathTrustManagerParameters wrapper =
                new CertPathTrustManagerParameters(path);

        TrustManagerFactory factory =
                TrustManagerFactory.getInstance("PKIX", "SunJSSE");
        TrustManager[] managers = factory.getTrustManagers(); // CC (expected): TrustManagerFactory ORDER violation. API: IllegalStateException.
        factory.init(wrapper);
        return managers;
    }

    // =========================================================================
    // HELPERS - NOT ADDITIONAL NUMBERED FIXTURES
    // =========================================================================

    /** Helper for test25; anchors meets the class-level preconditions. */
    private static PKIXBuilderParameters buildInHelper(Set<TrustAnchor> anchors)
            throws GeneralSecurityException {
        return new PKIXBuilderParameters(anchors, new X509CertSelector());
    }

    /**
     * Helper for test25, not an independent entry-point fixture.
     * Precondition: generatedCertPathParameters holds for generatedParameters.
     */
    private static CertPathTrustManagerParameters wrapInHelper(
            CertPathParameters generatedParameters) {
        return new CertPathTrustManagerParameters(generatedParameters);
    }

    private static final class ParametersHolder {
        private CertPathParameters path;
        private CertPathTrustManagerParameters wrapper;
    }

    /** Java-compatible custom parameters; no pinned predicate-producing rule. */
    private static final class LocalPathParameters implements CertPathParameters {
        private final int marker;

        private LocalPathParameters(int marker) {
            this.marker = marker;
        }

        @Override
        public Object clone() {
            return new LocalPathParameters(marker);
        }
    }
}
