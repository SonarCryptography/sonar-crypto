package com.example.crypto;

import java.io.File;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.KeyStoreBuilderParameters;
import javax.net.ssl.ManagerFactoryParameters;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.security.auth.callback.CallbackHandler;

/**
 * 32 static-analysis source fixtures for javax.net.ssl.KeyStoreBuilderParameters.
 *
 * These are source fixtures, not a runnable JUnit suite.
 * DO NOT use the intentionally invalid cases in production.
 *
 * Target: Java 17.
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Inspected rules:
 * - JavaCryptographicArchitecture/src/KeyStoreBuilderParameters.crysl
 * - JavaCryptographicArchitecture/src/KeyManagerFactory.crysl
 * - JavaCryptographicArchitecture/src/TrustManagerFactory.crysl
 * - JavaCryptographicArchitecture/src/KeyStore.crysl (fixtures 11 and 12 only)
 * The plugin scans with the JCA-BouncyCastle-JCA bundle. Its
 * KeyStoreBuilderParameters rule is identical. Its factory rules additionally
 * allow the algorithm names X509 and X.509, which these fixtures do not use.
 *
 * KeyStoreBuilderParameters rule:
 * - Models KeyStoreBuilderParameters(KeyStore.Builder builder).
 * - ORDER: Con. Construction alone completes the modeled lifecycle.
 * - No CONSTRAINTS and no REQUIRES: nothing is demanded of the builder.
 * - ENSURES: generatedManagerFactoryParameters[this].
 * - Does NOT model KeyStoreBuilderParameters(List parameters), the second
 *   public constructor of the class.
 * - Does not model getParameters().
 * - No rule exists for KeyStore.Builder, KeyStore.PasswordProtection or
 *   KeyStore.CallbackHandlerProtection.
 *
 * KeyManagerFactory and TrustManagerFactory rules, as far as these fixtures
 * depend on them:
 * - ORDER: Get, Init, GetKeyMng? and Get, Init, GetTrustMng? respectively.
 * - Allowed algorithms in both rule variants: PKIX and SunX509.
 * - REQUIRES generatedManagerFactoryParameters[params] at init(params).
 * - The same predicate is ensured by CertPathTrustManagerParameters, so the
 *   two factory rules cannot tell the parameter classes apart.
 * - The password constraints of KeyManagerFactory only bind
 *   init(keyStore, password), which no fixture calls.
 *
 * Rule/API distinctions:
 * - Only an object created by the modeled constructor is in an accepting
 *   state and ensures the predicate. An object created by the list
 *   constructor never sees a modeled event: it is an incomplete operation at
 *   its creation and ensures nothing, although the list constructor is
 *   ordinary JCA API and the only way to offer several key stores.
 * - Tracking starts at a creation of exactly this class. An instance of a
 *   subclass and an externally supplied object are not tracked at all.
 * - The builder is unconstrained. A null builder, a builder of unknown
 *   origin, a hardcoded store password and a store type outside the
 *   KeyStore rule's allowlist are all accepted. The KeyStore rule only sees
 *   KeyStore objects created in analyzed code, not the store a builder
 *   creates inside JDK code.
 * - At runtime SunJSSE accepts KeyStoreBuilderParameters for the
 *   KeyManagerFactory algorithm NewSunX509 and its alias PKIX, but not for
 *   SunX509. The rules allow PKIX and SunX509. PKIX is therefore the only
 *   name that is both allowed and working (fixtures 23 and 24).
 * - SunJSSE's TrustManagerFactory rejects KeyStoreBuilderParameters at
 *   runtime; the rules accept it through the shared predicate (fixture 25).
 *
 * Converter distinctions:
 * - Object left in the initial state -> API_MISUSE/IncompleteOperation
 *   "javax.net.ssl.KeyStoreBuilderParameters" at its creation.
 * - Missing generatedManagerFactoryParameters -> GENERAL/ImproperGenerated
 *   at the consuming init call. The predicate name selects no more specific
 *   rule kind.
 * - Disallowed factory algorithm -> ALGORITHM/InvalidValue with the name.
 *
 * Analysis assumptions:
 * - Application-level analysis; JDK implementation bodies are not analyzed.
 * - The rule writes the parameter type as java.security.KeyStore.Builder.
 *   The CrySL parser resolves it to the nested-class name used in compiled
 *   code, so the modeled constructor matches its call sites.
 * - Each numbered method is an independent fixture entry point.
 * - External builders, key stores, passwords, files and parameter objects
 *   are non-null and usable at runtime unless a fixture states otherwise.
 *   Key store files exist and are PKCS12 stores opened by the password.
 * - Helpers are analyzed in their callers' contexts.
 * - A predicate check is per call site, not per path (fixture 31).
 * - No fixture lets a compliant and a non-compliant tracked object reach
 *   the same consuming call. The engine's verdict for that combination
 *   depends on its propagation order and is not specified here.
 *
 * ISSUE means at least one expected CC finding in the fixture.
 * NO ISSUE means no expected finding under the inspected rules.
 * Neither label is a general runtime or security guarantee. COVERAGE GAP
 * marks NO ISSUE fixtures whose code is nevertheless unsafe or invalid.
 *
 * CC annotations identify the expected findings on their source lines.
 * Conditional labels apply only to the stated path. Incomplete-operation
 * labels are placed on the creation of the incomplete object.
 *
 * Validation:
 * - Compiled with javac --release 17. Every fixture was executed on OpenJDK
 *   21 with SunJSSE to confirm the runtime behavior stated in its comment.
 * - Expected findings were derived from the pinned .crysl files, from the
 *   CryptoAnalysis and Boomerang sources pinned by the sonar-crypto
 *   repository, from the CrySL parser sources at version 4.0.5, and from the
 *   plugin's error converter.
 * - The analysis engine and the plugin's own Maven/SonarQube test were NOT
 *   run on these fixtures.
 */
public class KeyStoreBuilderParametersTests {

    // =========================================================================
    // SECTION 1: BASE CASES - THE MODELED SINGLE-BUILDER CONSTRUCTOR
    // =========================================================================

    /** 01. Builder for a password-protected PKCS12 file - NO ISSUE. */
    public KeyStoreBuilderParameters test01FileBackedBuilder(File keyStoreFile, char[] password) {
        KeyStore.ProtectionParameter protection = new KeyStore.PasswordProtection(password);
        KeyStore.Builder builder = KeyStore.Builder.newInstance("PKCS12", null, keyStoreFile, protection);

        return new KeyStoreBuilderParameters(builder);
    }

    /**
     * 02. Builder that detects the store type of the file itself - NO ISSUE.
     * Covers KeyStore.Builder.newInstance(File, ProtectionParameter).
     */
    public KeyStoreBuilderParameters test02TypeDetectingFileBuilder(File keyStoreFile, char[] password) {
        KeyStore.ProtectionParameter protection = new KeyStore.PasswordProtection(password);
        KeyStore.Builder builder = KeyStore.Builder.newInstance(keyStoreFile, protection);

        return new KeyStoreBuilderParameters(builder);
    }

    /**
     * 03. Builder wrapping an already loaded key store - NO ISSUE.
     * The key store is external, so the KeyStore rule does not track it.
     */
    public KeyStoreBuilderParameters test03BuilderForLoadedKeyStore(KeyStore loadedKeyStore, char[] password) {
        KeyStore.ProtectionParameter protection = new KeyStore.PasswordProtection(password);
        KeyStore.Builder builder = KeyStore.Builder.newInstance(loadedKeyStore, protection);

        return new KeyStoreBuilderParameters(builder);
    }

    /**
     * 04. Builder without a file - NO ISSUE.
     * Covers KeyStore.Builder.newInstance(String, Provider, ProtectionParameter).
     * The store is created and loaded lazily when a key manager needs it.
     */
    public KeyStoreBuilderParameters test04BuilderWithoutFile(char[] password) {
        KeyStore.ProtectionParameter protection = new KeyStore.PasswordProtection(password);
        KeyStore.Builder builder = KeyStore.Builder.newInstance("PKCS12", null, protection);

        return new KeyStoreBuilderParameters(builder);
    }

    /**
     * 05. Builder protected by a callback handler instead of a password -
     * NO ISSUE.
     */
    public KeyStoreBuilderParameters test05CallbackHandlerProtection(File keyStoreFile, CallbackHandler handler) {
        KeyStore.ProtectionParameter protection = new KeyStore.CallbackHandlerProtection(handler);
        KeyStore.Builder builder = KeyStore.Builder.newInstance("PKCS12", null, keyStoreFile, protection);

        return new KeyStoreBuilderParameters(builder);
    }

    /**
     * 06. Getter after construction - NO ISSUE.
     * getParameters() is unmodeled. It returns an unmodifiable list holding
     * the single builder.
     */
    public int test06GetterAfterConstruction(KeyStore.Builder externalBuilder) {
        KeyStoreBuilderParameters parameters = new KeyStoreBuilderParameters(externalBuilder);

        return parameters.getParameters().size();
    }

    /**
     * 07. Construct and discard - NO ISSUE.
     * ORDER Con requires no getter and no consumer.
     */
    public void test07ConstructionWithoutFurtherCalls(KeyStore.Builder externalBuilder) {
        KeyStoreBuilderParameters unused = new KeyStoreBuilderParameters(externalBuilder);
    }

    /**
     * 08. Object used through local and interface-typed aliases - NO ISSUE.
     * Every reference identifies the same parameter object.
     */
    public int test08LocalAndInterfaceAliases(KeyStore.Builder externalBuilder) {
        KeyStoreBuilderParameters original = new KeyStoreBuilderParameters(externalBuilder);
        KeyStoreBuilderParameters alias = original;
        ManagerFactoryParameters interfaceAlias = alias;
        KeyStoreBuilderParameters recovered = (KeyStoreBuilderParameters) interfaceAlias;

        return alias.getParameters().size() + recovered.getParameters().size();
    }

    // =========================================================================
    // SECTION 2: EDGE CASES - THE UNCONSTRAINED BUILDER ARGUMENT
    //
    // The rule has no CONSTRAINTS and no REQUIRES section. Whatever is passed
    // to the modeled constructor, there is no finding.
    // =========================================================================

    /**
     * 09. Externally supplied builder of unknown origin - NO ISSUE.
     * Unlike most parameter classes, this rule requires no predicate for
     * its argument, so missing provenance is not reported.
     */
    public KeyStoreBuilderParameters test09UnprovenExternalBuilder(KeyStore.Builder externalBuilder) {
        return new KeyStoreBuilderParameters(externalBuilder);
    }

    /**
     * 10. Null builder - NO ISSUE.
     * COVERAGE GAP. The call matches the modeled constructor by its declared
     * parameter type, and nothing constrains the argument.
     * Intentionally runtime-invalid: NullPointerException.
     */
    public KeyStoreBuilderParameters test10NullBuilder() {
        return new KeyStoreBuilderParameters((KeyStore.Builder) null);
    }

    /**
     * 11. Builder protected by a hardcoded password - NO ISSUE.
     * COVERAGE GAP. The KeyStore rule forbids a hardcoded password only at
     * KeyStore.load, and KeyStore.PasswordProtection has no rule. The store
     * is opened inside JDK code with this constant.
     */
    public KeyStoreBuilderParameters test11HardcodedStorePassword(File keyStoreFile) {
        char[] password = "changeit".toCharArray();
        KeyStore.ProtectionParameter protection = new KeyStore.PasswordProtection(password);
        KeyStore.Builder builder = KeyStore.Builder.newInstance("PKCS12", null, keyStoreFile, protection);

        return new KeyStoreBuilderParameters(builder);
    }

    /**
     * 12. Builder for a store type outside the KeyStore rule's allowlist -
     * NO ISSUE. COVERAGE GAP. KeyStore.getInstance("CaseExactJKS") would
     * violate the KeyStore rule's type constraint. The builder creates the
     * same store inside JDK code, where no rule applies.
     * Builder.newInstance does not validate the type; a later getKeyStore()
     * on this PKCS12 file would fail.
     */
    public KeyStoreBuilderParameters test12StoreTypeOutsideAllowlist(File keyStoreFile, char[] password) {
        KeyStore.ProtectionParameter protection = new KeyStore.PasswordProtection(password);
        KeyStore.Builder builder = KeyStore.Builder.newInstance("CaseExactJKS", null, keyStoreFile, protection);

        return new KeyStoreBuilderParameters(builder);
    }

    // =========================================================================
    // SECTION 3: EDGE CASES - THE UNMODELED LIST CONSTRUCTOR
    //
    // KeyStoreBuilderParameters(List) is not an event of the rule. The created
    // object stays in the initial state, whatever the list contains.
    // =========================================================================

    /**
     * 13. List constructor with a single builder - ISSUE.
     * Equivalent to fixture 09 at runtime. Only the constructor differs.
     */
    public KeyStoreBuilderParameters test13ListConstructorWithOneBuilder(KeyStore.Builder externalBuilder) {
        return new KeyStoreBuilderParameters(List.of(externalBuilder)); // CC: API_MISUSE/IncompleteOperation "javax.net.ssl.KeyStoreBuilderParameters"
    }

    /**
     * 14. List constructor with two builders - ISSUE.
     * This is the purpose of the list constructor and correct JCA usage:
     * a key manager that chooses among several key stores.
     */
    public KeyStoreBuilderParameters test14ListConstructorWithTwoBuilders(KeyStore.Builder first, KeyStore.Builder second) {
        List<KeyStore.Builder> builders = Arrays.asList(first, second);

        return new KeyStoreBuilderParameters(builders); // CC: API_MISUSE/IncompleteOperation "javax.net.ssl.KeyStoreBuilderParameters"
    }

    /**
     * 15. List constructor with an empty list - ISSUE.
     * The finding is the same order finding as in fixture 13; the rule has
     * no constraint on the list.
     * Intentionally runtime-invalid: IllegalArgumentException.
     */
    public KeyStoreBuilderParameters test15ListConstructorWithEmptyList() {
        List<KeyStore.Builder> builders = Collections.emptyList();

        return new KeyStoreBuilderParameters(builders); // CC: API_MISUSE/IncompleteOperation "javax.net.ssl.KeyStoreBuilderParameters"
    }

    /**
     * 16. List constructor with a null list - ISSUE.
     * Intentionally runtime-invalid: NullPointerException.
     */
    public KeyStoreBuilderParameters test16ListConstructorWithNullList() {
        return new KeyStoreBuilderParameters((List<KeyStore.Builder>) null); // CC: API_MISUSE/IncompleteOperation "javax.net.ssl.KeyStoreBuilderParameters"
    }

    /**
     * 17. List-constructed object read through its getter - ISSUE.
     * The unmodeled getter neither completes the object nor adds a finding.
     */
    public int test17ListConstructorThenGetter(KeyStore.Builder first, KeyStore.Builder second) {
        KeyStoreBuilderParameters parameters = new KeyStoreBuilderParameters(Arrays.asList(first, second)); // CC: API_MISUSE/IncompleteOperation "javax.net.ssl.KeyStoreBuilderParameters"

        return parameters.getParameters().size();
    }

    /**
     * 18. Branch selects the modeled or the unmodeled constructor - ISSUE.
     * The finding applies only when useList is true.
     */
    public KeyStoreBuilderParameters test18ConditionalConstructorChoice(KeyStore.Builder externalBuilder, boolean useList) {
        KeyStoreBuilderParameters parameters;

        if (useList) {
            parameters = new KeyStoreBuilderParameters(List.of(externalBuilder)); // CC: API_MISUSE/IncompleteOperation "javax.net.ssl.KeyStoreBuilderParameters"
        } else {
            parameters = new KeyStoreBuilderParameters(externalBuilder);
        }

        return parameters;
    }

    // =========================================================================
    // SECTION 4: generatedManagerFactoryParameters AT THE CONSUMING FACTORIES
    //
    // Unless stated otherwise, the factory is a PKIX KeyManagerFactory that
    // runs through Get, Init, GetKeyMng, so it has no finding of its own.
    // =========================================================================

    /**
     * 19. Parameters consumed by a PKIX KeyManagerFactory - NO ISSUE.
     * Construction supplies the predicate that init(params) requires.
     */
    public KeyManager[] test19ParametersForKeyManagerFactory(KeyStore.Builder externalBuilder)
            throws GeneralSecurityException {
        KeyStoreBuilderParameters parameters = new KeyStoreBuilderParameters(externalBuilder);

        KeyManagerFactory factory = KeyManagerFactory.getInstance("PKIX");
        factory.init(parameters);

        return factory.getKeyManagers();
    }

    /**
     * 20. Parameters passed through an interface-typed alias, key managers
     * never retrieved - NO ISSUE. GetKeyMng is optional in the factory's
     * ORDER.
     */
    public KeyManagerFactory test20InterfaceAliasWithoutKeyManagers(KeyStore.Builder externalBuilder)
            throws GeneralSecurityException {
        ManagerFactoryParameters parameters = new KeyStoreBuilderParameters(externalBuilder);

        KeyManagerFactory factory = KeyManagerFactory.getInstance("PKIX");
        factory.init(parameters);

        return factory;
    }

    /**
     * 21. External parameter object lacks analyzer-proven provenance - ISSUE.
     * No construction is visible, so the object is not tracked.
     * Missing provenance is not proof that the object is unsuitable.
     */
    public KeyManager[] test21UnprovenExternalParameters(KeyStoreBuilderParameters externalParameters)
            throws GeneralSecurityException {
        KeyManagerFactory factory = KeyManagerFactory.getInstance("PKIX");
        factory.init(externalParameters); // CC: GENERAL/ImproperGenerated

        return factory.getKeyManagers();
    }

    /**
     * 22. Null parameters - ISSUE.
     * No predicate exists for null.
     * Intentionally runtime-invalid: InvalidAlgorithmParameterException.
     */
    public KeyManager[] test22NullParameters()
            throws GeneralSecurityException {
        KeyManagerFactory factory = KeyManagerFactory.getInstance("PKIX");
        factory.init((ManagerFactoryParameters) null); // CC: GENERAL/ImproperGenerated

        return factory.getKeyManagers();
    }

    /**
     * 23. Factory algorithm NewSunX509 - ISSUE.
     * The parameters are compliant; the finding belongs to the factory.
     * NewSunX509 accepts KeyStoreBuilderParameters at runtime, but it is
     * outside the KeyManagerFactory rule's algorithm allowlist.
     * This is a rule-policy finding, not a claim that the algorithm is weak.
     */
    public KeyManager[] test23NewSunX509Factory(KeyStore.Builder externalBuilder)
            throws GeneralSecurityException {
        KeyStoreBuilderParameters parameters = new KeyStoreBuilderParameters(externalBuilder);

        KeyManagerFactory factory = KeyManagerFactory.getInstance("NewSunX509"); // CC: ALGORITHM/InvalidValue "NewSunX509"
        factory.init(parameters);

        return factory.getKeyManagers();
    }

    /**
     * 24. Factory algorithm SunX509 - NO ISSUE.
     * COVERAGE GAP. SunX509 is on the allowlist and the predicate is
     * present, but this key manager only supports init(KeyStore, char[]).
     * Intentionally runtime-invalid: InvalidAlgorithmParameterException.
     */
    public KeyManager[] test24SunX509Factory(KeyStore.Builder externalBuilder)
            throws GeneralSecurityException {
        KeyStoreBuilderParameters parameters = new KeyStoreBuilderParameters(externalBuilder);

        KeyManagerFactory factory = KeyManagerFactory.getInstance("SunX509");
        factory.init(parameters);

        return factory.getKeyManagers();
    }

    /**
     * 25. Parameters passed to a TrustManagerFactory - NO ISSUE.
     * COVERAGE GAP. The TrustManagerFactory rule requires the same predicate
     * and cannot distinguish this class from CertPathTrustManagerParameters,
     * which SunJSSE demands here.
     * Intentionally runtime-invalid: InvalidAlgorithmParameterException.
     */
    public TrustManager[] test25ParametersForTrustManagerFactory(KeyStore.Builder externalBuilder)
            throws GeneralSecurityException {
        KeyStoreBuilderParameters parameters = new KeyStoreBuilderParameters(externalBuilder);

        TrustManagerFactory factory = TrustManagerFactory.getInstance("PKIX");
        factory.init(parameters);

        return factory.getTrustManagers();
    }

    /**
     * 26. One parameter object initializes two factories - NO ISSUE.
     * The predicate is not consumed by its first use.
     */
    public KeyManager[][] test26ParametersForTwoFactories(KeyStore.Builder externalBuilder)
            throws GeneralSecurityException {
        KeyStoreBuilderParameters parameters = new KeyStoreBuilderParameters(externalBuilder);

        KeyManagerFactory first = KeyManagerFactory.getInstance("PKIX");
        first.init(parameters);

        KeyManagerFactory second = KeyManagerFactory.getInstance("PKIX");
        second.init(parameters);

        return new KeyManager[][] {first.getKeyManagers(), second.getKeyManagers()};
    }

    /**
     * 27. List-constructed parameters consumed by a factory - ISSUE.
     * The object never reaches an accepting state, so it does not ensure
     * the predicate. Both the creation and the consuming init have findings.
     * This is correct JCA usage and yields working key managers at runtime.
     */
    public KeyManager[] test27ListParametersForKeyManagerFactory(KeyStore.Builder first, KeyStore.Builder second)
            throws GeneralSecurityException {
        KeyStoreBuilderParameters parameters = new KeyStoreBuilderParameters(Arrays.asList(first, second)); // CC: API_MISUSE/IncompleteOperation "javax.net.ssl.KeyStoreBuilderParameters"

        KeyManagerFactory factory = KeyManagerFactory.getInstance("PKIX");
        factory.init(parameters); // CC: GENERAL/ImproperGenerated

        return factory.getKeyManagers();
    }

    /**
     * 28. Instance of a subclass consumed by a factory - ISSUE.
     * Tracking starts at a creation of exactly KeyStoreBuilderParameters.
     * The subclass instance is not tracked, although its constructor
     * delegates to the modeled one, and therefore carries no predicate.
     * SunJSSE accepts the subclass instance at runtime.
     */
    public KeyManager[] test28SubclassInstance(KeyStore.Builder externalBuilder)
            throws GeneralSecurityException {
        KeyStoreBuilderParameters parameters = new AuditedParameters(externalBuilder);

        KeyManagerFactory factory = KeyManagerFactory.getInstance("PKIX");
        factory.init(parameters); // CC: GENERAL/ImproperGenerated

        return factory.getKeyManagers();
    }

    // =========================================================================
    // SECTION 5: COMPLEX CASES - HELPERS, FIELDS AND CONTROL FLOW
    // =========================================================================

    /**
     * 29. Parameters created in a helper and consumed by its caller -
     * NO ISSUE. The predicate follows the object out of the helper.
     */
    public KeyManager[] test29ParametersReturnedByHelper(KeyStore.Builder externalBuilder)
            throws GeneralSecurityException {
        KeyStoreBuilderParameters parameters = wrapBuilder(externalBuilder);

        KeyManagerFactory factory = KeyManagerFactory.getInstance("PKIX");
        factory.init(parameters);

        return factory.getKeyManagers();
    }

    /**
     * 30. Parameters stored in a fresh holder field before use - NO ISSUE.
     * Field storage neither removes nor adds provenance.
     */
    public KeyManager[] test30FieldStoredParameters(KeyStore.Builder externalBuilder)
            throws GeneralSecurityException {
        ParametersHolder holder = new ParametersHolder();
        holder.parameters = new KeyStoreBuilderParameters(externalBuilder);

        KeyManagerFactory factory = KeyManagerFactory.getInstance("PKIX");
        factory.init(holder.parameters);

        return factory.getKeyManagers();
    }

    /**
     * 31. Conditional parameter source: unproven external versus local -
     * NO ISSUE. COVERAGE GAP. The predicate check is per call site, not per
     * path: the locally created object ensures the predicate at init, which
     * also covers the external-object path. Contrast with fixture 21.
     */
    public KeyManager[] test31ConditionalParameterSource(
            KeyStoreBuilderParameters externalParameters, KeyStore.Builder externalBuilder, boolean useExternal)
            throws GeneralSecurityException {
        KeyStoreBuilderParameters localParameters = new KeyStoreBuilderParameters(externalBuilder);

        KeyStoreBuilderParameters parameters = useExternal
                ? externalParameters
                : localParameters;

        KeyManagerFactory factory = KeyManagerFactory.getInstance("PKIX");
        factory.init(parameters);

        return factory.getKeyManagers();
    }

    /**
     * 32. One factory per builder instead of the list constructor -
     * NO ISSUE. Each iteration creates and consumes its own parameter
     * object through the modeled constructor. Zero iterations create
     * nothing. Contrast with fixture 27, which serves several key stores
     * through a single factory.
     */
    public KeyManager[][] test32FreshParametersPerIteration(KeyStore.Builder[] externalBuilders)
            throws GeneralSecurityException {
        KeyManager[][] result = new KeyManager[externalBuilders.length][];

        for (int i = 0; i < externalBuilders.length; i++) {
            KeyStoreBuilderParameters parameters = new KeyStoreBuilderParameters(externalBuilders[i]);

            KeyManagerFactory factory = KeyManagerFactory.getInstance("PKIX");
            factory.init(parameters);

            result[i] = factory.getKeyManagers();
        }

        return result;
    }

    // =========================================================================
    // HELPERS: NOT ADDITIONAL NUMBERED FIXTURES
    // =========================================================================

    /** Called only by fixture 29. NO ISSUE: the modeled constructor. */
    private static KeyStoreBuilderParameters wrapBuilder(KeyStore.Builder builder) {
        return new KeyStoreBuilderParameters(builder);
    }

    /**
     * Used only by fixture 28. The super call is not a creation of a
     * KeyStoreBuilderParameters object and starts no tracking.
     */
    private static final class AuditedParameters extends KeyStoreBuilderParameters {
        private AuditedParameters(KeyStore.Builder builder) {
            super(builder);
        }
    }

    private static final class ParametersHolder {
        private KeyStoreBuilderParameters parameters;
    }
}