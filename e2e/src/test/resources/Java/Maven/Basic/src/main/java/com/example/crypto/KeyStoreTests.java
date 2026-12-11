package com.example.crypto;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.Provider;
import java.util.Arrays;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.security.auth.DestroyFailedException;

/**
 * Forty static-analysis fixtures for java.security.KeyStore.
 *
 * These are source fixtures for the SonarCrypto scanner, not a runnable JUnit
 * suite. DO NOT use the intentionally insecure or runtime-error cases in
 * production.
 *
 * Repository revision inspected:
 * 08503e17cf1dd8fd5d28053d8fd937fd4f10d19f
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 * Rule: JavaCryptographicArchitecture/src/KeyStore.crysl
 *
 * Inspected order:
 * Get, Load, ((GetEntry?, GetKey) | (SetEntry, Store))*
 *
 * Important rule/API distinctions:
 * - Load alone completes the modeled lifecycle; persistence is not mandatory.
 * - GetKey can be repeated without a preceding GetEntry.
 * - A modeled GetEntry must be followed by GetKey on the same instance.
 * - A modeled SetEntry must be followed by Store before another modeled group.
 * - Load is allowed exactly once by this order. JCA permits reloading.
 * - Standalone Store is legal JCA but outside this order.
 * - setKeyEntry, setCertificateEntry, and metadata getters are not events.
 * - JKS and JCEKS are allowlisted, despite their legacy characteristics.
 * - Non-allowlisted store types map to GENERAL/InvalidValue because the rule
 *   variable is named "type", not "algorithm".
 * - neverTypeOf(String) applies to load, store, and getKey char[] passwords.
 * - notHardCoded applies only to the load(InputStream, char[]) password.
 * - No minimum password length or entropy is specified by this rule.
 * - Entry/protection provenance and PasswordProtection cleanup are not
 *   requirements of the KeyStore rule. Generated AES keys are nevertheless
 *   used in mutation fixtures to avoid unrelated key-generation findings.
 *
 * Assumptions unless a fixture explicitly tests otherwise:
 * - Password arguments are non-null, non-hardcoded char[] values that do not
 *   originate from String. They remain caller-owned and are not wiped here.
 * - Supplied streams, aliases, alias arrays, and providers are non-null.
 * - Supplied stores are well-formed PKCS12 stores with the expected passwords.
 * - Entry-read fixtures use a secret-key alias and compatible protection.
 * - Supplied ProtectionParameter values are suitable for secret-key entries,
 *   normally PasswordProtection; their cleanup remains the caller's duty.
 * - SUN and SunJCE are available for the standard provider-specific cases.
 * - BKS cases require a suitable provider if executed, but BKS is excluded by
 *   the pinned JCA rule even when a provider implements it.
 * - Fixture 07 requires a provider supporting the supplied LoadStoreParameter
 *   implementations; standard providers need not support those operations.
 *
 * CC annotations identify intended primary diagnostics inferred from the
 * inspected rule and converters. They are not recorded scanner output.
 * Compilation, diagnostic locations, additional findings, and complex
 * dataflow/path sensitivity still need validation in the repository's E2E
 * analysis. "NO ISSUE" means no intended finding under the inspected rule,
 * not that an entire storage or trust-management design is secure.
 */
public class KeyStoreTests {

    // =========================================================================
    // SECTION 1: RULE-CONFORMING BASE CASES, OVERLOADS AND COMPLEX FLOWS
    // =========================================================================

    /**
     * 01. Initialize an empty PKCS12 store and read its size - NO ISSUE.
     * A null InputStream creates an empty store; the password is not null.
     * Load is an accepting state: no getKey or store call is required.
     */
    public int test01LoadedEmptyPkcs12(char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load((InputStream) null, password);
        return store.size();
    }

    /**
     * 02. Generated AES key, protected entry, serialization and reload -
     * NO ISSUE. The reader and writer are independent KeyStore instances.
     * Store and entry passwords may be different.
     */
    public boolean test02SecretKeyRoundTrip(
            char[] storePassword, char[] entryPassword)
            throws GeneralSecurityException, IOException {
        SecretKey original = newAesKey();
        KeyStore writer = KeyStore.getInstance("PKCS12");
        writer.load((InputStream) null, storePassword);

        KeyStore.PasswordProtection protection =
                new KeyStore.PasswordProtection(entryPassword);
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try {
            writer.setEntry(
                    "aes-key", new KeyStore.SecretKeyEntry(original), protection);
            writer.store(output, storePassword);
        } finally {
            destroyProtection(protection);
        }

        KeyStore reader = KeyStore.getInstance("PKCS12");
        try (InputStream input =
                new ByteArrayInputStream(output.toByteArray())) {
            reader.load(input, storePassword);
        }

        Key recovered = reader.getKey("aes-key", entryPassword);
        return recovered != null
                && Arrays.equals(original.getEncoded(), recovered.getEncoded());
    }

    /**
     * 03. Repeated getKey calls on a loaded store - NO ISSUE.
     * GetEntry is optional. A missing alias can legally return null.
     */
    public Key[] test03RepeatedKeyReads(
            InputStream input, char[] storePassword,
            String firstAlias, String secondAlias, char[] entryPassword)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(input, storePassword);

        Key first = store.getKey(firstAlias, entryPassword);
        Key second = store.getKey(secondAlias, entryPassword);
        return new Key[] {first, second};
    }

    /**
     * 04. JKS with getInstance(String, String) - NO RULE ISSUE.
     * JKS is explicitly allowlisted; this is not a production endorsement.
     * getProvider/getType do not impose a persistence obligation.
     */
    public Provider test04AllowlistedJksProviderName(char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("JKS", "SUN");
        store.load((InputStream) null, password);
        return store.getProvider();
    }

    /**
     * 05. getInstance(String, Provider) - NO ISSUE.
     * The supplied compatible Provider need not be globally registered.
     */
    public String test05Pkcs12ProviderObject(
            Provider provider, char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12", provider);
        store.load((InputStream) null, password);
        return store.getType();
    }

    /**
     * 06. Allowlisted JCEKS secret-key entry and matching Store - NO RULE ISSUE.
     * The rule does not inspect the provider's internal keystore algorithms.
     */
    public byte[] test06AllowlistedJceksSecretEntry(
            char[] storePassword, char[] entryPassword)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("JCEKS", "SunJCE");
        store.load((InputStream) null, storePassword);

        KeyStore.PasswordProtection protection =
                new KeyStore.PasswordProtection(entryPassword);
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try {
            store.setEntry(
                    "aes-key", new KeyStore.SecretKeyEntry(newAesKey()), protection);
            store.store(output, storePassword);
            return output.toByteArray();
        } finally {
            destroyProtection(protection);
        }
    }

    /**
     * 07. load(LoadStoreParameter) and store(LoadStoreParameter) -
     * RULE-CONFORMING, PROVIDER-DEPENDENT.
     * A provider implementing these parameter types and the entry operation
     * must be supplied. This is not assumed to run on an arbitrary provider.
     * The char[] password constraints do not inspect nested parameters.
     */
    public int test07LoadStoreParameterOverloads(
            Provider provider,
            KeyStore.LoadStoreParameter loadParameters,
            KeyStore.LoadStoreParameter storeParameters,
            String alias, KeyStore.Entry entry,
            KeyStore.ProtectionParameter protection)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12", provider);
        store.load(loadParameters);
        store.setEntry(alias, entry, protection);
        store.store(storeParameters);
        return store.size();
    }

    /**
     * 08. GetEntry followed by GetKey on the same instance - NO ISSUE.
     * Destroying PasswordProtection clears its clone, not entryPassword.
     */
    public boolean test08GetEntryThenGetKey(
            InputStream input, char[] storePassword,
            String alias, char[] entryPassword)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(input, storePassword);

        KeyStore.PasswordProtection protection =
                new KeyStore.PasswordProtection(entryPassword);
        KeyStore.Entry entry;
        try {
            entry = store.getEntry(alias, protection);
        } finally {
            destroyProtection(protection);
        }

        Key key = store.getKey(alias, entryPassword);
        return entry != null && key != null;
    }

    /**
     * 09. Load through an alias and read through the original - NO ISSUE.
     * Both variables refer to the same initialized store.
     */
    public Key test09AliasedLoadAndRead(
            InputStream input, char[] storePassword,
            String aliasName, char[] entryPassword)
            throws GeneralSecurityException, IOException {
        KeyStore original = KeyStore.getInstance("PKCS12");
        KeyStore alias = original;
        alias.load(input, storePassword);
        return original.getKey(aliasName, entryPassword);
    }

    /**
     * 10. Factory helper returns an instance loaded by the caller - NO ISSUE.
     * Returning an uninitialized instance is not inherently incomplete;
     * this caller completes the same object's modeled lifecycle.
     */
    public int test10FactoryHelperCompletedByCaller(char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore store = newPkcs12KeyStore();
        store.load((InputStream) null, password);
        return store.size();
    }

    /**
     * 11. Field-stored instance loaded and read across helpers - NO ISSUE.
     * The holder is local, so unrelated fixture invocations cannot share it.
     */
    public Key test11FieldBasedInterproceduralRead(
            InputStream input, char[] storePassword,
            String alias, char[] entryPassword)
            throws GeneralSecurityException, IOException {
        KeyStoreHolder holder = new KeyStoreHolder();
        holder.store = KeyStore.getInstance("PKCS12");

        loadStoredKeyStore(holder, input, storePassword);
        return readStoredKey(holder, alias, entryPassword);
    }

    /**
     * 12. Every loop mutation is immediately persisted - NO ISSUE.
     * Empty batch: Load alone is complete. Nonempty batch: each iteration
     * performs SetEntry, Store before starting the next modeled group.
     */
    public byte[][] test12PairedSetStoreBatchIncludingEmptyBatch(
            String[] aliases, char[] storePassword, char[] entryPassword)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load((InputStream) null, storePassword);
        byte[][] snapshots = new byte[aliases.length][];

        KeyStore.PasswordProtection protection =
                new KeyStore.PasswordProtection(entryPassword);
        try {
            for (int i = 0; i < aliases.length; i++) {
                store.setEntry(
                        aliases[i],
                        new KeyStore.SecretKeyEntry(newAesKey()), protection);

                ByteArrayOutputStream output = new ByteArrayOutputStream();
                store.store(output, storePassword);
                snapshots[i] = output.toByteArray();
            }
            return snapshots;
        } finally {
            destroyProtection(protection);
        }
    }

    // =========================================================================
    // SECTION 2: NON-ALLOWLISTED TYPES AND TYPE DATAFLOW
    // =========================================================================

    /**
     * 13. BKS using the provider-name overload - TYPE ALLOWLIST FINDING.
     * This does not assert that every BKS implementation is insecure.
     * The converter classifies the rule variable "type" as GENERAL.
     */
    public int test13NonAllowlistedBksWithProviderName(
            String providerName, char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("BKS", providerName); // CC: GENERAL/InvalidValue "BKS"
        store.load((InputStream) null, password);
        return store.size();
    }

    /**
     * 14. Unsupported, non-allowlisted type - TYPE FINDING.
     * A normal JCA installation also throws KeyStoreException at the factory.
     * The subsequent load expresses the intended source-level lifecycle.
     */
    public int test14UnknownKeyStoreType(char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("NO_SUCH_KEYSTORE"); // CC: GENERAL/InvalidValue "NO_SUCH_KEYSTORE"
        store.load((InputStream) null, password);
        return store.size();
    }

    /**
     * 15. Conditional PKCS12/BKS selection - FINDING on the BKS path.
     * The annotation belongs on the consuming factory call, not assignment.
     */
    public int test15ConditionalNonAllowlistedType(
            boolean useBks, Provider provider, char[] password)
            throws GeneralSecurityException, IOException {
        String type = useBks ? "BKS" : "PKCS12";

        KeyStore store = KeyStore.getInstance(type, provider); // CC: GENERAL/InvalidValue "BKS"
        store.load((InputStream) null, password);
        return store.size();
    }

    /**
     * 16. Non-allowlisted type returned by a helper and stored in a field.
     * Exercises interprocedural value propagation and the Provider overload.
     */
    public int test16NonAllowlistedTypeThroughHelperAndField(
            Provider provider, char[] password)
            throws GeneralSecurityException, IOException {
        KeyStoreHolder holder = new KeyStoreHolder();
        holder.type = nonAllowlistedStoreType();

        KeyStore store = KeyStore.getInstance(holder.type, provider); // CC: GENERAL/InvalidValue "BKS"
        store.load((InputStream) null, password);
        return store.size();
    }

    // =========================================================================
    // SECTION 3: PASSWORD TYPE, HARDCODING AND PASSWORD DATAFLOW
    // =========================================================================

    /**
     * 17. Externally supplied String converted to a load password.
     * Isolates neverTypeOf(String): the String itself is not a literal.
     */
    public int test17LoadPasswordFromExternalString(
            InputStream input, String password)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        char[] characters = password.toCharArray();
        try {
            store.load(input, characters); // CC: KEY_MATERIAL/ForbiddenType "java.lang.String"
            return store.size();
        } finally {
            Arrays.fill(characters, '\0');
        }
    }

    /**
     * 18. Literal char[] load password without a String origin.
     * Violates notHardCoded[passwordIn]. The current converter has no
     * dedicated notHardCoded conversion and falls back to GENERAL/Undefined.
     */
    public int test18HardcodedCharArrayLoadPassword()
            throws GeneralSecurityException, IOException {
        char[] password = new char[] {
                'c', 'h', 'a', 'n', 'g', 'e', 'i', 't'
        };
        KeyStore store = KeyStore.getInstance("PKCS12");
        try {
            store.load((InputStream) null, password); // CC: GENERAL/Undefined
            return store.size();
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    /**
     * 19. Literal String load password - COMBINED CONSTRAINT FINDINGS.
     * Converting and later wiping char[] does not remove the String origin
     * or change the hardcoded origin of the input password.
     */
    public int test19HardcodedStringLoadPassword()
            throws GeneralSecurityException, IOException {
        char[] password = "changeit".toCharArray();
        KeyStore store = KeyStore.getInstance("PKCS12");
        try {
            store.load((InputStream) null, password); // CC: KEY_MATERIAL/ForbiddenType "java.lang.String", GENERAL/Undefined
            return store.size();
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    /**
     * 20. External String converted to a store password - FORBIDDEN TYPE.
     * SetEntry precedes Store, isolating the password constraint from order.
     * The load and entry passwords have the approved external char[] origin.
     */
    public byte[] test20StorePasswordFromExternalString(
            char[] loadPassword, char[] entryPassword, String outputPassword)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load((InputStream) null, loadPassword);

        char[] outputCharacters = outputPassword.toCharArray();
        KeyStore.PasswordProtection protection =
                new KeyStore.PasswordProtection(entryPassword);
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try {
            store.setEntry(
                    "aes-key", new KeyStore.SecretKeyEntry(newAesKey()), protection);
            store.store(output, outputCharacters); // CC: KEY_MATERIAL/ForbiddenType "java.lang.String"
            return output.toByteArray();
        } finally {
            Arrays.fill(outputCharacters, '\0');
            destroyProtection(protection);
        }
    }

    /**
     * 21. External String converted to a getKey password - FORBIDDEN TYPE.
     * The store is already loaded with a separately supplied char[] password.
     */
    public Key test21GetKeyPasswordFromExternalString(
            InputStream input, char[] storePassword,
            String alias, String entryPassword)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(input, storePassword);

        char[] characters = entryPassword.toCharArray();
        try {
            return store.getKey(alias, characters); // CC: KEY_MATERIAL/ForbiddenType "java.lang.String"
        } finally {
            Arrays.fill(characters, '\0');
        }
    }

    /**
     * 22. Conditional hardcoded fallback returned by a helper, then a field.
     * The fallback is char[] only, so the intended finding is notHardCoded,
     * not neverTypeOf(String). Cleanup wipes only fixture-owned fallback data.
     */
    public int test22ConditionalHardcodedLoadPasswordInField(
            InputStream input, char[] storePassword, boolean useFallback)
            throws GeneralSecurityException, IOException {
        KeyStoreHolder holder = new KeyStoreHolder();
        holder.password = useFallback ? fixedPasswordCharacters() : storePassword;
        KeyStore store = KeyStore.getInstance("PKCS12");
        try {
            store.load(input, holder.password); // CC: GENERAL/Undefined
            return store.size();
        } finally {
            if (useFallback) {
                Arrays.fill(holder.password, '\0');
            }
        }
    }

    // =========================================================================
    // SECTION 4: INCOMPLETE OPERATIONS AND UNEXPECTED CALLS
    // =========================================================================

    /**
     * 23. Factory used only for provider metadata - INCOMPLETE OPERATION.
     * getProvider is legal before initialization but does not satisfy Load.
     * The KeyStore itself does not escape to a caller that could load it.
     */
    public Provider test23FactoryWithoutLoad()
            throws GeneralSecurityException {
        KeyStore store = KeyStore.getInstance("PKCS12"); // CC: API_MISUSE/IncompleteOperation "java.security.KeyStore"
        return store.getProvider();
    }

    /**
     * 24. getKey before load - RULE AND JCA ERROR.
     * JCA throws KeyStoreException because the store is uninitialized.
     */
    public Key test24GetKeyBeforeLoad(String alias, char[] entryPassword)
            throws GeneralSecurityException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        return store.getKey(alias, entryPassword); // CC: API_MISUSE/UnexpectedCall "KeyStore.getKey"
    }

    /** 25. getEntry before load - RULE AND JCA ERROR. */
    public KeyStore.Entry test25GetEntryBeforeLoad(
            String alias, KeyStore.ProtectionParameter protection)
            throws GeneralSecurityException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        return store.getEntry(alias, protection); // CC: API_MISUSE/UnexpectedCall "KeyStore.getEntry"
    }

    /**
     * 26. setEntry before load - RULE AND JCA ERROR.
     * The key is properly generated; the intended issue is initialization.
     */
    public void test26SetEntryBeforeLoad(
            KeyStore.ProtectionParameter protection)
            throws GeneralSecurityException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.setEntry("aes-key", new KeyStore.SecretKeyEntry(newAesKey()), protection); // CC: API_MISUSE/UnexpectedCall "KeyStore.setEntry"
    }

    /** 27. store before load - RULE AND JCA ERROR. */
    public byte[] test27StoreBeforeLoad(char[] outputPassword)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        store.store(output, outputPassword); // CC: API_MISUSE/UnexpectedCall "KeyStore.store"
        return output.toByteArray();
    }

    /**
     * 28. Store immediately after Load without SetEntry - RULE POLICY FINDING.
     * JCA legally serializes an empty initialized PKCS12 store here.
     * The inspected rule permits Store only as part of SetEntry, Store.
     */
    public byte[] test28StoreWithoutSetEntry(char[] password)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load((InputStream) null, password);
        ByteArrayOutputStream output = new ByteArrayOutputStream();

        store.store(output, password); // CC: API_MISUSE/UnexpectedCall "KeyStore.store"
        return output.toByteArray();
    }

    /**
     * 29. Retrieve an entry without a subsequent GetKey - RULE POLICY FINDING.
     * Returning an Entry is legal JCA; it does not return the KeyStore object.
     * The inspected GetEntry?, GetKey group is nevertheless left unfinished.
     */
    public KeyStore.Entry test29GetEntryWithoutGetKey(
            InputStream input, char[] storePassword,
            String alias, KeyStore.ProtectionParameter protection)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(input, storePassword);
        return store.getEntry(alias, protection); // CC: API_MISUSE/IncompleteOperation "java.security.KeyStore"
    }

    /**
     * 30. In-memory mutation without persistence - RULE POLICY FINDING.
     * JCA permits an application to keep its store entirely in memory.
     * This pinned order requires Store after a modeled SetEntry event.
     */
    public void test30SetEntryWithoutStore(
            char[] loadPassword, KeyStore.ProtectionParameter protection)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load((InputStream) null, loadPassword);
        store.setEntry("aes-key", new KeyStore.SecretKeyEntry(newAesKey()), protection); // CC: API_MISUSE/IncompleteOperation "java.security.KeyStore"
    }

    /**
     * 31. Reload an already loaded store - RULE POLICY FINDING.
     * JCA permits reload/reinitialization; this rule has only one Load event.
     */
    public int test31RepeatedLoad(char[] firstPassword, char[] secondPassword)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load((InputStream) null, firstPassword);
        store.load((InputStream) null, secondPassword); // CC: API_MISUSE/UnexpectedCall "KeyStore.load"
        return store.size();
    }

    /**
     * 32. Legacy setKeyEntry followed by Store - RULE COVERAGE DISTINCTION.
     * Both JCA calls are valid for a secret key in PKCS12 with null chain.
     * setKeyEntry is not a SetEntry event, so Store is unexpected to the rule.
     */
    public byte[] test32UnmodeledSetKeyEntryThenStore(
            char[] storePassword, char[] entryPassword)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load((InputStream) null, storePassword);

        store.setKeyEntry("aes-key", newAesKey(), entryPassword, null);
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        store.store(output, storePassword); // CC: API_MISUSE/UnexpectedCall "KeyStore.store"
        return output.toByteArray();
    }

    // =========================================================================
    // SECTION 5: CONDITIONAL, LOOP, OBJECT-IDENTITY AND OVERWRITE FAILURES
    // =========================================================================

    /**
     * 33. Only one branch loads the store - UNEXPECTED CALL on the false path.
     * A Load performed on the true path cannot initialize the false path.
     */
    public Key test33ConditionallyMissingLoad(
            InputStream input, char[] storePassword,
            String alias, char[] entryPassword, boolean initialize)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        if (initialize) {
            store.load(input, storePassword);
        }
        return store.getKey(alias, entryPassword); // CC: API_MISUSE/UnexpectedCall "KeyStore.getKey"
    }

    /**
     * 34. Early return leaves SetEntry without Store on one feasible path.
     * The normal path persists the entry and completes the same object.
     */
    public byte[] test34EarlyReturnAfterSetEntry(
            char[] storePassword, KeyStore.ProtectionParameter protection,
            boolean abort)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load((InputStream) null, storePassword);
        store.setEntry("aes-key", new KeyStore.SecretKeyEntry(newAesKey()), protection); // CC: API_MISUSE/IncompleteOperation "java.security.KeyStore"

        if (abort) {
            return null;
        }

        ByteArrayOutputStream output = new ByteArrayOutputStream();
        store.store(output, storePassword);
        return output.toByteArray();
    }

    /**
     * 35. Overwrite a reference after an unpersisted mutation.
     * Loading the replacement must not complete the discarded instance's
     * outstanding SetEntry, Store group.
     */
    public int test35OverwritePendingStoreInstance(
            char[] password, KeyStore.ProtectionParameter protection)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load((InputStream) null, password);
        store.setEntry("aes-key", new KeyStore.SecretKeyEntry(newAesKey()), protection); // CC: API_MISUSE/IncompleteOperation "java.security.KeyStore"

        store = KeyStore.getInstance("PKCS12");
        store.load((InputStream) null, password);
        return store.size();
    }

    /**
     * 36. Load one instance but read another - OBJECT-IDENTITY FINDING.
     * Initialization of loaded does not initialize uninitialized.
     * The loaded-only instance already has a complete modeled lifecycle.
     */
    public Key test36LoadOneInstanceReadAnother(
            char[] storePassword, char[] entryPassword)
            throws GeneralSecurityException, IOException {
        KeyStore loaded = KeyStore.getInstance("PKCS12");
        KeyStore uninitialized = KeyStore.getInstance("PKCS12");
        loaded.load((InputStream) null, storePassword);

        return uninitialized.getKey("aes-key", entryPassword); // CC: API_MISUSE/UnexpectedCall "KeyStore.getKey"
    }

    /**
     * 37. Multiple SetEntry operations with only one trailing Store.
     * Empty batch: Store lacks SetEntry. One item: the order is satisfied.
     * Multiple items: the second/later SetEntry interrupts a pending group.
     * The complete batching sequence is legal JCA; these are policy findings.
     * Contrast with fixture 12, which pairs SetEntry/Store per iteration.
     */
    public byte[] test37SetEntryLoopWithOneTrailingStore(
            String[] aliases, char[] storePassword,
            KeyStore.ProtectionParameter protection)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load((InputStream) null, storePassword);

        for (String alias : aliases) {
            store.setEntry(alias, new KeyStore.SecretKeyEntry(newAesKey()), protection); // CC: API_MISUSE/UnexpectedCall "KeyStore.setEntry"
        }

        ByteArrayOutputStream output = new ByteArrayOutputStream();
        store.store(output, storePassword); // CC: API_MISUSE/UnexpectedCall "KeyStore.store"
        return output.toByteArray();
    }

    // =========================================================================
    // SECTION 6: SECURITY / API COVERAGE GAPS AND FALSE-POSITIVE REGRESSIONS
    // =========================================================================

    /**
     * 38. Literal char[] Store password - SECURITY BUG, NO RULE FINDING EXPECTED.
     * The sequence is complete. notHardCoded is specified only for passwordIn,
     * not passwordOut; this array does not originate from String.
     * Wiping after use does not fix the password's predictable origin.
     */
    public byte[] test38HardcodedCharArrayStorePasswordCoverageGap(
            char[] loadPassword, KeyStore.ProtectionParameter protection)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load((InputStream) null, loadPassword);
        store.setEntry(
                "aes-key", new KeyStore.SecretKeyEntry(newAesKey()), protection);

        char[] outputPassword = new char[] {
                'c', 'h', 'a', 'n', 'g', 'e', 'i', 't'
        };
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try {
            store.store(output, outputPassword); // SECURITY BUG: hardcoded passwordOut; no CC finding expected.
            return output.toByteArray();
        } finally {
            Arrays.fill(outputPassword, '\0');
        }
    }

    /**
     * 39. Literal char[] getKey password - NO RULE FINDING EXPECTED.
     * The supplied secret-key entry is assumed to use this fixed password.
     * This insecure deployment convention is not rejected: passwordKey has
     * a neverTypeOf(String) constraint, but no notHardCoded constraint.
     */
    public Key test39HardcodedCharArrayGetKeyPasswordCoverageGap(
            InputStream input, char[] storePassword, String alias)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(input, storePassword);

        char[] entryPassword = new char[] {
                'c', 'h', 'a', 'n', 'g', 'e', 'i', 't'
        };
        try {
            return store.getKey(alias, entryPassword); // SECURITY BUG: hardcoded passwordKey; no CC finding expected.
        } finally {
            Arrays.fill(entryPassword, '\0');
        }
    }

    /**
     * 40. size() before Load - JCA ERROR, BUT GETTER IS NOT A RULE EVENT.
     * The intended CC diagnostic is missing Load at the factory. There is
     * no modeled UnexpectedCall diagnostic specifically for KeyStore.size.
     * This distinguishes an unmodeled API error from a modeled typestate call.
     */
    public int test40UnmodeledSizeBeforeLoad()
            throws GeneralSecurityException {
        KeyStore store = KeyStore.getInstance("PKCS12"); // CC: API_MISUSE/IncompleteOperation "java.security.KeyStore"
        return store.size(); // API ONLY: throws KeyStoreException; size is not a modeled event.
    }

    // =========================================================================
    // HELPERS: NOT ADDITIONAL NUMBERED FIXTURES
    // =========================================================================

    private static SecretKey newAesKey()
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        return generator.generateKey();
    }

    /** Used by fixture 10; its caller supplies the required Load event. */
    private static KeyStore newPkcs12KeyStore()
            throws GeneralSecurityException {
        return KeyStore.getInstance("PKCS12");
    }

    private static void loadStoredKeyStore(
            KeyStoreHolder holder, InputStream input, char[] password)
            throws GeneralSecurityException, IOException {
        holder.store.load(input, password);
    }

    private static Key readStoredKey(
            KeyStoreHolder holder, String alias, char[] password)
            throws GeneralSecurityException {
        return holder.store.getKey(alias, password);
    }

    private static String nonAllowlistedStoreType() {
        return "BKS";
    }

    private static char[] fixedPasswordCharacters() {
        return new char[] {'c', 'h', 'a', 'n', 'g', 'e', 'i', 't'};
    }

    /**
     * PasswordProtection owns a defensive password copy. Cleanup is useful
     * hygiene but is not a modeled KeyStore lifecycle requirement.
     */
    private static void destroyProtection(
            KeyStore.PasswordProtection protection) {
        try {
            protection.destroy();
        } catch (DestroyFailedException cleanupFailure) {
            throw new IllegalStateException(
                    "Could not destroy fixture password protection",
                    cleanupFailure);
        }
    }

    private static final class KeyStoreHolder {
        private KeyStore store;
        private String type;
        private char[] password;
    }
}
