package com.example.crypto;

import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import java.util.ArrayList;
import java.util.List;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

/**
 * 54 static-analysis fixtures for javax.crypto.KeyGenerator.
 *
 * These are scanner fixtures, not a runnable JUnit suite.
 * DO NOT use intentionally weak or invalid configurations in production.
 * Unsupported algorithms or sizes may throw before a key is generated.
 *
 * Rule repository: https://github.com/SonarCryptography/Crypto-API-Rules
 * Pinned revision: c946670c5d7bff23d8c5bdd9706bf14a29283646
 * Rule files in JavaCryptographicArchitecture/src:
 * - KeyGenerator.crysl
 * - SecureRandom.crysl
 * - SecretKey.crysl
 *
 * The pinned KeyGenerator rule:
 * - ORDER: Get, Init?, GenKey.
 * - Allows AES, HmacSHA256, HmacSHA384 and HmacSHA512.
 * - Allows explicit AES key sizes of 128, 192 and 256 BITS.
 * - Requires randomized[random] when an explicit RNG argument is tracked.
 * - Establishes generatedKey[key, algorithm] after compliant generation.
 * - Does not constrain HMAC key sizes, parameter specs or provider selection.
 * - Does not inspect provider-default key sizes.
 *
 * IMPORTANT: JCA permits repeated init() and generateKey() calls. The pinned
 * rule permits only one optional initialization and one generation per instance.
 * Findings in cases 30-32 and 49 are MODEL restrictions, not inherent JCA errors.
 * An algorithm outside the allowlist is not necessarily cryptographically weak.
 *
 * "NO ISSUE" means no intended pinned-rule violation, not universal security
 * or provider acceptance. Missing RNG provenance does not prove insecurity.
 *
 * CC annotations identify intended PRIMARY findings. Dependent SecretKey/
 * generatedKey and SecureRandom/randomized findings may also occur.
 * Incomplete-operation annotations use the last modeled call; actual diagnostic
 * locations and counts may differ.
 *
 * Analyze helpers in their numbered callers' contexts, not as independent
 * incomplete fixtures. Guard, collection, field, recursion and null tracking
 * are analyzer-precision tests.
 *
 * NOT COMPILED OR SCANNED. Validate annotations against your scanner.
 */
public class KeyGeneratorTests {

    // =========================================================================
    // SECTION 1: BASIC CASES
    // =========================================================================

    /** 01. Explicit AES-128 generation - NO ISSUE. */
    public SecretKey test01Aes128() throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(128);
        return generator.generateKey();
    }

    /** 02. Explicit AES-192 generation - NO ISSUE, assuming provider support. */
    public SecretKey test02Aes192() throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(192);
        return generator.generateKey();
    }

    /** 03. Explicit AES-256 generation - NO ISSUE, assuming provider support. */
    public SecretKey test03Aes256() throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        return generator.generateKey();
    }

    /** 04. HmacSHA256 with a 256-bit key - NO ISSUE. */
    public SecretKey test04HmacSha256() throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("HmacSHA256");
        generator.init(256);
        return generator.generateKey();
    }

    /** 05. HmacSHA384 with a 384-bit key - NO ISSUE. */
    public SecretKey test05HmacSha384() throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("HmacSHA384");
        generator.init(384);
        return generator.generateKey();
    }

    /** 06. HmacSHA512 with a 512-bit key - NO ISSUE. */
    public SecretKey test06HmacSha512() throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("HmacSHA512");
        generator.init(512);
        return generator.generateKey();
    }

    /** 07. Explicit AES size and a fresh SecureRandom - NO ISSUE. */
    public SecretKey test07ExplicitSecureRandom()
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256, new SecureRandom());
        return generator.generateKey();
    }

    /** 08. RNG-only initialization uses the provider's default size - NO ISSUE. */
    public SecretKey test08RandomOnlyInitialization()
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(new SecureRandom());
        return generator.generateKey();
    }

    /**
     * 09. No explicit init() - NO ISSUE under the pinned rule and JCA.
     * Initialization is optional; provider defaults are not inspected here.
     */
    public SecretKey test09ProviderDefaults()
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        return generator.generateKey();
    }

    /** 10. Provider-name overload - NO ISSUE if SunJCE is available. */
    public SecretKey test10ProviderName() throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES", "SunJCE");
        generator.init(128);
        return generator.generateKey();
    }

    /** 11. Provider-object overload - NO ISSUE; assume a non-null AES provider. */
    public SecretKey test11ProviderObject(Provider provider)
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES", provider);
        generator.init(256);
        return generator.generateKey();
    }

    /** 12. DES generation - VULNERABILITY: disallowed weak algorithm. */
    public SecretKey test12Des() throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("DES"); // CC: ALGORITHM/InvalidValue "DES"
        generator.init(56);
        return generator.generateKey();
    }

    /** 13. DESede generation - EXPECTED ISSUE: legacy algorithm outside policy. */
    public SecretKey test13TripleDes() throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("DESede"); // CC: ALGORITHM/InvalidValue "DESede"
        generator.init(168);
        return generator.generateKey();
    }

    /** 14. RC4 generation - VULNERABILITY: disallowed broken algorithm. */
    public SecretKey test14Rc4() throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("RC4"); // CC: ALGORITHM/InvalidValue "RC4"
        generator.init(128);
        return generator.generateKey();
    }

    /** 15. HmacMD5 generation - EXPECTED ISSUE: algorithm-policy violation. */
    public SecretKey test15HmacMd5() throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("HmacMD5"); // CC: ALGORITHM/InvalidValue "HmacMD5"
        generator.init(128);
        return generator.generateKey();
    }

    /** 16. HmacSHA1 generation - EXPECTED ISSUE: algorithm-policy violation. */
    public SecretKey test16HmacSha1() throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("HmacSHA1"); // CC: ALGORITHM/InvalidValue "HmacSHA1"
        generator.init(160);
        return generator.generateKey();
    }

    /**
     * 17. Unsupported 64-bit AES configuration - EXPECTED ISSUE.
     * Standard AES providers reject it; this does not generate a 64-bit AES key.
     */
    public SecretKey test17Aes64() throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(64); // CC: KEY_MATERIAL/InvalidValue "64"
        return generator.generateKey();
    }

    /** 18. Byte count supplied as a bit count - EXPECTED ISSUE: 16 is not 128. */
    public SecretKey test18BytesInsteadOfBits()
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(16); // CC: KEY_MATERIAL/InvalidValue "16"
        return generator.generateKey();
    }

    // =========================================================================
    // SECTION 2: EDGE CASES
    // =========================================================================

    /** 19. Zero AES key size - EXPECTED ISSUE. */
    public SecretKey test19ZeroKeySize() throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(0); // CC: KEY_MATERIAL/InvalidValue "0"
        return generator.generateKey();
    }

    /** 20. Negative AES key size - EXPECTED ISSUE. */
    public SecretKey test20NegativeKeySize() throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(-1); // CC: KEY_MATERIAL/InvalidValue "-1"
        return generator.generateKey();
    }

    /** 21. One bit below the smallest allowed AES size - EXPECTED ISSUE. */
    public SecretKey test21BelowAesBoundary()
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(127); // CC: KEY_MATERIAL/InvalidValue "127"
        return generator.generateKey();
    }

    /** 22. One bit above the largest allowed AES size - EXPECTED ISSUE. */
    public SecretKey test22AboveAesBoundary()
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(257); // CC: KEY_MATERIAL/InvalidValue "257"
        return generator.generateKey();
    }

    /**
     * 23. Very short HMAC key - NO ISSUE under the pinned rule.
     * SECURITY GAP: the rule has no HMAC minimum-key-size constraint.
     */
    public SecretKey test23ShortHmacKeyNotConstrained()
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("HmacSHA256");
        generator.init(32);
        return generator.generateKey();
    }

    /**
     * 24. HmacSHA3-256 - EXPECTED ISSUE: outside the pinned allowlist.
     * This is a policy restriction, not a claim that HMAC-SHA3 is weak.
     * Runtime availability depends on the provider/JDK.
     */
    public SecretKey test24StrongAlgorithmOutsideAllowlist()
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("HmacSHA3-256"); // CC: ALGORITHM/InvalidValue "HmacSHA3-256"
        generator.init(256);
        return generator.generateKey();
    }

    /**
     * 25. AlgorithmParameterSpec overload - NO ISSUE under KeyGenerator.crysl.
     * COVERAGE GAP: ordinary AES providers reject this unsupported spec.
     */
    public SecretKey test25UnsupportedParameterSpec()
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(new UnsupportedParameterSpec());
        return generator.generateKey();
    }

    /**
     * 26. Parameter-spec plus RNG overload - NO ISSUE under the pinned rule.
     * The RNG is prepared, but parameter suitability is unmodeled.
     * Ordinary AES providers reject the parameter object at runtime.
     */
    public SecretKey test26UnsupportedParametersWithRandom()
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(new UnsupportedParameterSpec(), new SecureRandom());
        return generator.generateKey();
    }

    /**
     * 27. Explicit null RNG - EXPECTED PROVENANCE ISSUE if null is tracked.
     * Some providers select a default RNG; null is not inherently predictable.
     */
    public SecretKey test27NullRandom() throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256, (SecureRandom) null); // CC: KEY_MATERIAL/ImproperGenerated
        return generator.generateKey();
    }

    /**
     * 28. External RNG with no analyzer-proven randomized predicate -
     * EXPECTED PROVENANCE ISSUE. Assume a non-null argument at runtime.
     * A caller-provided SecureRandom can still be perfectly secure.
     */
    public SecretKey test28UnprovenRandom(SecureRandom unprovenRandom)
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256, unprovenRandom); // CC: KEY_MATERIAL/ImproperGenerated
        return generator.generateKey();
    }

    /**
     * 29. Predictably seeded SHA1PRNG - VULNERABILITY at setSeed().
     * RNG/key provenance diagnostics may cascade, depending on the analyzer.
     */
    public SecretKey test29PredictableRandomSeed()
            throws GeneralSecurityException {
        SecureRandom random = SecureRandom.getInstance("SHA1PRNG");
        random.setSeed(12345L); // CC: KEY_MATERIAL/ImproperGenerated

        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256, random);
        return generator.generateKey();
    }

    /**
     * 30. Two generateKey() calls on one instance - EXPECTED MODEL ISSUE.
     * JCA permits reuse; the pinned ORDER does not.
     */
    public SecretKey[] test30RepeatedGeneration()
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);

        SecretKey first = generator.generateKey();
        SecretKey second = generator.generateKey(); // CC: API_MISUSE/UnexpectedCall "KeyGenerator.generateKey"

        return new SecretKey[] {first, second};
    }

    /**
     * 31. Two initializations before generation - EXPECTED MODEL ISSUE.
     * Both sizes are valid and JCA permits reinitialization.
     */
    public SecretKey test31RepeatedInitialization()
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(128);
        generator.init(256); // CC: API_MISUSE/UnexpectedCall "KeyGenerator.init"
        return generator.generateKey();
    }

    /**
     * 32. Reinitialization after generation - EXPECTED MODEL ISSUE.
     * JCA permits this, but it exceeds the pinned rule's complete trace.
     */
    public SecretKey test32InitializationAfterGeneration()
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);

        SecretKey key = generator.generateKey();
        generator.init(128); // CC: API_MISUSE/UnexpectedCall "KeyGenerator.init"

        return key;
    }

    /** 33. Obtaining a generator without generating a key - EXPECTED MODEL ISSUE. */
    public void test33MissingGeneration() throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES"); // CC: API_MISUSE/IncompleteOperation "javax.crypto.KeyGenerator"
    }

    /** 34. Initializing without generating a key - EXPECTED MODEL ISSUE. */
    public void test34InitializedButUnused()
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256); // CC: API_MISUSE/IncompleteOperation "javax.crypto.KeyGenerator"
    }

    // =========================================================================
    // SECTION 3: COMPLEX CASES
    // =========================================================================

    /** 35. Compile-time algorithm concatenation - NO ISSUE. */
    public SecretKey test35ConstantAlgorithmExpression()
            throws GeneralSecurityException {
        String algorithm = "A" + "ES";
        KeyGenerator generator = KeyGenerator.getInstance(algorithm);
        generator.init(256);
        return generator.generateKey();
    }

    /**
     * 36. Object alias, cast and metadata getters - NO ISSUE.
     * All aliases refer to one instance; getters are not lifecycle events.
     */
    public SecretKey test36AliasesAndMetadata()
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        Object opaqueAlias = generator;
        KeyGenerator recovered = (KeyGenerator) opaqueAlias;

        recovered.init(256);
        recovered.getAlgorithm();
        generator.getProvider();

        return generator.generateKey();
    }

    /**
     * 37. Invalid size passed through local aliases inside a helper -
     * EXPECTED ISSUE on the helper's actual init() call.
     */
    public SecretKey test37WeakSizeInHelper()
            throws GeneralSecurityException {
        return generateWithAliasedWeakSize();
    }

    /** 38. Initialization and generation in separate helpers - NO ISSUE intended. */
    public SecretKey test38SplitLifecycleHelpers()
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        initializeAes256(generator);
        return generateOnce(generator);
    }

    /**
     * 39. Factory returns an initialized generator; caller completes it -
     * NO ISSUE intended. The factory is not an independent incomplete fixture.
     */
    public SecretKey test39FactoryReturnsGenerator()
            throws GeneralSecurityException {
        KeyGenerator generator = initializedAes256Factory();
        return generator.generateKey();
    }

    /** 40. Generator stored in a field and consumed by a helper - NO ISSUE intended. */
    public SecretKey test40FieldDataflow() throws GeneralSecurityException {
        GeneratorHolder holder = new GeneratorHolder();
        holder.generator = KeyGenerator.getInstance("AES");
        holder.generator.init(256);
        return generateFromHolder(holder);
    }

    /** 41. Generator round-trip through a collection - NO ISSUE intended. */
    public SecretKey test41CollectionDataflow()
            throws GeneralSecurityException {
        List<KeyGenerator> generators = new ArrayList<>();
        KeyGenerator original = KeyGenerator.getInstance("AES");
        generators.add(original);

        KeyGenerator recovered = generators.get(0);
        recovered.init(256);

        return recovered.generateKey();
    }

    /** 42. Both size-selection branches are compliant - NO ISSUE. */
    public SecretKey test42CompliantSizeBranches(boolean larger)
            throws GeneralSecurityException {
        int keySize = larger ? 256 : 128;
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(keySize);
        return generator.generateKey();
    }

    /** 43. One algorithm branch violates policy - EXPECTED ISSUE on that path. */
    public SecretKey test43ConditionalLegacyAlgorithm(boolean legacy)
            throws GeneralSecurityException {
        String algorithm = legacy ? "HmacSHA1" : "HmacSHA256";
        KeyGenerator generator = KeyGenerator.getInstance(algorithm); // CC: ALGORITHM/InvalidValue "HmacSHA1"
        generator.init(256);
        return generator.generateKey();
    }

    /** 44. One size-selection branch is invalid - EXPECTED ISSUE on that path. */
    public SecretKey test44ConditionalInvalidSize(boolean invalidPath)
            throws GeneralSecurityException {
        int keySize = invalidPath ? 64 : 256;
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(keySize); // CC: KEY_MATERIAL/InvalidValue "64"
        return generator.generateKey();
    }

    /**
     * 45. Validate an external size before use - NO ISSUE semantically.
     * Precision fixture: an analyzer lacking guard reasoning may instead
     * report imprecise value extraction or an unproven size constraint.
     */
    public SecretKey test45GuardedExternalSize(int keySize)
            throws GeneralSecurityException {
        if (keySize != 128 && keySize != 192 && keySize != 256) {
            throw new IllegalArgumentException("Unsupported AES key size");
        }

        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(keySize);
        return generator.generateKey();
    }

    /**
     * 46. Early return skips generation - EXPECTED MODEL ISSUE on that path.
     * The non-skipping branch completes the modeled lifecycle.
     */
    public SecretKey test46EarlyReturnBeforeGeneration(boolean skip)
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256); // CC: API_MISUSE/IncompleteOperation "javax.crypto.KeyGenerator"

        if (skip) {
            return null;
        }

        return generator.generateKey();
    }

    /**
     * 47. finally generates exactly once, including on an early-return path -
     * NO ISSUE intended. Discarding the generated key is not constrained.
     */
    public void test47GenerationInFinally(boolean returnEarly)
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);

        try {
            if (returnEarly) {
                return;
            }
            generator.getProvider();
        } finally {
            generator.generateKey();
        }
    }

    /**
     * 48. Fresh generator for each loop iteration - NO ISSUE intended.
     * For a nonpositive count, no generator or lifecycle obligation is created.
     */
    public List<SecretKey> test48FreshGeneratorLoop(int count)
            throws GeneralSecurityException {
        List<SecretKey> keys = new ArrayList<>();

        for (int i = 0; i < count; i++) {
            KeyGenerator generator = KeyGenerator.getInstance("AES");
            generator.init(256);
            keys.add(generator.generateKey());
        }

        return keys;
    }

    /**
     * 49. Reuse one generator inside a loop - PATH-DEPENDENT MODEL ISSUES.
     * Nonpositive count: incomplete; count == 1: NO ISSUE;
     * count greater than one: unexpected repeated generation.
     * Repeated generation is JCA-valid; the pinned rule is single-generation.
     */
    public List<SecretKey> test49ReusedGeneratorLoop(int count)
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256); // CC: API_MISUSE/IncompleteOperation "javax.crypto.KeyGenerator"

        List<SecretKey> keys = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            SecretKey key = generator.generateKey(); // CC: API_MISUSE/UnexpectedCall "KeyGenerator.generateKey"
            keys.add(key);
        }

        return keys;
    }

    /**
     * 50. Overwriting a field abandons the first generator - EXPECTED MODEL ISSUE.
     * The second generator is initialized and completed normally.
     */
    public SecretKey test50OverwrittenGeneratorField()
            throws GeneralSecurityException {
        GeneratorHolder holder = new GeneratorHolder();

        holder.generator = KeyGenerator.getInstance("AES"); // CC: API_MISUSE/IncompleteOperation "javax.crypto.KeyGenerator"
        holder.generator = KeyGenerator.getInstance("AES");
        holder.generator.init(256);

        return holder.generator.generateKey();
    }

    /**
     * 51. Weak fallback if the preferred AES provider is unavailable -
     * VULNERABILITY on the fallback path, NO ISSUE on the AES path.
     * Assume a non-null, nonempty provider name.
     */
    public SecretKey test51WeakProviderFallback(String preferredProvider)
            throws GeneralSecurityException {
        KeyGenerator generator;

        try {
            generator = KeyGenerator.getInstance("AES", preferredProvider);
            generator.init(256);
        } catch (NoSuchAlgorithmException | NoSuchProviderException unavailable) {
            generator = KeyGenerator.getInstance("DES"); // CC: ALGORITHM/InvalidValue "DES"
            generator.init(56);
        }

        return generator.generateKey();
    }

    /**
     * 52. Recursive helper generates only at its base case - NO ISSUE intended.
     * Requires recursive dataflow support; excessive depth can overflow at runtime.
     */
    public SecretKey test52RecursiveCompletion(int depth)
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        return generateAtRecursionBase(generator, depth);
    }

    /** 53. Prepared RNG returned by a factory - NO ISSUE intended. */
    public SecretKey test53RandomFactoryProvenance()
            throws GeneralSecurityException {
        SecureRandom random = freshStrongRandom();

        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256, random);

        return generator.generateKey();
    }

    /**
     * 54. Helper-generated key is encoded by the caller - NO ISSUE intended.
     * Checks generatedKey propagation into SecretKey.crysl's getEncoded().
     */
    public byte[] test54GeneratedKeyPredicatePropagation()
            throws GeneralSecurityException {
        SecretKey key = generateCompliantAesKey();
        return key.getEncoded();
    }

    // =========================================================================
    // HELPERS - NOT ADDITIONAL NUMBERED FIXTURES
    // =========================================================================

    /** Actual primary finding location for fixture 37. */
    private static SecretKey generateWithAliasedWeakSize()
            throws GeneralSecurityException {
        int originalSize = 64;
        int aliasedSize = originalSize;

        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(aliasedSize); // CC: KEY_MATERIAL/InvalidValue "64"

        return generator.generateKey();
    }

    private static void initializeAes256(KeyGenerator generator) {
        generator.init(256);
    }

    private static SecretKey generateOnce(KeyGenerator generator) {
        return generator.generateKey();
    }

    private static KeyGenerator initializedAes256Factory()
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        return generator;
    }

    private static SecretKey generateFromHolder(GeneratorHolder holder) {
        return holder.generator.generateKey();
    }

    private static SecretKey generateAtRecursionBase(
            KeyGenerator generator,
            int depth) {
        if (depth <= 0) {
            return generator.generateKey();
        }

        return generateAtRecursionBase(generator, depth - 1);
    }

    private static SecureRandom freshStrongRandom()
            throws GeneralSecurityException {
        return SecureRandom.getInstanceStrong();
    }

    private static SecretKey generateCompliantAesKey()
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        return generator.generateKey();
    }

    private static final class GeneratorHolder {
        private KeyGenerator generator;
    }

    private static final class UnsupportedParameterSpec
            implements AlgorithmParameterSpec {
        // Deliberately unsupported; avoids involving another parameter-spec rule.
    }
}