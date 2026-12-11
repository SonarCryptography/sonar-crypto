package com.example.crypto;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.DSAGenParameterSpec;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;

/**
 * 66 static-analysis source fixtures for java.security.KeyPairGenerator.
 *
 * These are source fixtures, not a runnable JUnit suite.
 * DO NOT use the intentionally weak or invalid cases in production.
 *
 * Target: Java 17.
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Inspected rules (JCA-BouncyCastle-JCA bundle, the rule set the plugin
 * scans with):
 * - KeyPairGenerator.crysl (target)
 * - RSAKeyGenParameterSpec.crysl, ECGenParameterSpec.crysl and
 *   DSAGenParameterSpec.crysl (parameter provenance)
 * - KeyPair.crysl, PublicKey.crysl and PrivateKey.crysl (consumers of the
 *   generated pair)
 * - Signature.crysl (consumer of the generated keys, fixtures 65 and 66)
 * - SecureRandom.crysl (random sources created in fixtures 10, 19 and 48)
 *
 * KeyPairGenerator rule:
 * - Get is getInstance(algorithm) or getInstance(algorithm, _).
 * - Init is initialize(keysize), initialize(keysize, _), initialize(params)
 *   or initialize(params, _).
 * - Gen is generateKeyPair() or genKeyPair().
 * - ORDER: Get, Init, Gen. Init is mandatory and may happen only once;
 *   Gen may happen only once.
 * - CONSTRAINTS: algorithm must be one of "RSA", "DSA", "DiffieHellman",
 *   "DH", "EC" or one of the BouncyCastle names the bundle adds ("ECDSA",
 *   "ECDH", "ECDHWITHSHA1KDF", "ECDHC", "ECIES", "ElGamal", "McEliece"
 *   variants, "NH", "QTESLA", "Rainbow", "SPHINCS256", "XMSS", "XMSSMT").
 *   The fixtures use only names that have the same verdict in the plain
 *   JavaCryptographicArchitecture rule.
 * - CONSTRAINTS on the int key size:
 *   "RSA" => 4096 or 3072; "DSA" => 3072; "DiffieHellman"/"DH" => 3072;
 *   "EC" (and the bundle's other EC names) => 256.
 * - REQUIRES for the params overloads: "RSA" => preparedRSA[params];
 *   "DSA" => preparedDSA[params]; "DiffieHellman"/"DH" => preparedDH[params];
 *   "EC" => preparedEC[params].
 * - The second argument of every two-argument overload is a wildcard. The
 *   provider and the SecureRandom are not constrained by this rule.
 * - ENSURES: generatedKeypair[keyPair, algorithm].
 *
 * Related rules, as far as these fixtures depend on them:
 * - RSAKeyGenParameterSpec: keysize in {3072, 4096}; publicExponent in
 *   {65537}; ensures preparedRSA[this].
 * - ECGenParameterSpec: stdName must be one of the brainpoolP224r1 to
 *   brainpoolP512r1, secp224r1, secp256r1, secp384r1 or secp521r1 names,
 *   aliases or object identifiers; ensures preparedEC[this].
 * - DSAGenParameterSpec: primePLen in {3072}; subPrimeQLen in {256};
 *   ensures preparedDSA[this].
 * - KeyPair: a pair that was not built with the KeyPair constructor
 *   requires generatedKeypair[this, _]; getPublic() and getPrivate() ensure
 *   generatedPubkey and generatedPrivkey on their results.
 * - PublicKey / PrivateKey: require generatedPubkey[this] /
 *   generatedPrivkey[this].
 * - Signature: initSign(privateKey) requires generatedPrivkey[privateKey].
 *
 * JCA behavior:
 * - generateKeyPair() works without initialize(); the provider then uses
 *   its default parameters. The rule nevertheless demands Init.
 * - A KeyPairGenerator may be re-initialized and may generate any number
 *   of pairs. The rule allows one Init and one Gen per instance.
 * - Algorithm names are case-insensitive at runtime. The analyzer compares
 *   them case-insensitively as well (fixtures 30 and 31).
 * - The JDK also offers "RSASSA-PSS", "Ed25519", "Ed448", "X25519", "X448",
 *   "EdDSA" and "XDH" generators. None of them is in the rule.
 * - The stock DSA generator accepts only DSAParameterSpec, although the
 *   rule is satisfied by a DSAGenParameterSpec (fixture 44).
 * - On the tested OpenJDK 21 the SunEC provider supports only secp256r1,
 *   secp384r1 and secp521r1 of the curves the ECGenParameterSpec rule
 *   allows (fixture 39).
 *
 * Converter distinctions:
 * - Algorithm name outside the list -> ALGORITHM/InvalidValue "name".
 * - Key size outside the list -> KEY_MATERIAL/InvalidValue "size".
 *   This also applies to the keysize of RSAKeyGenParameterSpec.
 * - Curve name outside the list -> GENERAL/InvalidValue "name".
 * - Missing preparedRSA / preparedEC / preparedDSA / preparedDH ->
 *   GENERAL/ImproperGenerated on the initialize call.
 * - Missing generatedKeypair, generatedPubkey or generatedPrivkey ->
 *   KEY_MATERIAL/ImproperGenerated.
 * - A constrained value the analyzer cannot resolve -> GENERAL/Undefined.
 * - Call outside ORDER -> API_MISUSE/UnexpectedCall "KeyPairGenerator.m".
 * - Lifecycle not completed -> API_MISUSE/IncompleteOperation
 *   "java.security.KeyPairGenerator" on the last modeled call.
 *
 * Cascade:
 * - A generator with a constraint or required-predicate finding ensures
 *   nothing. A pair that is used or returned afterwards is reported on the
 *   generateKeyPair() / genKeyPair() line as KEY_MATERIAL/ImproperGenerated.
 *   The same holds for a generation call that is itself out of order.
 * - A pair whose value is discarded is not reported (fixture 13).
 * - Keys taken from a reported pair are reported on the getPublic() /
 *   getPrivate() line, and again where a modeled consumer requires them.
 *
 * Analysis assumptions:
 * - Application-level analysis; JDK implementation bodies are not analyzed.
 * - Each numbered method is an independent fixture entry point.
 * - Every helper is private and used by exactly one fixture, because a
 *   generator created in a shared helper is one analysis object for all
 *   of its callers.
 * - Caller-supplied generators, specifications, providers, random sources
 *   and strings are non-null, but deliberately lack analyzer-proven
 *   provenance. No caller supplies it.
 * - No fixture catches an exception; checked exceptions are declared.
 *
 * ISSUE means at least one expected CC finding in the fixture.
 * NO ISSUE means no expected finding under the inspected rules.
 * RULE GAP and COVERAGE GAP mark NO ISSUE cases that are nevertheless
 * weak, invalid or unproven. Neither label is a general runtime or
 * security guarantee.
 *
 * CC annotations identify the expected findings on their source lines.
 *
 * Validation:
 * - Compiled with javac --release 17. Every fixture was executed on
 *   OpenJDK 21 to confirm the runtime behavior stated in its comment.
 * - Every expected finding, and the absence of findings on all other lines,
 *   was reproduced by running the analysis engine built from the
 *   CryptoAnalysis, Boomerang and SootUp sources pinned by the sonar-crypto
 *   repository on the compiled fixtures.
 * - For that run the inspected rules were transcribed by hand from the
 *   pinned .crysl files and the plugin's error converter was mirrored.
 *   The plugin's own Maven/SonarQube test was NOT run.
 */
public class KeyPairGeneratorTests {

    private static final int STRONG_RSA_BITS = 1024 * 3;

    private KeyPairGenerator strongFieldGenerator;

    private KeyPairGenerator weakFieldGenerator;

    // =========================================================================
    // SECTION 1: BASE CASES - 01-10
    // =========================================================================

    /** 01. RSA with a 3072-bit key size - NO ISSUE. */
    public KeyPair test01Rsa3072() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);

        return generator.generateKeyPair();
    }

    /** 02. RSA with a 4096-bit key size - NO ISSUE. */
    public KeyPair test02Rsa4096() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(4096);

        return generator.generateKeyPair();
    }

    /** 03. EC with a 256-bit key size - NO ISSUE. */
    public KeyPair test03Ec256() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);

        return generator.generateKeyPair();
    }

    /** 04. DSA with a 3072-bit key size - NO ISSUE. */
    public KeyPair test04Dsa3072() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("DSA");
        generator.initialize(3072);

        return generator.generateKeyPair();
    }

    /** 05. Diffie-Hellman under the short name "DH", 3072 bits - NO ISSUE. */
    public KeyPair test05Dh3072() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("DH");
        generator.initialize(3072);

        return generator.generateKeyPair();
    }

    /**
     * 06. Long name "DiffieHellman" and genKeyPair() - NO ISSUE.
     * genKeyPair() is the second modeled Gen event.
     */
    public KeyPair test06DiffieHellmanGenKeyPair() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("DiffieHellman");
        generator.initialize(3072);

        return generator.genKeyPair();
    }

    /**
     * 07. RSA initialized with a rule-conforming RSAKeyGenParameterSpec - NO ISSUE.
     * 3072 bits and exponent 65537 satisfy the specification rule, which
     * ensures the preparedRSA predicate the generator requires.
     */
    public KeyPair test07RsaParameterSpecification() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        RSAKeyGenParameterSpec specification = new RSAKeyGenParameterSpec(3072, BigInteger.valueOf(65537));
        generator.initialize(specification);

        return generator.generateKeyPair();
    }

    /**
     * 08. EC initialized with the named curve secp256r1 - NO ISSUE.
     * The ECGenParameterSpec rule ensures preparedEC.
     */
    public KeyPair test08EcNamedCurve() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        ECGenParameterSpec specification = new ECGenParameterSpec("secp256r1");
        generator.initialize(specification);

        return generator.generateKeyPair();
    }

    /**
     * 09. Both provider overloads of getInstance - NO ISSUE.
     * The provider argument is a wildcard in the rule; a provider name and a
     * caller-supplied Provider object are treated alike.
     */
    public KeyPair[] test09ProviderOverloads(Provider provider) throws GeneralSecurityException {
        KeyPairGenerator named = KeyPairGenerator.getInstance("RSA", "SunRsaSign");
        named.initialize(3072);
        KeyPairGenerator explicit = KeyPairGenerator.getInstance("EC", provider);
        explicit.initialize(256);

        return new KeyPair[] {named.generateKeyPair(), explicit.generateKeyPair()};
    }

    /**
     * 10. Key size together with a fresh SecureRandom - NO ISSUE.
     * initialize(keysize, random) binds the key size exactly like
     * initialize(keysize).
     */
    public KeyPair test10KeySizeWithSecureRandom() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256, new SecureRandom());

        return generator.generateKeyPair();
    }

    // =========================================================================
    // SECTION 2: KEY SIZES - 11-26
    //
    // A disallowed size is reported on the initialize call. The pair is then
    // reported on the generation call whenever its value is used.
    // =========================================================================

    /**
     * 11. RSA with 2048 bits - ISSUE.
     * The rule allows only 3072 and 4096 bits for RSA.
     */
    public KeyPair test11Rsa2048() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048); // CC: KEY_MATERIAL/InvalidValue "2048"

        return generator.generateKeyPair(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 12. RSA with 1024 bits, generated with genKeyPair() - ISSUE.
     * Both Gen events ensure the same predicate and cascade alike.
     */
    public KeyPair test12Rsa1024GenKeyPair() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(1024); // CC: KEY_MATERIAL/InvalidValue "1024"

        return generator.genKeyPair(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 13. RSA with 512 bits, generated pair discarded - ISSUE.
     * Only the key size is reported. The discarded return value never
     * becomes an analyzed KeyPair, so there is no cascade.
     */
    public void test13WeakSizeResultDiscarded() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(512); // CC: KEY_MATERIAL/InvalidValue "512"

        generator.generateKeyPair();
    }

    /**
     * 14. Zero key size - ISSUE.
     * At runtime the RSA generator rejects the value in initialize with
     * InvalidParameterException.
     */
    public KeyPair test14ZeroKeySize() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(0); // CC: KEY_MATERIAL/InvalidValue "0"

        return generator.generateKeyPair(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 15. Negative key size - ISSUE.
     * At runtime the RSA generator rejects the value in initialize with
     * InvalidParameterException.
     */
    public KeyPair test15NegativeKeySize() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(-1); // CC: KEY_MATERIAL/InvalidValue "-1"

        return generator.generateKeyPair(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 16. EC with a 384-bit key size - ISSUE.
     * The rule allows only 256 for the int overloads with "EC", although
     * the same curve passes as a named curve in fixture 37.
     */
    public KeyPair test16Ec384() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(384); // CC: KEY_MATERIAL/InvalidValue "384"

        return generator.generateKeyPair(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /** 17. DSA with 2048 bits - ISSUE. */
    public KeyPair test17Dsa2048() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("DSA");
        generator.initialize(2048); // CC: KEY_MATERIAL/InvalidValue "2048"

        return generator.generateKeyPair(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 18. "DiffieHellman" with 2048 bits - ISSUE.
     * The long name is bound by the same key-size implication as "DH".
     */
    public KeyPair test18DiffieHellman2048() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("DiffieHellman");
        generator.initialize(2048); // CC: KEY_MATERIAL/InvalidValue "2048"

        return generator.generateKeyPair(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 19. Weak key size passed together with a SecureRandom - ISSUE.
     * A sound random source does not excuse the key size.
     */
    public KeyPair test19WeakSizeWithSecureRandom() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048, new SecureRandom()); // CC: KEY_MATERIAL/InvalidValue "2048"

        return generator.generateKeyPair(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 20. Two branches, both with an allowed size - NO ISSUE.
     * Exactly one Init event happens on every path.
     */
    public KeyPair test20ConditionalAllowedSizes(boolean larger) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");

        if (larger) {
            generator.initialize(4096);
        } else {
            generator.initialize(3072);
        }

        return generator.generateKeyPair();
    }

    /**
     * 21. Conditional key size with one disallowed alternative - ISSUE.
     * Both constants reach the call; only 1024 is reported.
     */
    public KeyPair test21ConditionalWeakSize(boolean strong) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        int bits = strong ? 3072 : 1024;
        generator.initialize(bits); // CC: KEY_MATERIAL/InvalidValue "1024"

        return generator.generateKeyPair(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 22. Caller-supplied key size - ISSUE.
     * The value cannot be resolved to a constant, so the constraint is
     * reported as not evaluable instead of as an invalid value.
     */
    public KeyPair test22CallerSuppliedKeySize(int bits) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(bits); // CC: GENERAL/Undefined

        return generator.generateKeyPair(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 23. Key size from a compile-time constant expression - NO ISSUE.
     * javac folds the static final 1024 * 3 into the constant 3072.
     */
    public KeyPair test23CompileTimeConstantSize() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(STRONG_RSA_BITS);

        return generator.generateKeyPair();
    }

    /**
     * 24. Key size parsed from a constant string - NO ISSUE.
     * The analyzer evaluates Integer.parseInt on a string constant.
     */
    public KeyPair test24ParsedKeySize() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(Integer.parseInt("3072"));

        return generator.generateKeyPair();
    }

    /**
     * 25. Allowed key size returned by a private helper - NO ISSUE.
     * The constant is resolved through the call.
     */
    public KeyPair test25KeySizeFromHelper() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(allowedRsaBits());

        return generator.generateKeyPair();
    }

    private int allowedRsaBits() {
        return 3072;
    }

    /**
     * 26. Disallowed key size returned by a private helper - ISSUE.
     * The resolved constant is reported at the initialize call, not in the
     * helper.
     */
    public KeyPair test26WeakKeySizeFromHelper() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(legacyRsaBits()); // CC: KEY_MATERIAL/InvalidValue "1024"

        return generator.generateKeyPair(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    private int legacyRsaBits() {
        return 1024;
    }

    // =========================================================================
    // SECTION 3: ALGORITHM NAMES - 27-33
    // =========================================================================

    /**
     * 27. "RSASSA-PSS" generator - ISSUE.
     * The JDK supports the name, the rule does not list it. The key-size
     * implications apply to "RSA" only, so 3072 itself is not examined.
     */
    public KeyPair test27RsaSsaPssAlgorithm() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSASSA-PSS"); // CC: ALGORITHM/InvalidValue "RSASSA-PSS"
        generator.initialize(3072);

        return generator.generateKeyPair(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 28. "Ed25519" used the idiomatic way, without initialize - ISSUE.
     * The name is not in the rule, and the missing Init event makes the
     * generation call unexpected as well.
     */
    public KeyPair test28Ed25519WithoutInitialize() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("Ed25519"); // CC: ALGORITHM/InvalidValue "Ed25519"

        return generator.generateKeyPair(); // CC: API_MISUSE/UnexpectedCall "KeyPairGenerator.generateKeyPair", KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 29. "X25519" with its 255-bit size - ISSUE.
     * Only the name is reported; no key-size implication covers it.
     */
    public KeyPair test29X25519Algorithm() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("X25519"); // CC: ALGORITHM/InvalidValue "X25519"
        generator.initialize(255);

        return generator.generateKeyPair(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 30. Lower-case algorithm name with an allowed size - NO ISSUE.
     * The JCA and the analyzer both match the name case-insensitively.
     */
    public KeyPair test30LowerCaseAlgorithmName() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("rsa");
        generator.initialize(3072);

        return generator.generateKeyPair();
    }

    /**
     * 31. Lower-case algorithm name with a disallowed size - ISSUE.
     * The case-insensitive match also triggers the key-size implication.
     */
    public KeyPair test31LowerCaseNameWeakSize() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("dsa");
        generator.initialize(2048); // CC: KEY_MATERIAL/InvalidValue "2048"

        return generator.generateKeyPair(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 32. Caller-supplied algorithm name - ISSUE.
     * The name cannot be resolved, so the algorithm constraint is reported
     * as not evaluable. The key-size implications are not applied.
     */
    public KeyPair test32CallerSuppliedAlgorithm(String algorithm) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(algorithm); // CC: GENERAL/Undefined
        generator.initialize(3072);

        return generator.generateKeyPair(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 33. Conditional choice between two allowed names, weak size - NO ISSUE.
     * COVERAGE GAP. With two possible names neither "RSA" => ... nor
     * "DSA" => ... is applied, so 1024 bits go unreported for both.
     */
    public KeyPair test33ConditionalAlgorithmHidesWeakSize(boolean rsa) throws GeneralSecurityException {
        String algorithm = rsa ? "RSA" : "DSA";
        KeyPairGenerator generator = KeyPairGenerator.getInstance(algorithm);
        generator.initialize(1024);

        return generator.generateKeyPair();
    }

    // =========================================================================
    // SECTION 4: PARAMETER SPECIFICATIONS - 34-45
    //
    // A specification finding is reported on the constructor. The generator
    // then lacks its prepared predicate on the initialize call, and the pair
    // is reported on the generation call.
    // =========================================================================

    /**
     * 34. RSA specification with the RSAKeyGenParameterSpec.F4 constant - ISSUE.
     * F4 equals 65537, but the analyzer does not resolve the static JDK
     * field. The exponent constraint is therefore not evaluable and the
     * specification does not ensure preparedRSA.
     */
    public KeyPair test34RsaSpecificationWithF4Constant() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        RSAKeyGenParameterSpec specification = new RSAKeyGenParameterSpec(3072, RSAKeyGenParameterSpec.F4); // CC: GENERAL/Undefined
        generator.initialize(specification); // CC: GENERAL/ImproperGenerated

        return generator.generateKeyPair(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 35. RSA specification with the exponent parsed from a string - NO ISSUE.
     * The analyzer evaluates new BigInteger("65537") like
     * BigInteger.valueOf(65537) in fixture 07.
     */
    public KeyPair test35RsaSpecificationWithParsedExponent() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        RSAKeyGenParameterSpec specification = new RSAKeyGenParameterSpec(3072, new BigInteger("65537"));
        generator.initialize(specification);

        return generator.generateKeyPair();
    }

    /**
     * 36. RSA specification with 2048 bits - ISSUE.
     * The size is reported on the specification, not on the generator.
     */
    public KeyPair test36RsaSpecificationWith2048Bits() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        RSAKeyGenParameterSpec specification = new RSAKeyGenParameterSpec(2048, BigInteger.valueOf(65537)); // CC: KEY_MATERIAL/InvalidValue "2048"
        generator.initialize(specification); // CC: GENERAL/ImproperGenerated

        return generator.generateKeyPair(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 37. Named curve secp384r1 with a caller-supplied SecureRandom - NO ISSUE.
     * initialize(params, random) requires preparedEC only; the random
     * argument is a wildcard.
     */
    public KeyPair test37EcNamedCurveWithSecureRandom(SecureRandom random) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        ECGenParameterSpec specification = new ECGenParameterSpec("secp384r1");
        generator.initialize(specification, random);

        return generator.generateKeyPair();
    }

    /**
     * 38. Curve selected by alias and by object identifier - NO ISSUE.
     * "NIST P-384" and "1.2.840.10045.3.1.7" (secp256r1) are both listed
     * by the ECGenParameterSpec rule and accepted by SunEC.
     */
    public KeyPair[] test38EcCurveAliasAndObjectIdentifier() throws GeneralSecurityException {
        KeyPairGenerator byAlias = KeyPairGenerator.getInstance("EC");
        byAlias.initialize(new ECGenParameterSpec("NIST P-384"));
        KeyPairGenerator byIdentifier = KeyPairGenerator.getInstance("EC");
        byIdentifier.initialize(new ECGenParameterSpec("1.2.840.10045.3.1.7"));

        return new KeyPair[] {byAlias.generateKeyPair(), byIdentifier.generateKeyPair()};
    }

    /**
     * 39. Rule-listed curve that the stock provider no longer supports - NO ISSUE.
     * RULE GAP. brainpoolP256r1 satisfies the rule, but SunEC on the tested
     * OpenJDK 21 rejects it in initialize with
     * InvalidAlgorithmParameterException.
     */
    public KeyPair test39EcRuleListedUnsupportedCurve() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        ECGenParameterSpec specification = new ECGenParameterSpec("brainpoolP256r1");
        generator.initialize(specification);

        return generator.generateKeyPair();
    }

    /**
     * 40. Named curve secp256k1 - ISSUE.
     * The curve is not listed by the ECGenParameterSpec rule. SunEC on the
     * tested OpenJDK 21 rejects it in initialize as well.
     */
    public KeyPair test40EcUnlistedCurve() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        ECGenParameterSpec specification = new ECGenParameterSpec("secp256k1"); // CC: GENERAL/InvalidValue "secp256k1"
        generator.initialize(specification); // CC: GENERAL/ImproperGenerated

        return generator.generateKeyPair(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 41. Caller-supplied RSA specification - ISSUE.
     * Nothing proves preparedRSA for the external object.
     */
    public KeyPair test41ExternalRsaSpecification(RSAKeyGenParameterSpec specification)
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(specification); // CC: GENERAL/ImproperGenerated

        return generator.generateKeyPair(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 42. Caller-supplied Diffie-Hellman parameters - ISSUE.
     * Nothing proves preparedDH for the external object.
     */
    public KeyPair test42ExternalDhSpecification(AlgorithmParameterSpec specification)
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("DH");
        generator.initialize(specification); // CC: GENERAL/ImproperGenerated

        return generator.generateKeyPair(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 43. RSA generator initialized with an EC specification - ISSUE.
     * The specification is valid and ensures preparedEC, but "RSA" requires
     * preparedRSA. At runtime initialize throws
     * InvalidAlgorithmParameterException.
     */
    public KeyPair test43MismatchedSpecificationType() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        ECGenParameterSpec specification = new ECGenParameterSpec("secp256r1");
        generator.initialize(specification); // CC: GENERAL/ImproperGenerated

        return generator.generateKeyPair(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 44. DSA generator with a rule-conforming DSAGenParameterSpec - NO ISSUE.
     * RULE GAP. The specification ensures preparedDSA, but the stock DSA
     * generator accepts only DSAParameterSpec and throws
     * InvalidAlgorithmParameterException in initialize.
     */
    public KeyPair test44DsaGenerationSpecification() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("DSA");
        DSAGenParameterSpec specification = new DSAGenParameterSpec(3072, 256);
        generator.initialize(specification);

        return generator.generateKeyPair();
    }

    /**
     * 45. Null parameter specification - ISSUE.
     * A null reference carries no preparedEC predicate. At runtime
     * initialize throws InvalidAlgorithmParameterException.
     */
    public KeyPair test45NullSpecification() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize((AlgorithmParameterSpec) null); // CC: GENERAL/ImproperGenerated

        return generator.generateKeyPair(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    // =========================================================================
    // SECTION 5: RANDOMNESS ARGUMENT - 46-48
    //
    // The SecureRandom argument is a wildcard in the KeyPairGenerator rule.
    // =========================================================================

    /**
     * 46. Caller-supplied SecureRandom - NO ISSUE.
     * RULE GAP. The generator rule does not require randomized[random], so
     * the unproven random source is accepted.
     */
    public KeyPair test46CallerSuppliedSecureRandom(SecureRandom random) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256, random);

        return generator.generateKeyPair();
    }

    /**
     * 47. Null SecureRandom - NO ISSUE.
     * RULE GAP. The provider silently falls back to its default source.
     */
    public KeyPair test47NullSecureRandom() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256, (SecureRandom) null);

        return generator.generateKeyPair();
    }

    /**
     * 48. SecureRandom seeded with a constant - ISSUE.
     * The finding belongs to the SecureRandom rule and sits on setSeed.
     * The generator and its pair are not reported, because the generator
     * rule does not look at the random source.
     */
    public KeyPair test48ConstantSeededSecureRandom() throws GeneralSecurityException {
        SecureRandom random = new SecureRandom();
        random.setSeed(12345L); // CC: KEY_MATERIAL/ImproperGenerated
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256, random);

        return generator.generateKeyPair();
    }

    // =========================================================================
    // SECTION 6: CALL ORDER - 49-56
    // =========================================================================

    /**
     * 49. generateKeyPair without initialize - ISSUE.
     * Valid at runtime with provider defaults, but Init is mandatory in the
     * rule. The out-of-order call ensures nothing for the returned pair.
     */
    public KeyPair test49GenerateWithoutInitialize() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");

        return generator.generateKeyPair(); // CC: API_MISUSE/UnexpectedCall "KeyPairGenerator.generateKeyPair", KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 50. initialize called twice - ISSUE.
     * Valid at runtime; the rule allows a single Init event. The generator
     * stays in the error state, so the pair is reported too.
     */
    public KeyPair test50InitializeTwice() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        generator.initialize(256); // CC: API_MISUSE/UnexpectedCall "KeyPairGenerator.initialize"

        return generator.generateKeyPair(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 51. Two pairs from one generator - ISSUE.
     * Valid at runtime; the rule allows a single Gen event. The first pair
     * is properly generated, the second one is not.
     */
    public KeyPair[] test51GenerateTwice() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        KeyPair first = generator.generateKeyPair();
        KeyPair second = generator.generateKeyPair(); // CC: API_MISUSE/UnexpectedCall "KeyPairGenerator.generateKeyPair", KEY_MATERIAL/ImproperGenerated

        return new KeyPair[] {first, second};
    }

    /**
     * 52. Generator never initialized and never used for generation - ISSUE.
     * getAlgorithm() is not a modeled event, so getInstance stays the last
     * modeled call.
     */
    public String test52NeverInitialized() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC"); // CC: API_MISUSE/IncompleteOperation "java.security.KeyPairGenerator"

        return generator.getAlgorithm();
    }

    /** 53. Generator initialized but never used for generation - ISSUE. */
    public void test53NeverGenerated() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256); // CC: API_MISUSE/IncompleteOperation "java.security.KeyPairGenerator"
    }

    /**
     * 54. Initialized generator handed to an unknown caller - ISSUE.
     * No analyzed code generates a pair with the returned object.
     */
    public KeyPairGenerator test54ReturnedBeforeGeneration() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256); // CC: API_MISUSE/IncompleteOperation "java.security.KeyPairGenerator"

        return generator;
    }

    /**
     * 55. initialize skipped on one path - ISSUE.
     * The generation call is unexpected on the path without Init.
     */
    public KeyPair test55ConditionalInitialization(boolean configure) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");

        if (configure) {
            generator.initialize(256);
        }

        return generator.generateKeyPair(); // CC: API_MISUSE/UnexpectedCall "KeyPairGenerator.generateKeyPair", KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 56. One generator reused inside a loop - ISSUE.
     * Valid at runtime. The second iteration repeats Gen, and the path that
     * skips the loop leaves the lifecycle incomplete after initialize.
     * The pairs are not reported, because the same call is in order on the
     * first iteration.
     */
    public KeyPair[] test56GeneratorReusedInLoop(int count) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256); // CC: API_MISUSE/IncompleteOperation "java.security.KeyPairGenerator"
        KeyPair[] pairs = new KeyPair[count];

        for (int index = 0; index < count; index++) {
            pairs[index] = generator.generateKeyPair(); // CC: API_MISUSE/UnexpectedCall "KeyPairGenerator.generateKeyPair"
        }

        return pairs;
    }

    // =========================================================================
    // SECTION 7: DATAFLOW - 57-62
    // =========================================================================

    /**
     * 57. Unmodeled calls between the events and a local alias - NO ISSUE.
     * getAlgorithm() and getProvider() do not change the modeled state, and
     * the alias refers to the same analysis object.
     */
    public KeyPair test57UnmodeledCallsAndAlias() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        KeyPairGenerator alias = generator;
        alias.initialize(256);
        generator.getAlgorithm();
        generator.getProvider();

        return generator.generateKeyPair();
    }

    /**
     * 58. Generator created by a private factory helper - NO ISSUE.
     * The object is tracked from the helper into this fixture.
     */
    public KeyPair test58GeneratorFromFactoryHelper() throws GeneralSecurityException {
        KeyPairGenerator generator = newEcGenerator();
        generator.initialize(256);

        return generator.generateKeyPair();
    }

    private KeyPairGenerator newEcGenerator() throws GeneralSecurityException {
        return KeyPairGenerator.getInstance("EC");
    }

    /**
     * 59. Weak initialization hidden in a private helper - ISSUE.
     * The key size is reported inside the helper; the pair is reported here.
     */
    public KeyPair test59WeakInitializationInHelper() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        configureLegacyStrength(generator);

        return generator.generateKeyPair(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    private void configureLegacyStrength(KeyPairGenerator generator) {
        generator.initialize(1024); // CC: KEY_MATERIAL/InvalidValue "1024"
    }

    /**
     * 60. Caller-supplied generator - NO ISSUE.
     * COVERAGE GAP. Without a getInstance call in analyzed code there is no
     * analysis object, so neither the 1024 bits nor the pair are reported.
     */
    public KeyPair test60CallerSuppliedGenerator(KeyPairGenerator generator) {
        generator.initialize(1024);

        return generator.generateKeyPair();
    }

    /**
     * 61. Generator kept in an instance field - NO ISSUE.
     * The lifecycle is tracked through the field within the method.
     */
    public KeyPair test61GeneratorInField() throws GeneralSecurityException {
        strongFieldGenerator = KeyPairGenerator.getInstance("EC");
        strongFieldGenerator.initialize(256);

        return strongFieldGenerator.generateKeyPair();
    }

    /**
     * 62. Weakly initialized generator kept in an instance field - ISSUE.
     * Field storage does not hide the key size or the cascade.
     */
    public KeyPair test62WeakGeneratorInField() throws GeneralSecurityException {
        weakFieldGenerator = KeyPairGenerator.getInstance("RSA");
        weakFieldGenerator.initialize(2048); // CC: KEY_MATERIAL/InvalidValue "2048"

        return weakFieldGenerator.generateKeyPair(); // CC: KEY_MATERIAL/ImproperGenerated
    }

    // =========================================================================
    // SECTION 8: GENERATED KEY PAIRS AND THEIR CONSUMERS - 63-66
    // =========================================================================

    /**
     * 63. Keys and encodings taken from a properly generated pair - NO ISSUE.
     * generatedKeypair, generatedPubkey and generatedPrivkey are all
     * ensured along the chain.
     */
    public byte[][] test63ValidPairAccessors() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        KeyPair pair = generator.generateKeyPair();
        PublicKey publicKey = pair.getPublic();
        PrivateKey privateKey = pair.getPrivate();

        return new byte[][] {publicKey.getEncoded(), privateKey.getEncoded()};
    }

    /**
     * 64. Keys taken from a weak pair - ISSUE.
     * The flaw propagates from the key size to the pair and from the pair
     * to both keys.
     */
    public byte[][] test64WeakPairAccessors() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("DSA");
        generator.initialize(2048); // CC: KEY_MATERIAL/InvalidValue "2048"
        KeyPair pair = generator.generateKeyPair(); // CC: KEY_MATERIAL/ImproperGenerated
        PublicKey publicKey = pair.getPublic(); // CC: KEY_MATERIAL/ImproperGenerated
        PrivateKey privateKey = pair.getPrivate(); // CC: KEY_MATERIAL/ImproperGenerated

        return new byte[][] {publicKey.getEncoded(), privateKey.getEncoded()};
    }

    /**
     * 65. Signing with a properly generated EC key - NO ISSUE.
     * The private key carries generatedPrivkey, which Signature.initSign
     * requires.
     */
    public byte[] test65SignatureWithGeneratedKey(byte[] message) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        KeyPair pair = generator.generateKeyPair();
        PrivateKey privateKey = pair.getPrivate();
        Signature signature = Signature.getInstance("SHA256withECDSA");
        signature.initSign(privateKey);
        signature.update(message);

        return signature.sign();
    }

    /**
     * 66. Signing with a key from a weak RSA pair - ISSUE.
     * The flaw reaches the modeled consumer: initSign lacks
     * generatedPrivkey for its key argument.
     */
    public byte[] test66SignatureWithWeakKey(byte[] message) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048); // CC: KEY_MATERIAL/InvalidValue "2048"
        KeyPair pair = generator.generateKeyPair(); // CC: KEY_MATERIAL/ImproperGenerated
        PrivateKey privateKey = pair.getPrivate(); // CC: KEY_MATERIAL/ImproperGenerated
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(privateKey); // CC: KEY_MATERIAL/ImproperGenerated
        signature.update(message);

        return signature.sign();
    }
}