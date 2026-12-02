package com.example.crypto;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.spec.KeySpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAKeyGenParameterSpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;

/**
 * 50 static-analysis fixtures for java.security.KeyFactory.
 *
 * These are scanner fixtures, not a runnable JUnit suite. Several calls
 * intentionally fail at runtime. KeyFactory reconstructs or converts keys;
 * it does not generate fresh random key material.
 *
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Pinned KeyFactory model:
 * - Get: getInstance(algorithm) or getInstance(algorithm, _).
 * - ORDER: Get, (GenPriv | GenPubl)*.
 * - Algorithms: RSA, DiffieHellman, DH, DSA, EC.
 * - generatePrivate/generatePublic require speccedKey[keySpec, _].
 * - Successful modeled imports ensure generatedPrivkey/generatedPubkey.
 * - getKeySpec, translateKey, getAlgorithm, and getProvider are unmodeled.
 * - No constraints on provider, modulus size, exponent, encoded format,
 *   or compatibility between the factory algorithm and specification.
 *
 * The inspected X509EncodedKeySpec rule:
 * - Models only X509EncodedKeySpec(byte[]).
 * - Requires preparedKeyMaterial[encodedKey].
 * - Ensures speccedKey[this, _].
 * - Does not model the constructor accepting an additional algorithm name.
 *
 * The corresponding pinned PKCS8EncodedKeySpec.crysl and
 * RSAPublicKeySpec.crysl paths were not found. Their constructor-related
 * expectations below assume no additional producer rule is loaded.
 * Valid JCA usage can therefore receive a missing-predicate finding.
 * Such findings are labeled as provenance/rule-coverage gaps, not proof
 * that the reconstructed key is insecure.
 *
 * Helpers use approved RSA generation parameters (4096 bits, F4) and
 * approved EC generation size (256 bits), then export public-key material
 * through the modeled KeyPair/PublicKey provenance chain.
 *
 * CC labels are inferred source-level expectations using the previous
 * fixtures' notation, not verified scanner messages:
 * - ALGORITHM/InvalidValue: excluded algorithm literal.
 * - API/RequiredPredicate: missing speccedKey.
 * - KEY_MATERIAL/RequiredPredicate: missing preparedKeyMaterial.
 *
 * Assumptions: application-level analysis with the pinned JCA rules,
 * without additional provider-body summaries or predicate producers.
 * Helpers, constants, fields, arrays, aliases, and branch guards require
 * adequate analyzer precision. Conditional CC labels apply only to the
 * stated path. Missing producer inputs may cause downstream cascades.
 * Throwing calls, null arguments, and unmodeled constructors can produce
 * analyzer-dependent diagnostics; no exact diagnostic count is promised.
 *
 * "NO ISSUE" means no relevant pinned-rule finding is expected, not a
 * current deployment recommendation or a guarantee for every provider.
 *
 * Requires JDK 17+. Fresh 4096-bit RSA generation can be expensive.
 * Compilation, execution, and scanner validation were not performed.
 */
public class KeyFactoryTests {

    // =========================================================================
    // SECTION 1: BASE CASES
    // =========================================================================

    /** 01. RSA factory without any import - NO ISSUE; zero imports are allowed. */
    public KeyFactory test01RsaFactoryOnly()
            throws GeneralSecurityException {
        return KeyFactory.getInstance("RSA");
    }

    /** 02. DSA is allowed by the pinned factory rule - NO ISSUE. */
    public KeyFactory test02DsaFactoryOnly()
            throws GeneralSecurityException {
        return KeyFactory.getInstance("DSA");
    }

    /** 03. EC is allowed by the pinned factory rule - NO ISSUE. */
    public KeyFactory test03EcFactoryOnly()
            throws GeneralSecurityException {
        return KeyFactory.getInstance("EC");
    }

    /** 04. Full DiffieHellman algorithm name - NO ISSUE. */
    public KeyFactory test04DiffieHellmanFactoryOnly()
            throws GeneralSecurityException {
        return KeyFactory.getInstance("DiffieHellman");
    }

    /** 05. The explicitly allowed DH alias - NO ISSUE. */
    public KeyFactory test05DhAliasFactoryOnly()
            throws GeneralSecurityException {
        return KeyFactory.getInstance("DH");
    }

    /** 06. Select an available RSA provider by its registered name - NO ISSUE. */
    public KeyFactory test06ProviderNameOverload()
            throws GeneralSecurityException {
        Provider provider = KeyFactory.getInstance("RSA").getProvider();
        return KeyFactory.getInstance("RSA", provider.getName());
    }

    /** 07. Select an available RSA Provider object - NO ISSUE. */
    public KeyFactory test07ProviderObjectOverload()
            throws GeneralSecurityException {
        Provider provider = KeyFactory.getInstance("RSA").getProvider();
        return KeyFactory.getInstance("RSA", provider);
    }

    /** 08. Import a public specification with modeled provenance - NO ISSUE. */
    public PublicKey test08ApprovedRsaPublicImport()
            throws GeneralSecurityException {
        X509EncodedKeySpec specification = preparedRsaPublicSpecification();
        KeyFactory factory = KeyFactory.getInstance("RSA");

        return factory.generatePublic(specification);
    }

    /**
     * 09. Reuse one factory and specification for repeated imports - NO ISSUE.
     * Each generatePublic call is permitted by the repetition in ORDER.
     */
    public PublicKey[] test09RepeatedPublicImports()
            throws GeneralSecurityException {
        X509EncodedKeySpec specification = preparedRsaPublicSpecification();
        KeyFactory factory = KeyFactory.getInstance("RSA");

        PublicKey first = factory.generatePublic(specification);
        PublicKey second = factory.generatePublic(specification);

        return new PublicKey[] { first, second };
    }

    /** 10. Widen an approved specification to KeySpec - NO ISSUE. */
    public PublicKey test10KeySpecInterfaceAlias()
            throws GeneralSecurityException {
        X509EncodedKeySpec concrete = preparedRsaPublicSpecification();
        KeySpec alias = concrete;
        KeyFactory factory = KeyFactory.getInstance("RSA");

        return factory.generatePublic(alias);
    }

    /** 11. Import through an alias of the same factory - NO ISSUE. */
    public PublicKey test11FactoryAlias()
            throws GeneralSecurityException {
        KeyFactory original = KeyFactory.getInstance("RSA");
        KeyFactory alias = original;
        X509EncodedKeySpec specification = preparedRsaPublicSpecification();

        return alias.generatePublic(specification);
    }

    /** 12. Factory metadata getters are unmodeled - NO ISSUE. */
    public String test12FactoryMetadata()
            throws GeneralSecurityException {
        KeyFactory factory = KeyFactory.getInstance("RSA");
        Provider provider = factory.getProvider();

        return factory.getAlgorithm() + ":" + provider.getName();
    }

    /**
     * 13. Extract numeric public-key parameters - NO ISSUE for extraction.
     * getKeySpec does not establish speccedKey in the inspected factory rule.
     * This case does not subsequently consume the extracted specification.
     */
    public RSAPublicKeySpec test13ExtractPublicParameters()
            throws GeneralSecurityException {
        PublicKey source = approvedRsaKeyPair().getPublic();
        KeyFactory factory = KeyFactory.getInstance("RSA");

        return factory.getKeySpec(source, RSAPublicKeySpec.class);
    }

    /**
     * 14. Translate a compatible key - NO ISSUE for this factory operation.
     * translateKey is unmodeled. No output predicate is asserted here.
     */
    public Key test14TranslateCompatiblePublicKey()
            throws GeneralSecurityException {
        PublicKey source = approvedRsaKeyPair().getPublic();
        KeyFactory factory = KeyFactory.getInstance("RSA");

        return factory.translateKey(source);
    }

    /**
     * 15. Extract a PKCS#8 private specification - NO ISSUE for extraction.
     * Returning it is not a modeled generatePrivate event.
     */
    public PKCS8EncodedKeySpec test15ExtractPrivateSpecification()
            throws GeneralSecurityException {
        PrivateKey source = approvedRsaKeyPair().getPrivate();
        KeyFactory factory = KeyFactory.getInstance("RSA");

        return factory.getKeySpec(source, PKCS8EncodedKeySpec.class);
    }

    // =========================================================================
    // SECTION 2: EDGE CASES, API MISUSE, AND RULE-COVERAGE GAPS
    // =========================================================================

    /**
     * 16. AES is not an allowed KeyFactory algorithm.
     * Standard providers reject this asymmetric-factory request.
     */
    public KeyFactory test16SymmetricAlgorithmUsedForKeyFactory()
            throws GeneralSecurityException {
        return KeyFactory.getInstance("AES"); // CC: ALGORITHM/InvalidValue "AES"
    }

    /**
     * 17. A Cipher transformation is not a KeyFactory algorithm name.
     * This is not an assertion about that transformation's padding security.
     */
    public KeyFactory test17CipherTransformationUsedForKeyFactory()
            throws GeneralSecurityException {
        return KeyFactory.getInstance("RSA/ECB/PKCS1Padding"); // CC: ALGORITHM/InvalidValue "RSA/ECB/PKCS1Padding"
    }

    /**
     * 18. Ed25519 is supported by standard OpenJDK 17 providers but excluded
     * by this historical rule. POLICY FINDING, not a weak-algorithm claim.
     */
    public KeyFactory test18Ed25519ExcludedByPinnedPolicy()
            throws GeneralSecurityException {
        return KeyFactory.getInstance("Ed25519"); // CC: ALGORITHM/InvalidValue "Ed25519"
    }

    /**
     * 19. X25519 is likewise outside the pinned allowlist.
     * POLICY FINDING, not a claim that X25519 is intrinsically insecure.
     */
    public KeyFactory test19X25519ExcludedByPinnedPolicy()
            throws GeneralSecurityException {
        return KeyFactory.getInstance("X25519"); // CC: ALGORITHM/InvalidValue "X25519"
    }

    /** 20. Empty algorithm name: runtime-invalid and outside the allowlist. */
    /* Test does not work since the Parser expects a non-empty string.
    /* If parser should also accept empty strings, than the test can be uncommented.
    /* Otherwise it can be removed.
     */
    /*
    public KeyFactory test20EmptyAlgorithmName()

            throws GeneralSecurityException {
        return KeyFactory.getInstance(""); // : ALGORITHM/InvalidValue ""
    }
    */

    /** 21. Unknown algorithm name: outside the allowlist regardless of providers. */
    public KeyFactory test21UnknownAlgorithmName()
            throws GeneralSecurityException {
        return KeyFactory.getInstance("NotAKeyFactoryAlgorithm"); // CC: ALGORITHM/InvalidValue "NotAKeyFactoryAlgorithm"
    }

    /**
     * 22. Null algorithm - RUNTIME ERROR.
     * JCA specifies NullPointerException. No fixed CC diagnostic is asserted
     * because null-value extraction and failed-acquisition modeling vary.
     */
    public KeyFactory test22NullAlgorithm()
            throws GeneralSecurityException {
        return KeyFactory.getInstance((String) null); // RUNTIME ERROR: null algorithm.
    }

    /**
     * 23. Empty provider name - RUNTIME ERROR / NO PROVIDER CONSTRAINT.
     * The rule constrains RSA, not the provider argument. JCA rejects "".
     */
    public KeyFactory test23EmptyProviderName()
            throws GeneralSecurityException {
        return KeyFactory.getInstance("RSA", ""); // RUNTIME ERROR: IllegalArgumentException.
    }

    /**
     * 24. Null provider name - RUNTIME ERROR / NO PROVIDER CONSTRAINT.
     * The cast selects the String-provider overload unambiguously.
     */
    public KeyFactory test24NullProviderName()
            throws GeneralSecurityException {
        return KeyFactory.getInstance("RSA", (String) null); // RUNTIME ERROR: IllegalArgumentException.
    }

    /**
     * 25. Null Provider object - RUNTIME ERROR / NO PROVIDER CONSTRAINT.
     * Do not invent an algorithm finding for the approved RSA argument.
     */
    public KeyFactory test25NullProviderObject()
            throws GeneralSecurityException {
        return KeyFactory.getInstance("RSA", (Provider) null); // RUNTIME ERROR: IllegalArgumentException.
    }

    /**
     * 26. Unregistered provider name - RUNTIME ERROR / RULE COVERAGE GAP.
     * Assumes the deliberately named provider has not been registered.
     */
    public KeyFactory test26UnregisteredProviderName()
            throws GeneralSecurityException {
        return KeyFactory.getInstance(
                "RSA",
                "FixtureProviderThatIsNotRegistered"); // RUNTIME ERROR: NoSuchProviderException; no provider constraint exists.
    }

    /**
     * 27. Malformed public-key encoding with no preparedKeyMaterial producer.
     * The constructor accepts non-null bytes; parsing happens at import.
     * Missing provenance and invalid DER are separate issues.
     */
    public PublicKey test27MalformedX509Encoding()
            throws GeneralSecurityException {
        KeyFactory factory = KeyFactory.getInstance("RSA");
        byte[] malformedEncoding = { 0x30, 0x00 };

        X509EncodedKeySpec specification =
                new X509EncodedKeySpec(malformedEncoding); // CC: KEY_MATERIAL/ImproperGenerated

        // Conditional cascade if the producer predicate is withheld.
        return factory.generatePublic(specification); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 28. Null public specification - API MISUSE.
     * No speccedKey can be established for this argument. Runtime exception
     * details and the null-related predicate diagnostic are analyzer/provider
     * dependent.
     */
    public PublicKey test28NullPublicSpecification()
            throws GeneralSecurityException {
        KeyFactory factory = KeyFactory.getInstance("RSA");

        // If the null argument is modeled by the analyzer:
        return factory.generatePublic((KeySpec) null); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 29. Public X.509 specification passed to private-key import.
     * API MISUSE / NO KEYFACTORY RULE FINDING EXPECTED.
     *
     * speccedKey is satisfied, but the rule does not distinguish a public
     * specification from a private specification. Standard RSA providers
     * reject the inappropriate specification.
     */
    public PrivateKey test29PublicSpecificationUsedForPrivateImport()
            throws GeneralSecurityException {
        X509EncodedKeySpec publicSpecification =
                preparedRsaPublicSpecification();
        KeyFactory factory = KeyFactory.getInstance("RSA");

        return factory.generatePrivate(publicSpecification); // API MISUSE: public specification supplied to generatePrivate; type distinction is unmodeled.
    }

    /**
     * 30. RSA public encoding supplied to a DSA factory.
     * API MISUSE / NO KEYFACTORY RULE FINDING EXPECTED.
     *
     * DSA is allowed and speccedKey[specification, _] is available.
     * The wildcard does not connect the specification to the factory's
     * algorithm. Standard DSA providers reject the RSA encoding.
     */
    public PublicKey test30RsaSpecificationUsedWithDsaFactory()
            throws GeneralSecurityException {
        X509EncodedKeySpec rsaSpecification =
                preparedRsaPublicSpecification();
        KeyFactory factory = KeyFactory.getInstance("DSA");

        return factory.generatePublic(rsaSpecification); // API MISUSE: RSA material imported through DSA; algorithm/spec compatibility is unmodeled.
    }

    /**
     * 31. Ordinary, JCA-valid PKCS#8 private-key reconstruction.
     * EXPECTED PROVENANCE FINDING under the inspected producer rules.
     *
     * PrivateKey.getEncoded supplies preparedKeyMaterial, but no inspected
     * PKCS8EncodedKeySpec constructor rule supplies speccedKey. This is a
     * model-coverage limitation, not an insecure-private-key assertion.
     */
    public PrivateKey test31Pkcs8PrivateImportWithoutSpecProducer()
            throws GeneralSecurityException {
        PrivateKey source = approvedRsaKeyPair().getPrivate();
        byte[] preparedEncoding = source.getEncoded();

        PKCS8EncodedKeySpec specification =
                new PKCS8EncodedKeySpec(preparedEncoding); // RULE GAP: no inspected speccedKey producer for this constructor.

        KeyFactory factory = KeyFactory.getInstance("RSA");

        return factory.generatePrivate(specification); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 32. Extract and reimport numeric RSA parameters.
     * JCA-valid, but getKeySpec declares no speccedKey output predicate.
     */
    public PublicKey test32NumericExtractionThenReimport()
            throws GeneralSecurityException {
        PublicKey source = approvedRsaKeyPair().getPublic();
        KeyFactory factory = KeyFactory.getInstance("RSA");

        RSAPublicKeySpec extracted =
                factory.getKeySpec(source, RSAPublicKeySpec.class);

        return factory.generatePublic(extracted); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 33. Extract and reimport an X.509 public specification.
     * JCA-valid, but extraction is not the modeled application constructor
     * that establishes speccedKey. Additional library summaries may change
     * this provenance-gap expectation.
     */
    public PublicKey test33X509ExtractionThenReimport()
            throws GeneralSecurityException {
        PublicKey source = approvedRsaKeyPair().getPublic();
        KeyFactory factory = KeyFactory.getInstance("RSA");

        X509EncodedKeySpec extracted =
                factory.getKeySpec(source, X509EncodedKeySpec.class);

        return factory.generatePublic(extracted); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 34. JDK 9+ X509EncodedKeySpec constructor with algorithm metadata.
     * JCA-valid, but this constructor is unmodeled by the pinned spec rule.
     * No declared speccedKey output is available at the factory consumer.
     */
    public PublicKey test34TwoArgumentX509ConstructorCoverageGap()
            throws GeneralSecurityException {
        PublicKey source = approvedRsaKeyPair().getPublic();
        byte[] preparedEncoding = source.getEncoded();

        X509EncodedKeySpec specification =
                new X509EncodedKeySpec(preparedEncoding, "RSA"); // UNMODELED CONSTRUCTOR: no declared speccedKey producer.

        KeyFactory factory = KeyFactory.getInstance("RSA");

        return factory.generatePublic(specification); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 35. Deliberately tiny, textbook-style RSA public parameters.
     * WEAK MATERIAL / RUNTIME REJECTION / SIZE-CONSTRAINT COVERAGE GAP.
     *
     * Standard OpenJDK RSA implementations reject such a tiny modulus.
     * KeyFactory.crysl itself has no modulus-size or exponent constraint.
     * The expected finding is missing specification provenance, not an
     * invented key-size finding or an RSAKeyGenParameterSpec constraint.
     */
    public PublicKey test35TinyNumericRsaParameters()
            throws GeneralSecurityException {
        RSAPublicKeySpec specification = new RSAPublicKeySpec(
                BigInteger.valueOf(3233L),
                BigInteger.valueOf(17L)); // No inspected speccedKey producer for numeric RSA specifications.

        KeyFactory factory = KeyFactory.getInstance("RSA");

        return factory.generatePublic(specification); // CC: KEY_MATERIAL/ImproperGenerated
    }

    // =========================================================================
    // SECTION 3: COMPLEX CONTROL FLOW AND INTERPROCEDURAL CASES
    // =========================================================================

    /** 36. Both algorithm alternatives are approved - NO ISSUE. */
    public KeyFactory test36ApprovedAlgorithmBranches(boolean useRsa)
            throws GeneralSecurityException {
        String algorithm = useRsa ? "RSA" : "EC";

        return KeyFactory.getInstance(algorithm);
    }

    /** 37. Finding applies only when the Ed25519 branch is selected. */
    public KeyFactory test37ApprovedAndExcludedAlgorithmBranches(
            boolean useExcludedAlgorithm)
            throws GeneralSecurityException {
        String algorithm = useExcludedAlgorithm ? "Ed25519" : "RSA";

        return KeyFactory.getInstance(algorithm); // CC: ALGORITHM/InvalidValue "Ed25519"
    }

    /**
     * 38. Reject every value outside a local allowlist before acquisition.
     * NO ISSUE on reachable factory calls. An analyzer unable to use the
     * equals guards may instead report imprecise argument extraction.
     */
    public KeyFactory test38GuardedExternalAlgorithm(String algorithm)
            throws GeneralSecurityException {
        if (!"RSA".equals(algorithm) && !"EC".equals(algorithm)) {
            throw new IllegalArgumentException(
                    "Only RSA and EC are accepted by this fixture");
        }

        return KeyFactory.getInstance(algorithm);
    }

    /**
     * 39. Excluded value overwritten before the sink - NO ISSUE.
     * A finding on the dead AES assignment would be a false positive.
     */
    public KeyFactory test39ExcludedAlgorithmOverwrittenWithApprovedValue()
            throws GeneralSecurityException {
        String algorithm = "AES";
        algorithm = "RSA";

        return KeyFactory.getInstance(algorithm);
    }

    /** 40. Approved value overwritten with an excluded value before the sink. */
    public KeyFactory test40ApprovedAlgorithmOverwrittenWithExcludedValue()
            throws GeneralSecurityException {
        String algorithm = "RSA";
        algorithm = "X25519";

        return KeyFactory.getInstance(algorithm); // CC: ALGORITHM/InvalidValue "X25519"
    }

    /**
     * 41. Excluded algorithm returned by a helper.
     * The finding belongs to acquisition, not the helper's return statement.
     */
    public KeyFactory test41ExcludedAlgorithmReturnedByHelper()
            throws GeneralSecurityException {
        String algorithm = excludedAlgorithm();

        return KeyFactory.getInstance(algorithm); // CC: ALGORITHM/InvalidValue "Ed25519"
    }

    /**
     * 42. Factory and prepared specification both returned by helpers.
     * NO ISSUE with adequate interprocedural factory/predicate tracking.
     */
    public PublicKey test42FactoryReturnedByHelper()
            throws GeneralSecurityException {
        KeyFactory factory = createRsaFactory();
        X509EncodedKeySpec specification = preparedRsaPublicSpecification();

        return factory.generatePublic(specification);
    }

    /**
     * 43. Pass the factory and approved specification into a consumer helper.
     * NO ISSUE; the helper's actual import is annotated at its source line.
     */
    public PublicKey test43ImportPerformedInHelper()
            throws GeneralSecurityException {
        KeyFactory factory = KeyFactory.getInstance("RSA");
        KeySpec specification = preparedRsaPublicSpecification();

        return generatePublicInHelper(factory, specification);
    }

    /** 44. Store factory and specification in holder fields - NO ISSUE. */
    public PublicKey test44FactoryAndSpecificationStoredInFields()
            throws GeneralSecurityException {
        FactoryHolder holder = new FactoryHolder();
        holder.factory = KeyFactory.getInstance("RSA");
        holder.specification = preparedRsaPublicSpecification();

        return holder.factory.generatePublic(holder.specification);
    }

    /**
     * 45. Select between prepared and extracted specifications through an array.
     * Both are JCA-valid. The predicate finding applies only to index 1,
     * whose specification comes from the unmodeled getKeySpec operation.
     */
    public PublicKey test45ArraySelectionWithMissingProvenance(
            boolean useExtractedSpecification)
            throws GeneralSecurityException {
        PublicKey source = approvedRsaKeyPair().getPublic();
        KeyFactory factory = KeyFactory.getInstance("RSA");

        X509EncodedKeySpec prepared =
                new X509EncodedKeySpec(source.getEncoded());
        X509EncodedKeySpec extracted =
                factory.getKeySpec(source, X509EncodedKeySpec.class);

        KeySpec[] specifications = { prepared, extracted };
        int index = useExtractedSpecification ? 1 : 0;

        return factory.generatePublic(specifications[index]); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 46. Correlated branches select matching factory/specification pairs.
     * NO ISSUE; actual paths are RSA/RSA and EC/EC.
     * Do not invent mismatched pairs from mutually exclusive branches.
     */
    public PublicKey test46CorrelatedFactoryAndSpecificationBranches(
            boolean useRsa)
            throws GeneralSecurityException {
        KeyFactory factory;
        X509EncodedKeySpec specification;

        if (useRsa) {
            factory = KeyFactory.getInstance("RSA");
            specification = preparedRsaPublicSpecification();
        } else {
            factory = KeyFactory.getInstance("EC");
            specification = preparedEcPublicSpecification();
        }

        return factory.generatePublic(specification);
    }

    /**
     * 47. Reuse a factory in a possibly empty loop - NO ISSUE.
     * Zero iterations leave a valid Get-only lifecycle; multiple iterations
     * remain within the allowed import repetition.
     */
    public PublicKey[] test47RepeatedImportsInOptionalLoop(int count)
            throws GeneralSecurityException {
        if (count < 0) {
            throw new IllegalArgumentException("count must not be negative");
        }

        KeyFactory factory = KeyFactory.getInstance("RSA");
        X509EncodedKeySpec specification = preparedRsaPublicSpecification();
        PublicKey[] results = new PublicKey[count];

        for (int i = 0; i < count; i++) {
            results[i] = factory.generatePublic(specification);
        }

        return results;
    }

    /**
     * 48. Conditionally replace a prepared specification with an extracted one.
     * Both references describe valid RSA material at runtime, but only the
     * original application constructor establishes modeled speccedKey.
     * Finding applies only when replacement occurs.
     */
    public PublicKey test48ConditionalSpecificationReplacement(
            boolean replaceWithExtractedSpecification)
            throws GeneralSecurityException {
        PublicKey source = approvedRsaKeyPair().getPublic();
        KeyFactory factory = KeyFactory.getInstance("RSA");

        KeySpec specification =
                new X509EncodedKeySpec(source.getEncoded());

        if (replaceWithExtractedSpecification) {
            specification =
                    factory.getKeySpec(source, X509EncodedKeySpec.class);
        }

        return factory.generatePublic(specification); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 49. Catch an excluded acquisition failure and use an approved fallback.
     * Catching the exception does not make the attempted AES value compliant.
     * Whether the failing acquisition is reported depends on exception modeling.
     */
    public KeyFactory test49ExcludedAcquisitionWithApprovedFallback()
            throws GeneralSecurityException {
        try {
            return KeyFactory.getInstance("AES"); // CC: ALGORITHM/InvalidValue "AES"
        } catch (NoSuchAlgorithmException expected) {
            return KeyFactory.getInstance("RSA"); // NO ISSUE: independent approved fallback.
        }
    }

    /**
     * 50. Import, export the resulting public key, rewrap, and reimport.
     * NO ISSUE: generatePublic supplies generatedPubkey, PublicKey.getEncoded
     * supplies preparedKeyMaterial, and the modeled one-argument constructor
     * supplies speccedKey for the second import.
     */
    public PublicKey test50ImportedKeyExportedAndReimported()
            throws GeneralSecurityException {
        KeyFactory factory = KeyFactory.getInstance("RSA");
        X509EncodedKeySpec initialSpecification =
                preparedRsaPublicSpecification();

        PublicKey firstImport = factory.generatePublic(initialSpecification);
        byte[] preparedEncoding = firstImport.getEncoded();
        X509EncodedKeySpec secondSpecification =
                new X509EncodedKeySpec(preparedEncoding);

        return factory.generatePublic(secondSpecification);
    }

    // =========================================================================
    // HELPERS: NOT ADDITIONAL NUMBERED FIXTURES
    // =========================================================================

    private static KeyPair approvedRsaKeyPair()
            throws GeneralSecurityException {
        RSAKeyGenParameterSpec parameters =
                new RSAKeyGenParameterSpec(
                        4096,
                        RSAKeyGenParameterSpec.F4); // NO ISSUE: 4096 bits and exponent 65537.

        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(parameters);

        return generator.generateKeyPair();
    }

    private static X509EncodedKeySpec preparedRsaPublicSpecification()
            throws GeneralSecurityException {
        KeyPair pair = approvedRsaKeyPair();
        PublicKey publicKey = pair.getPublic();
        byte[] preparedEncoding = publicKey.getEncoded();

        return new X509EncodedKeySpec(preparedEncoding); // NO ISSUE: modeled preparedKeyMaterial -> speccedKey chain.
    }

    private static X509EncodedKeySpec preparedEcPublicSpecification()
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        KeyPair pair = generator.generateKeyPair();

        PublicKey publicKey = pair.getPublic();
        byte[] preparedEncoding = publicKey.getEncoded();

        return new X509EncodedKeySpec(preparedEncoding); // NO ISSUE: approved EC generation and modeled provenance.
    }

    private static KeyFactory createRsaFactory()
            throws GeneralSecurityException {
        return KeyFactory.getInstance("RSA"); // NO ISSUE.
    }

    private static String excludedAlgorithm() {
        return "Ed25519";
    }

    /** Called only by fixture 43, which supplies both approved inputs. */
    private static PublicKey generatePublicInHelper(
            KeyFactory factory,
            KeySpec specification)
            throws GeneralSecurityException {
        return factory.generatePublic(specification); // NO ISSUE: factory lifecycle and speccedKey arrive from the caller.
    }

    private static final class FactoryHolder {
        private KeyFactory factory;
        private KeySpec specification;
    }
}