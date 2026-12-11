package com.example.crypto;

import java.io.IOException;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Security;
import java.security.spec.DSAParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import javax.crypto.spec.DHParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PBEParameterSpec;
import javax.crypto.spec.PSource;

/**
 * 30 static-analysis source fixtures for java.security.AlgorithmParameters.
 * These are not a runnable JUnit suite.
 *
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Target-rule semantics:
 * - ORDER: Get, Init, GetEncoded?
 * - All three public getInstance overloads are matched.
 * - All three public init overloads are matched.
 * - Both getEncoded overloads are matched.
 * - init(spec) requires the corresponding preparedIV, preparedDH,
 *   preparedPBE, or preparedOAEP predicate.
 * - init(bytes) and init(bytes, format) require
 *   preparedAlg[bytes, algorithm].
 * - Init ensures preparedAlg[this, algorithm].
 * - GetEncoded ensures preparedAlg[returnedBytes, algorithm].
 * - Encoding/decoding format strings have no value constraint here.
 * - getAlgorithm, getProvider, getParameterSpec, and toString
 *   are not modeled lifecycle events.
 * - getParameterSpec does not ensure preparedIV, preparedDH,
 *   preparedPBE, or preparedOAEP in this rule.
 *
 * Annotation classification:
 * - Missing preparedAlg: ALGORITHM/ImproperGenerated.
 * - Missing preparedIV, preparedDH, preparedPBE, or preparedOAEP:
 *   GENERAL/ImproperGenerated.
 *
 * NO ISSUE refers to the modeled rules, not a production-security verdict.
 * External inputs are assumed non-null and Java-compatible, but without
 * a visible prepared* proof unless explicitly established.
 *
 * Provider-specific fixtures assume SunJCE is installed.
 * Negative fixtures may throw before subsequent statements execute.
 * CC annotations identify primary expected findings, not an exact
 * scanner-verified diagnostic count. Helper, field, branch, and loop
 * expectations depend on analysis precision.
 */
public class AlgorithmParametersTests {

    // =========================================================================
    // SECTION 1: BASE CASES — 01–10
    // =========================================================================

    /**
     * 01. AES initialized with a prepared IV, without encoding — NO ISSUE.
     * GetEncoded is optional; Get followed by Init completes the lifecycle.
     */
    public AlgorithmParameters test01AesInitializationWithoutEncoding()
            throws GeneralSecurityException {
        byte[] iv = new byte[16];
        SecureRandom random = new SecureRandom();
        random.nextBytes(iv);

        IvParameterSpec specification = new IvParameterSpec(iv);

        AlgorithmParameters parameters =
                AlgorithmParameters.getInstance("AES");
        parameters.init(specification);

        return parameters;
    }

    /**
     * 02. AES initialized with a prepared IV and encoded once — NO ISSUE.
     * The constructor establishes preparedIV from randomized IV bytes.
     */
    public byte[] test02AesDefaultEncoding()
            throws GeneralSecurityException, IOException {
        byte[] iv = new byte[16];
        SecureRandom random = new SecureRandom();
        random.nextBytes(iv);

        IvParameterSpec specification = new IvParameterSpec(iv);

        AlgorithmParameters parameters =
                AlgorithmParameters.getInstance("AES");
        parameters.init(specification);

        return parameters.getEncoded();
    }

    /**
     * 03. Provider-name factory overload and named encoding — NO ISSUE.
     * SunJCE supports AES parameters and ASN.1 encoding.
     */
    public byte[] test03AesWithNamedProviderAndEncoding()
            throws GeneralSecurityException, IOException {
        byte[] iv = new byte[16];
        SecureRandom random = new SecureRandom();
        random.nextBytes(iv);

        IvParameterSpec specification = new IvParameterSpec(iv);

        AlgorithmParameters parameters =
                AlgorithmParameters.getInstance("AES", "SunJCE");
        parameters.init(specification);

        return parameters.getEncoded("ASN.1");
    }

    /**
     * 04. Provider-object factory overload and initialized getters — NO ISSUE.
     * Metadata/getParameterSpec reads do not advance the modeled lifecycle.
     */
    public byte[] test04ProviderObjectAndGetters()
            throws GeneralSecurityException, IOException {
        Provider provider = Security.getProvider("SunJCE");
        if (provider == null) {
            throw new IllegalStateException("This fixture requires SunJCE");
        }

        byte[] iv = new byte[16];
        SecureRandom random = new SecureRandom();
        random.nextBytes(iv);

        IvParameterSpec specification = new IvParameterSpec(iv);

        AlgorithmParameters parameters =
                AlgorithmParameters.getInstance("AES", provider);

        parameters.getAlgorithm();
        parameters.getProvider();

        parameters.init(specification);

        parameters.getParameterSpec(IvParameterSpec.class);
        parameters.toString();

        return parameters.getEncoded();
    }

    /**
     * 05. Explicit SHA-256 OAEP and matching MGF1 parameters — NO ISSUE.
     * Explicit constructors establish preparedMGF1 and preparedOAEP.
     */
    public byte[] test05PreparedOaepSpecification()
            throws GeneralSecurityException, IOException {
        MGF1ParameterSpec mgfSpecification =
                new MGF1ParameterSpec("SHA-256");

        OAEPParameterSpec specification =
                new OAEPParameterSpec(
                        "SHA-256",
                        "MGF1",
                        mgfSpecification,
                        PSource.PSpecified.DEFAULT);

        AlgorithmParameters parameters =
                AlgorithmParameters.getInstance("OAEP");
        parameters.init(specification);

        return parameters.getEncoded();
    }

    /**
     * 06. PBE specification at the pinned iteration minimum — NO ISSUE.
     * Random salt and iterationCount == 10000 satisfy PBEParameterSpec.crysl.
     * This is a rule boundary, not a current password-hardening recommendation.
     */
    public byte[] test06PbeAtPinnedIterationMinimum()
            throws GeneralSecurityException, IOException {
        SecureRandom random = new SecureRandom();

        byte[] salt = new byte[16];
        random.nextBytes(salt);

        byte[] iv = new byte[16];
        random.nextBytes(iv);

        IvParameterSpec ivSpecification = new IvParameterSpec(iv);
        PBEParameterSpec specification =
                new PBEParameterSpec(salt, 10000, ivSpecification);

        AlgorithmParameters parameters =
                AlgorithmParameters.getInstance(
                        "PBEWithHmacSHA256AndAES_128");
        parameters.init(specification);

        return parameters.getEncoded();
    }

    /**
     * 07. All eight allowlisted PBE names — NO ISSUE on every valid branch.
     * Invalid selections throw before any cryptographic object is created.
     * Each selected algorithm receives a prepared PBE specification.
     */
    public AlgorithmParameters test07AllAllowlistedPbeNames(int variant)
            throws GeneralSecurityException {
        String algorithm = switch (variant) {
            case 0 -> "PBEWithHmacSHA224AndAES_128";
            case 1 -> "PBEWithHmacSHA256AndAES_128";
            case 2 -> "PBEWithHmacSHA384AndAES_128";
            case 3 -> "PBEWithHmacSHA512AndAES_128";
            case 4 -> "PBEWithHmacSHA224AndAES_256";
            case 5 -> "PBEWithHmacSHA256AndAES_256";
            case 6 -> "PBEWithHmacSHA384AndAES_256";
            case 7 -> "PBEWithHmacSHA512AndAES_256";
            default -> throw new IllegalArgumentException(
                    "variant must be between 0 and 7");
        };

        SecureRandom random = new SecureRandom();

        byte[] salt = new byte[16];
        random.nextBytes(salt);

        byte[] iv = new byte[16];
        random.nextBytes(iv);

        IvParameterSpec ivSpecification = new IvParameterSpec(iv);
        PBEParameterSpec specification =
                new PBEParameterSpec(salt, 10000, ivSpecification);

        AlgorithmParameters parameters =
                AlgorithmParameters.getInstance(algorithm);
        parameters.init(specification);

        return parameters;
    }

    /**
     * 08. Default-format AES encoding round trip — NO ISSUE.
     * source.getEncoded() establishes preparedAlg[encoded, "AES"],
     * satisfying the destination's encoded-byte initialization requirement.
     */
    public AlgorithmParameters test08DefaultEncodingRoundTrip()
            throws GeneralSecurityException, IOException {
        byte[] iv = new byte[16];
        SecureRandom random = new SecureRandom();
        random.nextBytes(iv);

        IvParameterSpec specification = new IvParameterSpec(iv);

        AlgorithmParameters source =
                AlgorithmParameters.getInstance("AES");
        source.init(specification);

        byte[] encoded = source.getEncoded();

        AlgorithmParameters destination =
                AlgorithmParameters.getInstance("AES");
        destination.init(encoded);

        return destination;
    }

    /**
     * 09. Named-format AES encoding round trip — NO ISSUE.
     * init(bytes, format) requires preparedAlg just like init(bytes).
     */
    public byte[] test09NamedEncodingRoundTrip()
            throws GeneralSecurityException, IOException {
        byte[] iv = new byte[16];
        SecureRandom random = new SecureRandom();
        random.nextBytes(iv);

        IvParameterSpec specification = new IvParameterSpec(iv);

        AlgorithmParameters source =
                AlgorithmParameters.getInstance("AES");
        source.init(specification);

        byte[] encoded = source.getEncoded("ASN.1");

        AlgorithmParameters destination =
                AlgorithmParameters.getInstance("AES");
        destination.init(encoded, "ASN.1");

        return destination.getEncoded();
    }

    /**
     * 10. DSA parameters outside the target allowlist — ISSUE.
     * Java supports DSA AlgorithmParameters, but this rule excludes DSA.
     * Assume externalSpecification is a valid DSA configuration.
     */
    public AlgorithmParameters test10DsaExcludedByPolicy(
            DSAParameterSpec externalSpecification)
            throws GeneralSecurityException {
        AlgorithmParameters parameters =
                AlgorithmParameters.getInstance("DSA"); // CC: ALGORITHM/InvalidValue "DSA"
        parameters.init(externalSpecification);

        return parameters;
    }

    // =========================================================================
    // SECTION 2: EDGE CASES — 11–20
    // =========================================================================

    /**
     * 11. DES parameters outside the target allowlist — ISSUE.
     * A correctly prepared eight-byte IV does not make DES allowlisted.
     */
    public byte[] test11DesExcludedByPolicy()
            throws GeneralSecurityException, IOException {
        byte[] iv = new byte[8];
        SecureRandom random = new SecureRandom();
        random.nextBytes(iv);

        IvParameterSpec specification = new IvParameterSpec(iv);

        AlgorithmParameters parameters =
                AlgorithmParameters.getInstance("DES"); // CC: ALGORITHM/InvalidValue "DES"
        parameters.init(specification);

        return parameters.getEncoded();
    }

    /**
     * 12. Whitespace-padded AES identifier — ISSUE.
     * Neither algorithm lookup nor the value constraint trims this identifier.
     * The factory normally throws before initialization.
     */
    public AlgorithmParameters test12WhitespacePaddedAlgorithm()
            throws GeneralSecurityException {
        byte[] iv = new byte[16];
        SecureRandom random = new SecureRandom();
        random.nextBytes(iv);

        IvParameterSpec specification = new IvParameterSpec(iv);

        AlgorithmParameters parameters =
                AlgorithmParameters.getInstance(" AES "); // CC: ALGORITHM/InvalidValue " AES "
        parameters.init(specification);

        return parameters;
    }

    /**
     * 13. Lowercase AES identifier — NO ISSUE with the bundled analyzer.
     * Java lookup and its value-constraint comparison are case-insensitive.
     * No cross-case predicate transfer is assumed in this fixture.
     */
    public byte[] test13LowercaseAesIdentifier()
            throws GeneralSecurityException, IOException {
        byte[] iv = new byte[16];
        SecureRandom random = new SecureRandom();
        random.nextBytes(iv);

        IvParameterSpec specification = new IvParameterSpec(iv);

        AlgorithmParameters parameters =
                AlgorithmParameters.getInstance("aes");
        parameters.init(specification);

        return parameters.getEncoded();
    }

    /**
     * 14. Factory-created object abandoned without initialization — ISSUE.
     * Get alone does not complete the required lifecycle.
     */
    public void test14FactoryWithoutInitialization()
            throws GeneralSecurityException {
        AlgorithmParameters unused =
                AlgorithmParameters.getInstance("AES"); // CC: API_MISUSE/IncompleteOperation "java.security.AlgorithmParameters"
    }

    /**
     * 15. Default encoding before initialization — ISSUE.
     * GetEncoded cannot occur directly after Get.
     * Java also rejects encoding an uninitialized object.
     */
    public byte[] test15DefaultEncodingBeforeInitialization()
            throws GeneralSecurityException, IOException {
        AlgorithmParameters parameters =
                AlgorithmParameters.getInstance("AES");

        return parameters.getEncoded(); // CC: API_MISUSE/UnexpectedCall "AlgorithmParameters.getEncoded"
    }

    /**
     * 16. Named encoding before initialization — ISSUE.
     * The format argument does not remove the required Init event.
     */
    public byte[] test16NamedEncodingBeforeInitialization()
            throws GeneralSecurityException, IOException {
        AlgorithmParameters parameters =
                AlgorithmParameters.getInstance("AES");

        return parameters.getEncoded("ASN.1"); // CC: API_MISUSE/UnexpectedCall "AlgorithmParameters.getEncoded"
    }

    /**
     * 17. Two initialization calls on the same object — ISSUE.
     * Both the rule and the Java API reject reinitialization.
     */
    public AlgorithmParameters test17DoubleInitialization()
            throws GeneralSecurityException {
        byte[] iv = new byte[16];
        SecureRandom random = new SecureRandom();
        random.nextBytes(iv);

        IvParameterSpec specification = new IvParameterSpec(iv);

        AlgorithmParameters parameters =
                AlgorithmParameters.getInstance("AES");
        parameters.init(specification);
        parameters.init(specification); // CC: API_MISUSE/UnexpectedCall "AlgorithmParameters.init"

        return parameters;
    }

    /**
     * 18. Default encoding followed by named encoding — ISSUE under the rule.
     * Java permits both reads, but GetEncoded? models at most one call,
     * regardless of which encoding overload is used.
     */
    public byte[] test18RepeatedEncodingAcrossOverloads()
            throws GeneralSecurityException, IOException {
        byte[] iv = new byte[16];
        SecureRandom random = new SecureRandom();
        random.nextBytes(iv);

        IvParameterSpec specification = new IvParameterSpec(iv);

        AlgorithmParameters parameters =
                AlgorithmParameters.getInstance("AES");
        parameters.init(specification);

        parameters.getEncoded();

        return parameters.getEncoded("ASN.1"); // CC: API_MISUSE/UnexpectedCall "AlgorithmParameters.getEncoded"
    }

    /**
     * 19. Null encoding and decoding formats — NO ISSUE.
     * Java uses the primary format when format is null.
     * The target rule does not constrain either format argument.
     */
    public AlgorithmParameters test19NullFormatsUsePrimaryFormat()
            throws GeneralSecurityException, IOException {
        byte[] iv = new byte[16];
        SecureRandom random = new SecureRandom();
        random.nextBytes(iv);

        IvParameterSpec specification = new IvParameterSpec(iv);

        AlgorithmParameters source =
                AlgorithmParameters.getInstance("AES");
        source.init(specification);

        byte[] encoded = source.getEncoded(null);

        AlgorithmParameters destination =
                AlgorithmParameters.getInstance("AES");
        destination.init(encoded, null);

        return destination;
    }

    /**
     * 20. External encoded bytes without preparedAlg proof — ISSUE.
     * Assume valid AES ASN.1 bytes; successful decoding alone does not
     * establish the predicate required by the pinned rule.
     */
    public AlgorithmParameters test20UnprovenExternalEncoding(
            byte[] unprovenEncoding)
            throws GeneralSecurityException, IOException {
        AlgorithmParameters parameters =
                AlgorithmParameters.getInstance("AES");
        parameters.init(unprovenEncoding, "ASN.1"); // CC: ALGORITHM/ImproperGenerated

        return parameters;
    }

    // =========================================================================
    // SECTION 3: COMPLEX CASES — 21–30
    // =========================================================================

    /**
     * 21. External IV specification without preparedIV proof — ISSUE.
     * A compatible Java type does not establish the required predicate.
     */
    public AlgorithmParameters test21UnprovenExternalIvSpecification(
            IvParameterSpec unprovenSpecification)
            throws GeneralSecurityException {
        AlgorithmParameters parameters =
                AlgorithmParameters.getInstance("AES");
        parameters.init(unprovenSpecification); // CC: GENERAL/ImproperGenerated

        return parameters;
    }

    /**
     * 22. External DH specification, including the alias branch — ISSUE.
     * Both DH and DiffieHellman are allowlisted, but both branches require
     * preparedDH for the supplied specification.
     */
    public AlgorithmParameters test22UnprovenDhSpecificationAndAlias(
            DHParameterSpec unprovenSpecification,
            boolean useLongName)
            throws GeneralSecurityException {
        String algorithm = useLongName ? "DiffieHellman" : "DH";

        AlgorithmParameters parameters =
                AlgorithmParameters.getInstance(algorithm);
        parameters.init(unprovenSpecification); // CC: GENERAL/ImproperGenerated

        return parameters;
    }

    /**
     * 23. External PBE specification without preparedPBE proof — ISSUE.
     * Its runtime compatibility does not prove the supporting rule's
     * randomized-salt and iteration-count requirements.
     */
    public AlgorithmParameters test23UnprovenExternalPbeSpecification(
            PBEParameterSpec unprovenSpecification)
            throws GeneralSecurityException {
        AlgorithmParameters parameters =
                AlgorithmParameters.getInstance(
                        "PBEWithHmacSHA256AndAES_128");
        parameters.init(unprovenSpecification); // CC: GENERAL/ImproperGenerated

        return parameters;
    }

    /**
     * 24. External OAEP specification without preparedOAEP proof — ISSUE.
     * The target requires preparation proof, not merely an OAEPParameterSpec.
     */
    public AlgorithmParameters test24UnprovenExternalOaepSpecification(
            OAEPParameterSpec unprovenSpecification)
            throws GeneralSecurityException {
        AlgorithmParameters parameters =
                AlgorithmParameters.getInstance("OAEP");
        parameters.init(unprovenSpecification); // CC: GENERAL/ImproperGenerated

        return parameters;
    }

    /**
     * 25. AES encoding supplied to OAEP parameters — ISSUE.
     * preparedAlg[encoded, "AES"] does not satisfy
     * preparedAlg[encoded, "OAEP"].
     * OAEP decoding also normally rejects this AES encoding.
     */
    public AlgorithmParameters test25EncodingAlgorithmMismatch()
            throws GeneralSecurityException, IOException {
        byte[] iv = new byte[16];
        SecureRandom random = new SecureRandom();
        random.nextBytes(iv);

        IvParameterSpec specification = new IvParameterSpec(iv);

        AlgorithmParameters aesParameters =
                AlgorithmParameters.getInstance("AES");
        aesParameters.init(specification);

        byte[] aesEncoding = aesParameters.getEncoded();

        AlgorithmParameters oaepParameters =
                AlgorithmParameters.getInstance("OAEP");
        oaepParameters.init(aesEncoding); // CC: ALGORITHM/ImproperGenerated

        return oaepParameters;
    }

    /**
     * 26. Manually constructed, valid AES ASN.1 encoding — ISSUE.
     * An OCTET STRING containing a random 16-byte IV is valid for SunJCE,
     * but manual construction does not establish preparedAlg.
     * randomized IV bytes are not a substitute for that predicate.
     */
    public AlgorithmParameters test26ManualEncodingWithoutPreparationProof()
            throws GeneralSecurityException, IOException {
        byte[] iv = new byte[16];
        SecureRandom random = new SecureRandom();
        random.nextBytes(iv);

        byte[] encoded = new byte[18];
        encoded[0] = 0x04; // ASN.1 OCTET STRING tag.
        encoded[1] = 0x10; // Content length: 16 bytes.
        System.arraycopy(iv, 0, encoded, 2, iv.length);

        AlgorithmParameters parameters =
                AlgorithmParameters.getInstance("AES");
        parameters.init(encoded); // CC: ALGORITHM/ImproperGenerated

        return parameters;
    }

    /**
     * 27. getParameterSpec result transferred to another object — ISSUE.
     * The source is correctly initialized, and Java permits this transfer.
     * However, AlgorithmParameters.crysl does not establish preparedIV
     * on the specification returned by getParameterSpec.
     */
    public AlgorithmParameters test27GetterDoesNotEstablishPreparedIv()
            throws GeneralSecurityException {
        byte[] iv = new byte[16];
        SecureRandom random = new SecureRandom();
        random.nextBytes(iv);

        IvParameterSpec originalSpecification = new IvParameterSpec(iv);

        AlgorithmParameters source =
                AlgorithmParameters.getInstance("AES");
        source.init(originalSpecification);

        IvParameterSpec extractedSpecification =
                source.getParameterSpec(IvParameterSpec.class);

        AlgorithmParameters destination =
                AlgorithmParameters.getInstance("AES");
        destination.init(extractedSpecification); // CC: GENERAL/ImproperGenerated

        return destination;
    }

    /**
     * 28. Helpers, holder fields, aliases, and encoded-byte transfer —
     * NO ISSUE on the complete interprocedural trace.
     * The alias references the initialized source; its single encoding
     * establishes the preparation proof used by the destination.
     */
    public AlgorithmParameters test28HelpersFieldsAndAliases()
            throws GeneralSecurityException, IOException {
        ParametersHolder holder = new ParametersHolder();
        holder.parameters =
                AlgorithmParameters.getInstance(algorithmFromHelper());

        initializeAesInHelper(holder.parameters);

        AlgorithmParameters alias = holder.parameters;
        holder.encoded = encodeInHelper(alias);

        AlgorithmParameters destination =
                AlgorithmParameters.getInstance("AES");
        destination.init(holder.encoded);

        return destination;
    }

    /**
     * 29. Branch selects prepared specification or prepared encoding —
     * NO ISSUE on both paths.
     * Each destination path performs exactly one initialization,
     * and both initialization arguments have the appropriate proof.
     */
    public byte[] test29PreparedInitializationOnBothBranches(
            boolean useEncodedParameters)
            throws GeneralSecurityException, IOException {
        byte[] iv = new byte[16];
        SecureRandom random = new SecureRandom();
        random.nextBytes(iv);

        IvParameterSpec specification = new IvParameterSpec(iv);

        AlgorithmParameters source =
                AlgorithmParameters.getInstance("AES");
        source.init(specification);

        byte[] encoded = source.getEncoded();

        AlgorithmParameters destination =
                AlgorithmParameters.getInstance("AES");

        if (useEncodedParameters) {
            destination.init(encoded);
        } else {
            destination.init(specification);
        }

        return destination.getEncoded();
    }

    /**
     * 30. One object encoded in two loop iterations — ISSUE under the rule.
     * The first iteration uses the optional GetEncoded event.
     * The second iteration violates ORDER at the same source call site.
     * Java itself permits these repeated reads.
     */
    public byte[][] test30RepeatedEncodingInsideLoop()
            throws GeneralSecurityException, IOException {
        byte[] iv = new byte[16];
        SecureRandom random = new SecureRandom();
        random.nextBytes(iv);

        IvParameterSpec specification = new IvParameterSpec(iv);

        AlgorithmParameters parameters =
                AlgorithmParameters.getInstance("AES");
        parameters.init(specification);

        byte[][] encodings = new byte[2][];

        for (int i = 0; i < encodings.length; i++) {
            encodings[i] = parameters.getEncoded(); // CC: API_MISUSE/UnexpectedCall "AlgorithmParameters.getEncoded"
        }

        return encodings;
    }

    // =========================================================================
    // HELPERS — NOT ADDITIONAL NUMBERED FIXTURES
    // =========================================================================

    /**
     * Constant algorithm name returned through a helper for test28.
     */
    private static String algorithmFromHelper() {
        return "A" + "ES";
    }

    /**
     * Participates in test28's complete trace.
     * Precondition: parameters was created for AES and is not initialized.
     */
    private static void initializeAesInHelper(AlgorithmParameters parameters)
            throws GeneralSecurityException {
        byte[] iv = new byte[16];
        SecureRandom random = new SecureRandom();
        random.nextBytes(iv);

        IvParameterSpec specification = new IvParameterSpec(iv);
        parameters.init(specification);
    }

    /**
     * Participates in test28's complete trace.
     * Precondition: parameters is initialized and has not been encoded.
     */
    private static byte[] encodeInHelper(AlgorithmParameters parameters)
            throws IOException {
        return parameters.getEncoded();
    }

    private static final class ParametersHolder {
        private AlgorithmParameters parameters;
        private byte[] encoded;
    }
}