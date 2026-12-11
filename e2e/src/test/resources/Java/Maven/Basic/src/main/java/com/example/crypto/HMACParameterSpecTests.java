package com.example.crypto;

import java.security.GeneralSecurityException;
import java.security.spec.AlgorithmParameterSpec;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.xml.crypto.dsig.SignatureMethod;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.spec.HMACParameterSpec;
import javax.xml.crypto.dsig.spec.SignatureMethodParameterSpec;

/**
 * 34 static-analysis source fixtures for
 * javax.xml.crypto.dsig.spec.HMACParameterSpec.
 *
 * These are source fixtures, not a runnable JUnit suite.
 * DO NOT use the intentionally weak or invalid cases in production.
 *
 * Target: Java 17.
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Inspected rules:
 * - JavaCryptographicArchitecture/src/HMACParameterSpec.crysl (target)
 * - JavaCryptographicArchitecture/src/Mac.crysl (only modeled consumer)
 * - JavaCryptographicArchitecture/src/KeyGenerator.crysl and SecretKey.crysl
 *   (key provenance for the consumer fixtures)
 *
 * HMACParameterSpec rule:
 * - Models HMACParameterSpec(int outputLen).
 * - ORDER: Con.
 * - Has no CONSTRAINTS: outputLen is not restricted in any way.
 * - Has no REQUIRES predicates and no FORBIDDEN methods.
 * - ENSURES: preparedHMAC[this].
 * - Does not model getOutputLength() or require any subsequent use.
 * - Consequence: no finding can ever be reported on an HMACParameterSpec
 *   object itself. Every finding in this file belongs to the consumer.
 *
 * Mac rule, as far as these fixtures depend on it:
 * - ORDER: Get, Init, (FinalWU | (Update+, Final))+
 *   Init is init(key) or init(key, params); FinalWU is doFinal(byte[]).
 * - REQUIRES generatedKey[key, _] for both init overloads.
 * - REQUIRES preparedHMAC[params] for init(key, params) only.
 * - "HmacSHA256" is allowed by the Mac and KeyGenerator rules both in the
 *   JCA rule set and in the JCA-BouncyCastle-JCA bundle the plugin scans with.
 *
 * JCA behavior:
 * - The constructor stores the output length in bits without validation;
 *   zero, negative and extreme values are accepted and returned unchanged.
 * - The class is final and implements SignatureMethodParameterSpec, which
 *   extends AlgorithmParameterSpec.
 * - Its intended consumer is XMLSignatureFactory.newSignatureMethod for the
 *   HMAC signature methods. That call does not validate the length either.
 * - On the tested OpenJDK 21, signing with HMAC-SHA256 then rejects every
 *   HMACOutputLength below the 256-bit digest length.
 *
 * Rule/API distinctions:
 * - The XML signature consumer is not modeled by any rule.
 * - The only modeled consumer is Mac.init(key, params). The stock SunJCE
 *   HMAC implementation rejects every non-null parameter object with
 *   InvalidAlgorithmParameterException ("HMAC does not use parameters").
 *   The consumer call that satisfies the rule is therefore runtime-invalid
 *   with the stock provider.
 * - Conversely, mac.init(key, null) is valid at runtime but lacks
 *   preparedHMAC (fixture 28), and mac.init(key) has no parameter
 *   requirement at all (fixture 29).
 * - preparedHMAC says nothing about the stored length. A one-bit or
 *   negative length satisfies the consumer requirement (fixture 25).
 *
 * Converter distinctions:
 * - Missing preparedHMAC -> GENERAL/ImproperGenerated.
 * - Missing generatedKey -> KEY_MATERIAL/ImproperGenerated.
 *
 * Analysis assumptions:
 * - Application-level analysis; JDK implementation bodies are not analyzed.
 * - Each numbered method is an independent fixture entry point.
 * - External specifications, parameter objects and keys are non-null, but
 *   deliberately lack analyzer-proven provenance. No caller supplies it.
 * - Supplied message arrays are non-null.
 * - Helpers are analyzed in their callers' contexts.
 * - Every Mac follows Get, Init, doFinal(byte[]) exactly once, so the Mac
 *   lifecycle itself is complete in all consumer fixtures.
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
 * - Compiled with javac --release 17. Every fixture was executed to confirm
 *   the runtime behavior stated in its comment.
 * - Every expected finding, and the absence of findings on all other lines,
 *   was reproduced by running the analysis engine built from the
 *   CryptoAnalysis, Boomerang and SootUp sources pinned by the sonar-crypto
 *   repository on the compiled fixtures.
 * - For that run the four inspected rules were transcribed by hand from the
 *   pinned .crysl files and the plugin's error converter was mirrored.
 *   The plugin's own Maven/SonarQube test was NOT run.
 */
public class HMACParameterSpecTests {

    // =========================================================================
    // SECTION 1: BASE CASES - 01-06
    // =========================================================================

    /** 01. Full 256-bit output length for HMAC-SHA256 - NO ISSUE. */
    public HMACParameterSpec test01FullLengthSpecification() {
        return new HMACParameterSpec(256);
    }

    /**
     * 02. Full output lengths for HMAC-SHA384 and HMAC-SHA512 - NO ISSUE.
     * The rule does not tie the length to any algorithm.
     */
    public HMACParameterSpec[] test02OtherFullLengths() {
        return new HMACParameterSpec[] {
                new HMACParameterSpec(384),
                new HMACParameterSpec(512)
        };
    }

    /**
     * 03. Construct and discard - NO ISSUE.
     * Construction alone completes this class's modeled lifecycle.
     */
    public void test03UnusedSpecification() {
        new HMACParameterSpec(256);
    }

    /**
     * 04. Repeated getter calls - NO ISSUE.
     * getOutputLength() is not a modeled event or a required follow-up.
     */
    public boolean test04RepeatedGetter() {
        HMACParameterSpec specification = new HMACParameterSpec(256);

        int outputLength = specification.getOutputLength();

        return outputLength == specification.getOutputLength();
    }

    /**
     * 05. Local and interface aliases - NO ISSUE.
     * Widening and casting back does not create a new specification.
     */
    public HMACParameterSpec test05LocalAndInterfaceAliases() {
        HMACParameterSpec original = new HMACParameterSpec(256);
        SignatureMethodParameterSpec signatureAlias = original;
        AlgorithmParameterSpec genericAlias = signatureAlias;

        return (HMACParameterSpec) genericAlias;
    }

    /**
     * 06. Intended consumer: XML signature method creation - NO ISSUE.
     * XMLSignatureFactory is not modeled, so no predicate is requested here.
     * This is the runtime-valid use of the class.
     */
    public SignatureMethod test06XmlSignatureMethodConsumer()
            throws GeneralSecurityException {
        HMACParameterSpec specification = new HMACParameterSpec(256);
        XMLSignatureFactory factory = XMLSignatureFactory.getInstance("DOM");

        return factory.newSignatureMethod(SignatureMethod.HMAC_SHA256, specification);
    }

    // =========================================================================
    // SECTION 2: EDGE CASES - 07-13
    //
    // The rule has no constraint on outputLen. None of these values is
    // reported, although several are unusable or trivially forgeable.
    // =========================================================================

    /**
     * 07. Output truncated to half the SHA-256 digest - NO ISSUE.
     * RULE GAP. Truncation is not constrained by the rule.
     */
    public HMACParameterSpec test07TruncatedToHalfDigest() {
        return new HMACParameterSpec(128);
    }

    /**
     * 08. One-bit and eight-bit output lengths - NO ISSUE.
     * RULE GAP. Such tags are trivially forgeable; the constructor accepts
     * both values and the rule has no minimum.
     */
    public HMACParameterSpec[] test08TinyOutputLengths() {
        return new HMACParameterSpec[] {
                new HMACParameterSpec(1),
                new HMACParameterSpec(8)
        };
    }

    /**
     * 09. Zero output length - NO ISSUE.
     * RULE GAP. The constructor stores zero without validation.
     */
    public HMACParameterSpec test09ZeroOutputLength() {
        return new HMACParameterSpec(0);
    }

    /**
     * 10. Negative output lengths - NO ISSUE.
     * RULE GAP. Both -1 and Integer.MIN_VALUE are stored unchanged.
     */
    public HMACParameterSpec[] test10NegativeOutputLengths() {
        return new HMACParameterSpec[] {
                new HMACParameterSpec(-1),
                new HMACParameterSpec(Integer.MIN_VALUE)
        };
    }

    /**
     * 11. Output lengths beyond any digest size - NO ISSUE.
     * RULE GAP. Neither 1024 nor Integer.MAX_VALUE corresponds to an HMAC
     * output; only the integer is stored.
     */
    public HMACParameterSpec[] test11OversizedOutputLengths() {
        return new HMACParameterSpec[] {
                new HMACParameterSpec(1024),
                new HMACParameterSpec(Integer.MAX_VALUE)
        };
    }

    /**
     * 12. Length that is not a multiple of eight - NO ISSUE.
     * RULE GAP. The rule has no alignment requirement.
     */
    public HMACParameterSpec test12LengthNotByteAligned() {
        return new HMACParameterSpec(100);
    }

    /**
     * 13. Java int overflow produces Integer.MIN_VALUE - NO ISSUE.
     * RULE GAP. The wrapped negative length is stored like any other value.
     */
    public HMACParameterSpec test13OverflowToNegativeLength() {
        int outputLength = Integer.MAX_VALUE + 1;

        return new HMACParameterSpec(outputLength);
    }

    // =========================================================================
    // SECTION 3: COMPLEX DATAFLOW AND CONTROL FLOW - 14-20
    // =========================================================================

    /**
     * 14. Constant arithmetic and a scalar helper - NO ISSUE.
     * The constructor receives 32 * 8 = 256.
     */
    public HMACParameterSpec test14ArithmeticAndScalarHelper() {
        int outputLength = tagBytesFromHelper() * 8;

        return new HMACParameterSpec(outputLength);
    }

    /**
     * 15. Length flows through a configuration field - NO ISSUE.
     * RULE GAP for the stored eight-bit value; field flow changes nothing.
     */
    public HMACParameterSpec test15LengthThroughField() {
        LengthConfiguration configuration = new LengthConfiguration();
        configuration.outputLength = 8;

        return new HMACParameterSpec(configuration.outputLength);
    }

    /**
     * 16. Branch selects a full or a one-bit length - NO ISSUE.
     * RULE GAP on the weak branch. There is no constraint that either
     * branch could violate.
     */
    public HMACParameterSpec test16BranchSelectedLength(boolean truncate) {
        int outputLength = truncate ? 1 : 256;

        return new HMACParameterSpec(outputLength);
    }

    /**
     * 17. Caller-supplied length - NO ISSUE.
     * RULE GAP. The value is unknown to the analysis, but no constraint
     * refers to it, so there is no imprecise-extraction finding either.
     */
    public HMACParameterSpec test17CallerSuppliedLength(int outputLength) {
        return new HMACParameterSpec(outputLength);
    }

    /**
     * 18. Factory helper, array storage, and a possibly empty loop - NO ISSUE.
     * Each helper call constructs a separate specification.
     * Zero iterations create no object requiring a follow-up operation.
     */
    public HMACParameterSpec[] test18FactoryArrayAndOptionalLoop(int count) {
        HMACParameterSpec[] specifications = new HMACParameterSpec[Math.max(count, 0)];

        for (int i = 0; i < count; i++) {
            specifications[i] = fullLengthSpecificationFromHelper();
        }

        return specifications;
    }

    /**
     * 19. Reassignment keeps both objects complete - NO ISSUE.
     * RULE GAP for the retained zero-length object. Neither construction
     * can violate the rule, so nothing needs repairing.
     */
    public HMACParameterSpec[] test19ReassignedReference() {
        HMACParameterSpec specification = new HMACParameterSpec(0);
        HMACParameterSpec retainedAlias = specification;

        specification = new HMACParameterSpec(256);

        return new HMACParameterSpec[] {
                retainedAlias,
                specification
        };
    }

    /**
     * 20. Specification stored in a holder field and read back - NO ISSUE.
     * Field storage does not create a second specification.
     */
    public int test20FieldStoredSpecification() {
        SpecificationHolder holder = new SpecificationHolder();
        holder.specification = new HMACParameterSpec(256);

        return holder.specification.getOutputLength();
    }

    // =========================================================================
    // SECTION 4: MODELED CONSUMER Mac.init(key, params) - 21-34
    //
    // With the stock SunJCE provider, every init call below that passes a
    // non-null parameter object throws InvalidAlgorithmParameterException.
    // The expectations are source-level expectations under the rules.
    // =========================================================================

    /**
     * 21. Locally constructed specification - NO ISSUE.
     * preparedHMAC is ensured by the constructor and generatedKey by the
     * key helper. Intentionally runtime-invalid with SunJCE.
     */
    public byte[] test21LocalSpecification(byte[] message)
            throws GeneralSecurityException {
        HMACParameterSpec specification = new HMACParameterSpec(256);
        SecretKey key = newHmacKey();

        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(key, specification);

        return mac.doFinal(message);
    }

    /**
     * 22. Specification passed through an interface alias and a forwarding
     * helper - NO ISSUE. The predicate follows the same object.
     * Intentionally runtime-invalid with SunJCE.
     */
    public byte[] test22InterfaceAliasThroughHelper(byte[] message)
            throws GeneralSecurityException {
        HMACParameterSpec concreteSpecification = new HMACParameterSpec(256);
        AlgorithmParameterSpec specification = forwardSpecification(concreteSpecification);
        SecretKey key = newHmacKey();

        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(key, specification);

        return mac.doFinal(message);
    }

    /**
     * 23. Specification constructed in a factory helper - NO ISSUE.
     * Intentionally runtime-invalid with SunJCE.
     */
    public byte[] test23SpecificationFromFactoryHelper(byte[] message)
            throws GeneralSecurityException {
        HMACParameterSpec specification = fullLengthSpecificationFromHelper();
        SecretKey key = newHmacKey();

        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(key, specification);

        return mac.doFinal(message);
    }

    /**
     * 24. Specification stored in a field and consumed in a helper - NO ISSUE.
     * The actual init call is inside macUsingStoredParameters().
     * Intentionally runtime-invalid with SunJCE.
     */
    public byte[] test24FieldAndConsumerHelper(byte[] message)
            throws GeneralSecurityException {
        SpecificationHolder holder = new SpecificationHolder();
        holder.specification = new HMACParameterSpec(256);

        return macUsingStoredParameters(holder, message);
    }

    /**
     * 25. One-bit specification satisfies the consumer requirement - NO ISSUE.
     * RULE GAP. preparedHMAC carries no information about the length.
     * Intentionally runtime-invalid with SunJCE.
     */
    public byte[] test25WeakSpecificationSatisfiesConsumer(byte[] message)
            throws GeneralSecurityException {
        HMACParameterSpec specification = new HMACParameterSpec(1);
        SecretKey key = newHmacKey();

        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(key, specification);

        return mac.doFinal(message);
    }

    /**
     * 26. One specification shared by two independent Mac objects - NO ISSUE.
     * The holder is immutable; reuse is not restricted by either rule.
     * Intentionally runtime-invalid with SunJCE.
     */
    public byte[][] test26SpecificationSharedByTwoMacs(byte[] message)
            throws GeneralSecurityException {
        HMACParameterSpec specification = new HMACParameterSpec(256);
        SecretKey firstKey = newHmacKey();
        SecretKey secondKey = newHmacKey();

        Mac first = Mac.getInstance("HmacSHA256");
        first.init(firstKey, specification);
        byte[] firstTag = first.doFinal(message);

        Mac second = Mac.getInstance("HmacSHA256");
        second.init(secondKey, specification);
        byte[] secondTag = second.doFinal(message);

        return new byte[][] {firstTag, secondTag};
    }

    /**
     * 27. Unproven external specification - ISSUE.
     * Missing analyzer provenance does not prove the specification is weak.
     * The finding belongs to init(), not to the parameter declaration.
     * Intentionally runtime-invalid with SunJCE.
     */
    public byte[] test27UnprovenExternalSpecification(
            HMACParameterSpec externalSpecification, byte[] message)
            throws GeneralSecurityException {
        SecretKey key = newHmacKey();

        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(key, externalSpecification); // CC: GENERAL/ImproperGenerated

        return mac.doFinal(message);
    }

    /**
     * 28. Explicit null parameters - ISSUE.
     * This is the runtime-valid two-argument call: SunJCE accepts null and
     * computes a regular HMAC. No preparedHMAC exists for the null argument.
     */
    public byte[] test28NullParameters(byte[] message)
            throws GeneralSecurityException {
        SecretKey key = newHmacKey();

        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(key, (AlgorithmParameterSpec) null); // CC: GENERAL/ImproperGenerated

        return mac.doFinal(message);
    }

    /**
     * 29. One-argument initialization without parameters - NO ISSUE.
     * init(key) binds no params object, so preparedHMAC is not requested.
     * Runtime-valid. Contrast with fixture 28.
     */
    public byte[] test29InitializationWithoutParameters(byte[] message)
            throws GeneralSecurityException {
        SecretKey key = newHmacKey();

        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(key);

        return mac.doFinal(message);
    }

    /**
     * 30. Parameter object of an unrelated type - ISSUE.
     * The application-defined specification has no rule and therefore
     * cannot carry preparedHMAC. Intentionally runtime-invalid with SunJCE.
     */
    public byte[] test30UnrelatedParameterType(byte[] message)
            throws GeneralSecurityException {
        AlgorithmParameterSpec unrelatedParameters = new UnrelatedParameters();
        SecretKey key = newHmacKey();

        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(key, unrelatedParameters); // CC: GENERAL/ImproperGenerated

        return mac.doFinal(message);
    }

    /**
     * 31. Conditional source: unproven external versus local - NO ISSUE.
     * COVERAGE GAP. The predicate check is per call site, not per path: the
     * locally constructed specification ensures preparedHMAC at init(),
     * which also covers the external path. Contrast with fixture 27.
     * Intentionally runtime-invalid with SunJCE.
     */
    public byte[] test31ConditionalSpecificationSource(
            HMACParameterSpec externalSpecification, boolean useExternal, byte[] message)
            throws GeneralSecurityException {
        HMACParameterSpec specification = useExternal
                ? externalSpecification
                : new HMACParameterSpec(256);
        SecretKey key = newHmacKey();

        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(key, specification);

        return mac.doFinal(message);
    }

    /**
     * 32. Unproven specification passed to a consumer helper - ISSUE.
     * The CC annotation is on the actual init() inside that helper,
     * not on this ordinary Java helper invocation.
     * Intentionally runtime-invalid with SunJCE.
     */
    public byte[] test32UnprovenSpecificationConsumedInHelper(
            HMACParameterSpec externalSpecification, byte[] message)
            throws GeneralSecurityException {
        return macUsingUnprovenParameters(externalSpecification, message);
    }

    /**
     * 33. Proven specification with an unproven external key - ISSUE.
     * The finding concerns the key argument only; preparedHMAC is ensured.
     * Supplying the specification does not supply generatedKey.
     * Intentionally runtime-invalid with SunJCE.
     */
    public byte[] test33ProvenSpecificationUnprovenKey(
            SecretKey externalKey, byte[] message)
            throws GeneralSecurityException {
        HMACParameterSpec specification = new HMACParameterSpec(256);

        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(externalKey, specification); // CC: KEY_MATERIAL/ImproperGenerated

        return mac.doFinal(message);
    }

    /**
     * 34. Unproven specification and unproven key together - ISSUE.
     * Both required predicates are missing at the same call. The two
     * findings have different rule kinds and are listed together.
     * Intentionally runtime-invalid with SunJCE.
     */
    public byte[] test34UnprovenSpecificationAndKey(
            SecretKey externalKey, HMACParameterSpec externalSpecification, byte[] message)
            throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(externalKey, externalSpecification); // CC: KEY_MATERIAL/ImproperGenerated, GENERAL/ImproperGenerated

        return mac.doFinal(message);
    }

    // =========================================================================
    // HELPERS - NOT ADDITIONAL NUMBERED FIXTURES
    // =========================================================================

    /** Supplies generatedKey provenance; Init is optional for KeyGenerator. */
    private static SecretKey newHmacKey()
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("HmacSHA256");
        return generator.generateKey();
    }

    private static int tagBytesFromHelper() {
        return 32;
    }

    /** Factory location for fixtures 18 and 23. */
    private static HMACParameterSpec fullLengthSpecificationFromHelper() {
        return new HMACParameterSpec(256);
    }

    /**
     * Specification-forwarding helper for fixture 22 - NO ISSUE.
     * Does not inspect, validate, or replace the specification.
     */
    private static AlgorithmParameterSpec forwardSpecification(
            AlgorithmParameterSpec specification) {
        return specification;
    }

    /** Constructed-parameter consumer location for fixture 24 - NO ISSUE. */
    private static byte[] macUsingStoredParameters(
            SpecificationHolder holder, byte[] message)
            throws GeneralSecurityException {
        SecretKey key = newHmacKey();

        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(key, holder.specification);

        return mac.doFinal(message);
    }

    /** Actual expected finding location for fixture 32. */
    private static byte[] macUsingUnprovenParameters(
            HMACParameterSpec unprovenSpecification, byte[] message)
            throws GeneralSecurityException {
        SecretKey key = newHmacKey();

        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(key, unprovenSpecification); // CC: GENERAL/ImproperGenerated

        return mac.doFinal(message);
    }

    /** Application-defined parameter type without any rule. */
    private static final class UnrelatedParameters implements AlgorithmParameterSpec {
    }

    private static final class LengthConfiguration {
        private int outputLength;
    }

    private static final class SpecificationHolder {
        private HMACParameterSpec specification;
    }
}