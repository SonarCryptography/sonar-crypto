package com.example.crypto;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Random;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * 50 static-analysis source fixtures for javax.crypto.spec.GCMParameterSpec.
 *
 * These are source fixtures, not a runnable JUnit suite.
 * DO NOT use the intentionally invalid cases in production.
 *
 * Target: Java 17.
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Inspected rules:
 * - JavaCryptographicArchitecture/src/GCMParameterSpec.crysl
 * - JavaCryptographicArchitecture/src/SecureRandom.crysl
 * - JavaCryptographicArchitecture/src/Cipher.crysl (section 6 only)
 * - JavaCryptographicArchitecture/src/KeyGenerator.crysl (section 6 only)
 * The plugin scans with the JCA-BouncyCastle-JCA bundle. Its GCMParameterSpec
 * rule is identical, and the other three rules differ only in algorithm
 * allowlists that these fixtures do not touch.
 *
 * GCMParameterSpec rule:
 * - Models GCMParameterSpec(int tagLen, byte[] src).
 * - Models GCMParameterSpec(int tagLen, byte[] src, int offset, int len).
 * - ORDER: Con. Construction alone completes the modeled lifecycle.
 * - CONSTRAINTS: tagLen in {96, 104, 112, 120, 128};
 *   length[src] >= offset + len; offset >= 0; len > 0.
 * - REQUIRES: randomized[src] at construction.
 * - ENSURES: preparedGCM[this].
 * - Does not model getIV() or getTLen().
 *
 * SecureRandom rule, as far as these fixtures depend on it:
 * - ENSURES randomized[bytes] after nextBytes(bytes) and
 *   randomized[genSeed] after genSeed = generateSeed(_).
 * - REQUIRES randomized for every seed passed to setSeed or the seeding
 *   constructor. A SecureRandom violating this ensures nothing.
 * - new SecureRandom() and getInstanceStrong() are both modeled creations.
 *
 * Cipher rule, as far as section 6 depends on it:
 * - REQUIRES preparedGCM[paramSpec] at init(encmode, key, paramSpec) when
 *   the transformation's mode is GCM.
 *
 * Rule/API distinctions:
 * - tagLen is the tag length in bits. The JCA constructor only rejects
 *   negative values; SunJCE rejects every value outside the rule's set at
 *   Cipher.init.
 * - The range constraints only bind for the four-argument constructor. The
 *   two-argument constructor has no offset or len to compare.
 * - len > 0 forbids an empty IV range. The JCA constructor accepts len == 0.
 * - The rule does not constrain the IV length otherwise and does not model
 *   nonce uniqueness. randomized expresses origin, not freshness.
 * - randomized is established by the SecureRandom rule only. Zero-filled,
 *   hardcoded, java.util.Random, counter-based, externally supplied and
 *   copied arrays all lack it, whether or not they are safe in context.
 * - Nothing invalidates randomized once established. Overwriting or reusing
 *   a randomized array is not detected.
 * - getIV() returns a copy. The copy is a new array without provenance.
 *
 * Converter distinctions:
 * - Violated tagLen constraint -> GENERAL/InvalidValue with the value. The
 *   variable name tagLen selects no more specific rule kind.
 * - tagLen that cannot be resolved to a constant -> GENERAL/Undefined.
 * - Missing randomized[src] -> KEY_MATERIAL/ImproperGenerated at the
 *   GCMParameterSpec constructor.
 * - Violated range comparisons -> GENERAL/Undefined.
 * - Range operands that cannot be resolved to constants are reported as
 *   imprecise extractions, which also convert to GENERAL/Undefined.
 * - Missing preparedGCM -> GENERAL/ImproperGenerated at Cipher.init. The
 *   rule kind follows the predicate name, so it differs from the
 *   KEY_MATERIAL kind of a missing randomized predicate.
 * - A GCMParameterSpec with any constraint or predicate finding does not
 *   ensure preparedGCM. The finding then repeats at a consuming Cipher.init.
 *
 * Analysis assumptions:
 * - Application-level analysis; JDK implementation bodies are not analyzed.
 * - Each numbered method is an independent fixture entry point.
 * - Supplied byte arrays are non-null unless a fixture states otherwise.
 * - External arrays, SecureRandom and GCMParameterSpec arguments are usable
 *   at runtime, but deliberately lack analyzer-proven provenance.
 * - Helpers are analyzed in their callers' contexts.
 * - A predicate check is per call site, not per path (fixture 27).
 * - Four-argument NO ISSUE fixtures use constant offsets and lengths and
 *   locally allocated constant-size arrays, so every comparison operand is
 *   resolvable.
 *
 * ISSUE means at least one expected CC finding in the fixture.
 * NO ISSUE means no expected finding under the inspected rules.
 * Neither label is a general runtime or security guarantee. COVERAGE GAP
 * marks NO ISSUE fixtures whose code is nevertheless unsafe or invalid.
 *
 * CC annotations identify the expected findings on their source lines.
 * Conditional labels apply only to the stated path.
 *
 * Validation:
 * - Compiled with javac --release 17. Every fixture was executed on OpenJDK
 *   21 with SunJCE to confirm the runtime behavior stated in its comment.
 * - Expected findings were derived from the pinned .crysl files, from the
 *   CryptoAnalysis and Boomerang sources pinned by the sonar-crypto
 *   repository, and from the plugin's error converter.
 * - The analysis engine and the plugin's own Maven/SonarQube test were NOT
 *   run on these fixtures.
 */
public class GCMParameterSpecTests {

    private static final int TAG_LENGTH_BYTES = 16;

    // =========================================================================
    // SECTION 1: BASE CASES - VALID CONSTRUCTION AND GETTERS
    // =========================================================================

    /** 01. Two-argument constructor, 128-bit tag, random 12-byte IV - NO ISSUE. */
    public GCMParameterSpec test01TwoArgumentConstructor() {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);

        return new GCMParameterSpec(128, iv);
    }

    /**
     * 02. Every other allowed tag length - NO ISSUE.
     * 120, 112, 104 and 96 bits complete the rule's allowlist.
     * Each object receives its own random IV.
     */
    public GCMParameterSpec[] test02OtherAllowedTagLengths() {
        SecureRandom random = new SecureRandom();
        byte[] first = new byte[12];
        byte[] second = new byte[12];
        byte[] third = new byte[12];
        byte[] fourth = new byte[12];

        random.nextBytes(first);
        random.nextBytes(second);
        random.nextBytes(third);
        random.nextBytes(fourth);

        return new GCMParameterSpec[] {
                new GCMParameterSpec(120, first),
                new GCMParameterSpec(112, second),
                new GCMParameterSpec(104, third),
                new GCMParameterSpec(96, fourth)
        };
    }

    /**
     * 03. Four-argument constructor with an IV inside a larger buffer -
     * NO ISSUE. Offset eight plus length 12 fits in the 32-byte buffer.
     */
    public GCMParameterSpec test03FourArgumentConstructor() {
        byte[] buffer = new byte[32];
        new SecureRandom().nextBytes(buffer);

        return new GCMParameterSpec(128, buffer, 8, 12);
    }

    /**
     * 04. Four-argument constructor over the whole buffer - NO ISSUE.
     * The length operand resolves to the local constant allocation size 12.
     * Contrast with the caller-supplied buffer in fixture 36.
     */
    public GCMParameterSpec test04WholeBufferRange() {
        byte[] buffer = new byte[12];
        new SecureRandom().nextBytes(buffer);

        return new GCMParameterSpec(128, buffer, 0, buffer.length);
    }

    /**
     * 05. IV returned by SecureRandom.generateSeed - NO ISSUE.
     * The SecureRandom rule ensures randomized for the returned array.
     */
    public GCMParameterSpec test05IvFromGenerateSeed() {
        SecureRandom random = new SecureRandom();
        byte[] iv = random.generateSeed(12);

        return new GCMParameterSpec(128, iv);
    }

    /**
     * 06. IV filled by SecureRandom.getInstanceStrong() - NO ISSUE.
     * The strong instance may block while it gathers entropy.
     */
    public GCMParameterSpec test06IvFromStrongSecureRandom()
            throws GeneralSecurityException {
        SecureRandom random = SecureRandom.getInstanceStrong();
        byte[] iv = new byte[12];
        random.nextBytes(iv);

        return new GCMParameterSpec(128, iv);
    }

    /**
     * 07. Getters after construction - NO ISSUE.
     * getTLen() and getIV() are unmodeled and may be called in any order.
     */
    public int test07GettersAfterConstruction() {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);

        GCMParameterSpec parameters = new GCMParameterSpec(128, iv);

        return parameters.getTLen() + parameters.getIV().length;
    }

    /**
     * 08. Construct and discard - NO ISSUE.
     * ORDER Con requires no getter and no consumer.
     */
    public void test08ConstructionWithoutFurtherCalls() {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);

        GCMParameterSpec unused = new GCMParameterSpec(128, iv);
    }

    // =========================================================================
    // SECTION 2: EDGE CASES - THE TAG-LENGTH CONSTRAINT
    //
    // Every IV in this section is random, so the tag length is the only
    // possible finding.
    // =========================================================================

    /**
     * 09. Truncated 64-bit tag - ISSUE.
     * The constructor accepts it; SunJCE rejects it at Cipher.init.
     */
    public GCMParameterSpec test09TruncatedTagLength() {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);

        return new GCMParameterSpec(64, iv); // CC: GENERAL/InvalidValue "64"
    }

    /**
     * 10. Tag length given in bytes instead of bits - ISSUE.
     * 16 is the byte count of a 128-bit tag. The constructor expects bits.
     */
    public GCMParameterSpec test10TagLengthInBytes() {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);

        return new GCMParameterSpec(16, iv); // CC: GENERAL/InvalidValue "16"
    }

    /**
     * 11. Zero tag length - ISSUE.
     * The constructor accepts zero; it would mean no authentication at all.
     */
    public GCMParameterSpec test11ZeroTagLength() {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);

        return new GCMParameterSpec(0, iv); // CC: GENERAL/InvalidValue "0"
    }

    /**
     * 12. Negative tag length - ISSUE.
     * Intentionally runtime-invalid: IllegalArgumentException.
     */
    public GCMParameterSpec test12NegativeTagLength() {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);

        return new GCMParameterSpec(-1, iv); // CC: GENERAL/InvalidValue "-1"
    }

    /**
     * 13. Tag length above the 128-bit maximum - ISSUE.
     * The rule is an allowlist, not a minimum. 136 is a multiple of eight,
     * but GCM defines no tag longer than its 128-bit block.
     */
    public GCMParameterSpec test13TagLengthAboveMaximum() {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);

        return new GCMParameterSpec(136, iv); // CC: GENERAL/InvalidValue "136"
    }

    /**
     * 14. Tag length written as a compile-time constant expression -
     * NO ISSUE. The compiler folds TAG_LENGTH_BYTES * 8 to the literal 128.
     */
    public GCMParameterSpec test14TagLengthFromConstantExpression() {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);

        return new GCMParameterSpec(TAG_LENGTH_BYTES * 8, iv);
    }

    /**
     * 15. Disallowed tag length returned by a helper - ISSUE.
     * The finding belongs to the constructor that consumes the value.
     * Exercises interprocedural extraction of a constrained argument.
     */
    public GCMParameterSpec test15TagLengthReturnedByHelper() {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        int tagLength = truncatedTagLength();

        return new GCMParameterSpec(tagLength, iv); // CC: GENERAL/InvalidValue "64"
    }

    /**
     * 16. Branch selects an allowed or a disallowed tag length - ISSUE.
     * The finding applies only when useTruncatedTag is true.
     */
    public GCMParameterSpec test16ConditionalTagLength(boolean useTruncatedTag) {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        int tagLength;

        if (useTruncatedTag) {
            tagLength = 64;
        } else {
            tagLength = 128;
        }

        return new GCMParameterSpec(tagLength, iv); // CC: GENERAL/InvalidValue "64"
    }

    /**
     * 17. Caller-supplied tag length - ISSUE.
     * The value enters through a parameter, so the constraint cannot be
     * evaluated and is reported as an imprecise extraction.
     * This is an analysis-precision finding, not proof of an invalid length.
     */
    public GCMParameterSpec test17CallerSuppliedTagLength(int tagLength) {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);

        return new GCMParameterSpec(tagLength, iv); // CC: GENERAL/Undefined
    }

    // =========================================================================
    // SECTION 3: EDGE CASES - IV PROVENANCE (randomized[src])
    //
    // Every tag length in this section is 128, and only the two-argument
    // constructor is used, so provenance is the only possible finding.
    // =========================================================================

    /**
     * 18. All-zero IV - ISSUE.
     * A freshly allocated array was never filled by a SecureRandom.
     */
    public GCMParameterSpec test18AllZeroIv() {
        byte[] iv = new byte[12];

        return new GCMParameterSpec(128, iv); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /** 19. Hardcoded IV bytes - ISSUE. */
    public GCMParameterSpec test19HardcodedIv() {
        byte[] iv = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};

        return new GCMParameterSpec(128, iv); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 20. Deterministic counter nonce - ISSUE.
     * A unique counter is an accepted way to build GCM nonces, but it has no
     * randomized provenance. This is a rule-policy distinction, not a claim
     * that counter nonces are insecure.
     */
    public GCMParameterSpec test20CounterNonce(long messageCounter) {
        byte[] iv = ByteBuffer.allocate(12).putLong(4, messageCounter).array();

        return new GCMParameterSpec(128, iv); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /** 21. IV filled by java.util.Random instead of SecureRandom - ISSUE. */
    public GCMParameterSpec test21IvFromJavaUtilRandom() {
        byte[] iv = new byte[12];
        new Random().nextBytes(iv);

        return new GCMParameterSpec(128, iv); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 22. Caller-supplied IV lacks analyzer-proven randomized - ISSUE.
     * Missing provenance is not proof that the supplied IV is weak. A
     * decrypting party always receives its IV this way; see fixture 48.
     */
    public GCMParameterSpec test22UnprovenExternalIv(byte[] externalIv) {
        return new GCMParameterSpec(128, externalIv); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 23. Null IV - ISSUE.
     * No predicate exists for null.
     * Intentionally runtime-invalid: IllegalArgumentException.
     */
    public GCMParameterSpec test23NullIv() {
        return new GCMParameterSpec(128, null); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 24. IV filled by an externally supplied SecureRandom - ISSUE.
     * The generator's creation is not visible, so it is not tracked and
     * ensures nothing. Merely having type SecureRandom is not provenance.
     */
    public GCMParameterSpec test24IvFromUnprovenExternalRandom(SecureRandom externalRandom) {
        byte[] iv = new byte[12];
        externalRandom.nextBytes(iv);

        return new GCMParameterSpec(128, iv); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 25. IV filled by a SecureRandom that was given a constant seed - ISSUE.
     * setSeed requires randomized for its argument. The SecureRandom fails
     * that requirement and therefore ensures nothing for the array it fills.
     * No claim about the predictability of the runtime output is made.
     */
    public GCMParameterSpec test25IvFromConstantSeededRandom() {
        SecureRandom random = new SecureRandom();
        random.setSeed(42L); // CC: KEY_MATERIAL/ImproperGenerated

        byte[] iv = new byte[12];
        random.nextBytes(iv);

        return new GCMParameterSpec(128, iv); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 26. IV copied out of an existing parameter object - ISSUE.
     * getIV() returns a new array inside JDK code, which carries no
     * predicate. The first object has no finding. Rewrapping also reuses
     * the nonce, which the rule does not model.
     */
    public GCMParameterSpec test26IvCopiedFromExistingParameters() {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);

        GCMParameterSpec original = new GCMParameterSpec(128, iv);

        return new GCMParameterSpec(128, original.getIV()); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 27. Conditional IV source: unproven external versus local random -
     * NO ISSUE. COVERAGE GAP. The predicate check is per call site, not per
     * path: the locally randomized array ensures randomized at the
     * constructor, which also covers the external-IV path.
     * Contrast with fixture 22.
     */
    public GCMParameterSpec test27ConditionalIvSource(byte[] externalIv, boolean useExternal) {
        byte[] localIv = new byte[12];
        new SecureRandom().nextBytes(localIv);

        byte[] iv = useExternal
                ? externalIv
                : localIv;

        return new GCMParameterSpec(128, iv);
    }

    /**
     * 28. Random IV overwritten with zeros before construction - NO ISSUE.
     * COVERAGE GAP. Nothing invalidates randomized once it is established,
     * so the all-zero content goes unnoticed. Contrast with fixture 18.
     */
    public GCMParameterSpec test28RandomIvOverwrittenWithZeros() {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        Arrays.fill(iv, (byte) 0);

        return new GCMParameterSpec(128, iv);
    }

    /**
     * 29. One random IV used for two parameter objects - NO ISSUE.
     * COVERAGE GAP. randomized expresses origin, not uniqueness. Encrypting
     * twice under one key with these objects repeats the nonce.
     */
    public GCMParameterSpec[] test29SameIvForTwoParameterObjects() {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);

        GCMParameterSpec first = new GCMParameterSpec(128, iv);
        GCMParameterSpec second = new GCMParameterSpec(128, iv);

        return new GCMParameterSpec[] {first, second};
    }

    /**
     * 30. Random one-byte IV - NO ISSUE.
     * COVERAGE GAP. The two-argument constructor has no length constraint.
     * A one-byte IV leaves only 256 distinct nonces. SunJCE accepts it.
     */
    public GCMParameterSpec test30OneByteIv() {
        byte[] iv = new byte[1];
        new SecureRandom().nextBytes(iv);

        return new GCMParameterSpec(128, iv);
    }

    // =========================================================================
    // SECTION 4: EDGE CASES - RANGE CONSTRAINTS OF THE FOUR-ARGUMENT CONSTRUCTOR
    //
    // Unless stated otherwise, the 16-byte buffer is random and the tag
    // length is 128, so the range is the only possible finding.
    // =========================================================================

    /**
     * 31. Range ends exactly at the end of the buffer - NO ISSUE.
     * Four plus 12 equals 16, and the comparison is non-strict.
     * Contrast with fixture 35.
     */
    public GCMParameterSpec test31RangeEndsExactlyAtBufferEnd() {
        byte[] buffer = new byte[16];
        new SecureRandom().nextBytes(buffer);

        return new GCMParameterSpec(128, buffer, 4, 12);
    }

    /**
     * 32. Negative offset - ISSUE.
     * Only offset >= 0 fails: offset + len is 11 and len is positive.
     * Intentionally runtime-invalid: IllegalArgumentException.
     */
    public GCMParameterSpec test32NegativeOffset() {
        byte[] buffer = new byte[16];
        new SecureRandom().nextBytes(buffer);

        return new GCMParameterSpec(128, buffer, -1, 12); // CC: GENERAL/Undefined
    }

    /**
     * 33. Zero length - ISSUE.
     * The JCA constructor accepts it and stores an empty IV; len > 0 fails.
     * SunJCE rejects the empty IV at Cipher.init.
     */
    public GCMParameterSpec test33ZeroLength() {
        byte[] buffer = new byte[16];
        new SecureRandom().nextBytes(buffer);

        return new GCMParameterSpec(128, buffer, 0, 0); // CC: GENERAL/Undefined
    }

    /**
     * 34. Negative length - ISSUE.
     * Only len > 0 fails: offset is valid and 16 >= 0 + (-1) holds.
     * Intentionally runtime-invalid: IllegalArgumentException.
     */
    public GCMParameterSpec test34NegativeLength() {
        byte[] buffer = new byte[16];
        new SecureRandom().nextBytes(buffer);

        return new GCMParameterSpec(128, buffer, 0, -1); // CC: GENERAL/Undefined
    }

    /**
     * 35. Range exceeds the buffer - ISSUE.
     * Only length[src] >= offset + len fails: eight plus 12 exceeds 16.
     * Intentionally runtime-invalid: IllegalArgumentException.
     */
    public GCMParameterSpec test35RangeExceedsBuffer() {
        byte[] buffer = new byte[16];
        new SecureRandom().nextBytes(buffer);

        return new GCMParameterSpec(128, buffer, 8, 12); // CC: GENERAL/Undefined
    }

    /**
     * 36. Range of a caller-supplied buffer that is randomized locally -
     * ISSUE. randomized is established by the local nextBytes call, but the
     * array enters through a parameter, so length[src] cannot be resolved
     * and the comparison is reported as an imprecise extraction.
     * This is an analysis-precision finding, not proof of an invalid range.
     * Assume the buffer holds at least 12 bytes at runtime.
     */
    public GCMParameterSpec test36RandomizedCallerSuppliedBuffer(byte[] buffer) {
        new SecureRandom().nextBytes(buffer);

        return new GCMParameterSpec(128, buffer, 0, 12); // CC: GENERAL/Undefined
    }

    /**
     * 37. Range of an unproven caller-supplied buffer - ISSUE.
     * Two independent findings on one line: the array lacks randomized, and
     * its length cannot be resolved. Contrast with fixtures 22 and 36.
     * Assume the buffer holds at least 12 bytes at runtime.
     */
    public GCMParameterSpec test37UnprovenCallerSuppliedBuffer(byte[] externalBuffer) {
        return new GCMParameterSpec(128, externalBuffer, 0, 12); // CC: KEY_MATERIAL/ImproperGenerated, GENERAL/Undefined
    }

    /**
     * 38. Invalid offset returned by a helper - ISSUE.
     * The finding belongs to the constructor, not the helper invocation.
     * Intentionally runtime-invalid: IllegalArgumentException.
     */
    public GCMParameterSpec test38InvalidOffsetReturnedByHelper() {
        byte[] buffer = new byte[16];
        new SecureRandom().nextBytes(buffer);
        int offset = negativeOffset();

        return new GCMParameterSpec(128, buffer, offset, 12); // CC: GENERAL/Undefined
    }

    // =========================================================================
    // SECTION 5: COMPLEX CASES - HELPERS, FIELDS AND CONTROL FLOW
    // =========================================================================

    /**
     * 39. Random IV created in a helper and wrapped by its caller - NO ISSUE.
     * randomized follows the array out of the helper.
     */
    public GCMParameterSpec test39IvReturnedByHelper() {
        byte[] iv = freshIv();

        return new GCMParameterSpec(128, iv);
    }

    /**
     * 40. Parameter object created in a helper and read by its caller -
     * NO ISSUE. Returning the object is not an incomplete lifecycle.
     */
    public int test40ParametersReturnedByHelper() {
        GCMParameterSpec parameters = freshParameters();

        return parameters.getTLen();
    }

    /**
     * 41. Unproven IV wrapped inside a helper - ISSUE.
     * The annotation is inside wrapWithoutProvenance(), on the constructor,
     * rather than on this ordinary helper invocation.
     */
    public GCMParameterSpec test41UnprovenIvThroughHelper(byte[] externalIv) {
        return wrapWithoutProvenance(externalIv);
    }

    /**
     * 42. Random IV stored in a fresh holder field before construction -
     * NO ISSUE. Field storage neither removes nor adds provenance.
     */
    public GCMParameterSpec test42FieldStoredRandomIv() {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);

        IvHolder holder = new IvHolder();
        holder.iv = iv;

        return new GCMParameterSpec(128, holder.iv);
    }

    /**
     * 43. Unproven IV stored in a fresh holder field - ISSUE.
     * Assignment to a field does not establish randomized.
     * Contrast with fixture 42.
     */
    public GCMParameterSpec test43FieldStoredUnprovenIv(byte[] externalIv) {
        IvHolder holder = new IvHolder();
        holder.iv = externalIv;

        return new GCMParameterSpec(128, holder.iv); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 44. Fresh IV and parameter object in each loop iteration - NO ISSUE.
     * Zero iterations create no object. One SecureRandom may fill any
     * number of arrays.
     */
    public GCMParameterSpec[] test44FreshParametersPerIteration(int count) {
        GCMParameterSpec[] result = new GCMParameterSpec[Math.max(count, 0)];
        SecureRandom random = new SecureRandom();

        for (int i = 0; i < count; i++) {
            byte[] iv = new byte[12];
            random.nextBytes(iv);

            result[i] = new GCMParameterSpec(128, iv);
        }

        return result;
    }

    /**
     * 45. Approved object conditionally replaced by one with a truncated
     * tag - ISSUE. The finding belongs to the replacement constructor, not
     * to the first constructor or the return.
     */
    public GCMParameterSpec test45ConditionalReplacementWithTruncatedTag(boolean replace) {
        SecureRandom random = new SecureRandom();
        byte[] firstIv = new byte[12];
        byte[] secondIv = new byte[12];
        random.nextBytes(firstIv);
        random.nextBytes(secondIv);

        GCMParameterSpec parameters = new GCMParameterSpec(128, firstIv);

        if (replace) {
            parameters = new GCMParameterSpec(64, secondIv); // CC: GENERAL/InvalidValue "64"
        }

        return parameters;
    }

    // =========================================================================
    // SECTION 6: preparedGCM PROPAGATION TO Cipher
    //
    // Every fixture generates a 256-bit AES key with KeyGenerator and runs
    // each Cipher through Get, Init, doFinal(input), so the Ciphers and the
    // key have no finding of their own.
    // =========================================================================

    /**
     * 46. Approved parameters consumed by an AES-GCM encryption - NO ISSUE.
     * Construction supplies preparedGCM for the Cipher.init requirement.
     */
    public byte[] test46ApprovedParametersForEncryption(byte[] plaintext)
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        SecretKey key = generator.generateKey();

        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        GCMParameterSpec parameters = new GCMParameterSpec(128, iv);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, parameters);

        return cipher.doFinal(plaintext);
    }

    /**
     * 47. All-zero IV propagates to the consuming Cipher - ISSUE.
     * The constructor lacks randomized. The object therefore does not
     * ensure preparedGCM, which surfaces again at Cipher.init.
     */
    public byte[] test47FixedIvPropagatesToCipher(byte[] plaintext)
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        SecretKey key = generator.generateKey();

        byte[] iv = new byte[12];
        GCMParameterSpec parameters = new GCMParameterSpec(128, iv); // CC: KEY_MATERIAL/ImproperGenerated

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, parameters); // CC: GENERAL/ImproperGenerated

        return cipher.doFinal(plaintext);
    }

    /**
     * 48. Round trip whose decrypting side rebuilds the parameters from the
     * transmitted IV - ISSUE.
     * The encrypting side is compliant. A receiver can only obtain the IV
     * as plain bytes, modeled here by the copy that getIV() returns. Those
     * bytes lack randomized, so the second constructor and the decrypting
     * Cipher.init both have findings.
     * This is correct JCA usage and returns the plaintext at runtime.
     */
    public byte[] test48DecryptionWithTransmittedIv(byte[] plaintext)
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        SecretKey key = generator.generateKey();

        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        GCMParameterSpec encryptionParameters = new GCMParameterSpec(128, iv);

        Cipher encryptor = Cipher.getInstance("AES/GCM/NoPadding");
        encryptor.init(Cipher.ENCRYPT_MODE, key, encryptionParameters);
        byte[] ciphertext = encryptor.doFinal(plaintext);

        byte[] transmittedIv = encryptionParameters.getIV();
        GCMParameterSpec decryptionParameters = new GCMParameterSpec(128, transmittedIv); // CC: KEY_MATERIAL/ImproperGenerated

        Cipher decryptor = Cipher.getInstance("AES/GCM/NoPadding");
        decryptor.init(Cipher.DECRYPT_MODE, key, decryptionParameters); // CC: GENERAL/ImproperGenerated

        return decryptor.doFinal(ciphertext);
    }

    /**
     * 49. One parameter object used for two encryptions under one key -
     * NO ISSUE. COVERAGE GAP. This repeats a key/nonce pair, which breaks
     * GCM. preparedGCM expresses approved origin, not per-encryption
     * freshness. Separate Cipher instances keep both lifecycles complete.
     */
    public byte[][] test49ParametersReusedForTwoEncryptions(byte[] firstPlaintext, byte[] secondPlaintext)
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        SecretKey key = generator.generateKey();

        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        GCMParameterSpec reusedParameters = new GCMParameterSpec(128, iv);

        Cipher first = Cipher.getInstance("AES/GCM/NoPadding");
        first.init(Cipher.ENCRYPT_MODE, key, reusedParameters);
        byte[] firstCiphertext = first.doFinal(firstPlaintext);

        Cipher second = Cipher.getInstance("AES/GCM/NoPadding");
        second.init(Cipher.ENCRYPT_MODE, key, reusedParameters);
        byte[] secondCiphertext = second.doFinal(secondPlaintext);

        return new byte[][] {firstCiphertext, secondCiphertext};
    }

    /**
     * 50. External parameter object lacks analyzer-proven preparedGCM -
     * ISSUE. No construction is visible, so the object is not tracked.
     * The finding belongs to the consuming Cipher.init call.
     * Assume a 128-bit tag and a fresh 12-byte IV at runtime.
     */
    public byte[] test50UnprovenExternalParameters(GCMParameterSpec externalParameters, byte[] plaintext)
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        SecretKey key = generator.generateKey();

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, externalParameters); // CC: GENERAL/ImproperGenerated

        return cipher.doFinal(plaintext);
    }

    // =========================================================================
    // HELPERS: NOT ADDITIONAL NUMBERED FIXTURES
    // =========================================================================

    /** Called only by fixture 15. */
    private static int truncatedTagLength() {
        return 64;
    }

    /** Called only by fixture 38. */
    private static int negativeOffset() {
        return -1;
    }

    /** Called only by fixture 39; its caller wraps the returned array. */
    private static byte[] freshIv() {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);

        return iv;
    }

    /** Called only by fixture 40. NO ISSUE: random IV and 128-bit tag. */
    private static GCMParameterSpec freshParameters() {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);

        return new GCMParameterSpec(128, iv);
    }

    /**
     * Called only by fixture 41, with an unproven array.
     * The finding belongs on the actual constructor invocation.
     */
    private static GCMParameterSpec wrapWithoutProvenance(byte[] iv) {
        return new GCMParameterSpec(128, iv); // CC: KEY_MATERIAL/ImproperGenerated
    }

    private static final class IvHolder {
        private byte[] iv;
    }
}