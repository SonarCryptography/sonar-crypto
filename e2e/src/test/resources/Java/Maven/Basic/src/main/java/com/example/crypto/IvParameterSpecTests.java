package com.example.crypto;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Arrays;
import java.util.Random;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;

/**
 * 47 static-analysis fixtures for javax.crypto.spec.IvParameterSpec.
 *
 * These are source fixtures, not a runnable JUnit suite.
 * DO NOT use the intentionally noncompliant cases in production.
 *
 * Target: Java 17.
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Inspected rule:
 * - JavaCryptographicArchitecture/src/IvParameterSpec.crysl
 *   (byte-identical to JCA-BouncyCastle-JCA/src/IvParameterSpec.crysl,
 *   the bundle that CryptoSensor loads).
 *
 * Supporting rules: SecureRandom, Cipher, KeyGenerator, SecretKey.
 *
 * The pinned IvParameterSpec rule:
 * - Models IvParameterSpec(iv) and IvParameterSpec(iv, offset, len).
 * - ORDER: Con, where Con is either constructor.
 * - CONSTRAINTS: length[iv] >= offset + len, offset >= 0, len > 0.
 *   They bind only the three-argument constructor; the one-argument
 *   constructor supplies neither offset nor len.
 * - REQUIRES: randomized[iv], for both constructors and regardless of
 *   whether the object is later used for encryption or decryption.
 * - ENSURES: preparedIV[this].
 * - Does not model getIV() and requires no subsequent use or cleanup.
 * - Has no IV-size, block-size, algorithm, or uniqueness constraint.
 *
 * Thus, preparedIV is a provenance predicate. It is not proof of a
 * correct IV length, of per-encryption uniqueness, or of the bytes that
 * the array holds when the constructor copies it.
 *
 * Where randomized comes from (pinned SecureRandom rule):
 * - nextBytes(bytes) ensures randomized[bytes].
 * - generateSeed(_) ensures randomized on its result.
 * - A SecureRandom whose own constraints or required predicates fail
 *   ensures nothing; that failure propagates to the constructor here.
 * - No other source is modeled: constants, java.util.Random, Strings,
 *   ByteBuffer contents, method parameters, and library copies of a
 *   randomized array all lack the predicate.
 *
 * Where preparedIV is consumed (pinned Cipher rule):
 * - Required for the parameter specification only when the mode is CTR,
 *   CTS, CFB or OFB and the operation mode is ENCRYPT_MODE.
 * - GCM requires preparedGCM instead; preparedIV does not satisfy it.
 * - CBC is outside the AES mode allowlist and outside that condition.
 *
 * Finding categories (repository converters):
 * - Missing randomized -> KEY_MATERIAL/ImproperGenerated.
 * - Missing preparedIV or preparedGCM -> GENERAL/ImproperGenerated.
 * - Violated comparison constraint -> GENERAL/Undefined.
 * - Comparison constraint that cannot be evaluated because a length or
 *   an integer could not be extracted -> GENERAL/Undefined as well.
 * - SecureRandom algorithm -> ALGORITHM/InvalidValue.
 * - Cipher mode -> MODE/InvalidValue.
 *
 * Analysis behavior relied upon, taken from the pinned sources
 * (CryptoAnalysis 2468bf9a, Boomerang 85251ebb):
 * - Every application method with a body is an entry point. Each numbered
 *   method is an independent fixture; no caller instantiates this class.
 * - Predicates follow object flow through locals, fields, calls and
 *   returns. JDK methods are not analyzed, so their results are new,
 *   predicate-free values.
 * - A required predicate counts as satisfied when a producer reaches the
 *   call on any path. Fixture 31 documents the resulting blind spot.
 * - Integer constraints are checked for every extracted value, so one
 *   violating branch is reported (fixture 38).
 * - Ground truth is matched per source line. Every statement containing
 *   a modeled call is therefore written on a single line.
 *
 * Assumptions:
 * - External byte arrays are non-null and long enough for the stated use,
 *   but deliberately lack analyzer-proven randomized provenance.
 * - Stock OpenJDK SUN and SunJCE providers where runtime behavior is noted.
 * - Private helpers are analyzed in their callers' contexts. The two
 *   helpers that wrap caller-supplied bytes each have exactly one caller.
 *
 * ISSUE means at least one CC finding is expected, in the fixture itself
 * or in the helper it names. NO ISSUE means no CC finding is expected
 * under the inspected rules. Neither label is a general runtime or
 * security guarantee; coverage gaps and runtime rejections are stated
 * separately from CC findings.
 *
 * Expectations were derived from the pinned rules, the pinned analysis
 * sources, and the upstream scanner tests for the same patterns. The file
 * was compiled with javac --release 17 and the runtime notes were checked
 * on OpenJDK 21. A scanner run was not performed.
 */
public class IvParameterSpecTests {

    /** Public constant bytes, used only as a deliberately static IV. */
    private static final byte[] STATIC_IV = {
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };

    /** Public constant text, used only as a deliberately static IV. */
    private static final String STATIC_IV_TEXT = "0123456789abcdef";

    /**
     * Used only by fixture 26. The instance is created in the implicit
     * constructor, which no analyzed method calls.
     */
    private final SecureRandom sharedRandom = new SecureRandom();

    // =========================================================================
    // SECTION 1: COMPLIANT CONSTRUCTION, GETTER AND ALIASES - 01-08
    // =========================================================================

    /**
     * 01. Fresh 16-byte IV filled by SecureRandom.nextBytes - NO ISSUE.
     * nextBytes ensures randomized on the array passed to the constructor.
     */
    public IvParameterSpec test01FreshIvFromSecureRandom() {
        byte[] iv = new byte[16];
        SecureRandom random = new SecureRandom();
        random.nextBytes(iv);

        return new IvParameterSpec(iv);
    }

    /**
     * 02. IV filled by a SecureRandom from getInstanceStrong - NO ISSUE.
     * This factory has no algorithm argument, so the SecureRandom algorithm
     * allowlist is not involved.
     */
    public IvParameterSpec test02FreshIvFromStrongInstance()
            throws NoSuchAlgorithmException {
        byte[] iv = new byte[16];
        SecureRandom random = SecureRandom.getInstanceStrong();
        random.nextBytes(iv);

        return new IvParameterSpec(iv);
    }

    /**
     * 03. IV bytes returned by SecureRandom.generateSeed - NO ISSUE.
     * The rule ensures randomized on the returned array, not only on arrays
     * filled by nextBytes.
     */
    public IvParameterSpec test03FreshIvFromGenerateSeed() {
        byte[] iv = new SecureRandom().generateSeed(16);

        return new IvParameterSpec(iv);
    }

    /**
     * 04. Ranged constructor inside a larger random buffer - NO ISSUE.
     * Offset eight plus length 16 fits in the 32-byte buffer.
     */
    public IvParameterSpec test04RangedConstructorInsideBuffer() {
        byte[] buffer = new byte[32];
        new SecureRandom().nextBytes(buffer);

        return new IvParameterSpec(buffer, 8, 16);
    }

    /**
     * 05. Ranged constructor at both exact boundaries - NO ISSUE.
     * (0, 16) and (15, 1) both give offset + len equal to the array length,
     * which the greater-or-equal comparison accepts.
     */
    public IvParameterSpec[] test05RangedConstructorExactBounds() {
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);

        IvParameterSpec wholeArray = new IvParameterSpec(iv, 0, 16);
        IvParameterSpec lastByte = new IvParameterSpec(iv, 15, 1);

        return new IvParameterSpec[] {wholeArray, lastByte};
    }

    /**
     * 06. Repeated getIV calls - NO ISSUE.
     * getIV is not a modeled event and does not advance or break ORDER Con.
     * It returns a fresh copy each time; this method returns true.
     */
    public boolean test06RepeatedGetterCalls() {
        IvParameterSpec parameters = freshIvParameters();

        byte[] first = parameters.getIV();
        byte[] second = parameters.getIV();

        return first != second && Arrays.equals(first, second);
    }

    /**
     * 07. Local alias, interface widening and cast back - NO ISSUE.
     * All references identify the same compliant object.
     */
    public boolean test07AliasesAndInterfaceWidening() {
        IvParameterSpec original = freshIvParameters();
        IvParameterSpec alias = original;
        AlgorithmParameterSpec generic = alias;
        IvParameterSpec recovered = (IvParameterSpec) generic;

        return recovered == original && recovered.getIV().length == 16;
    }

    /**
     * 08. Construct and discard - NO ISSUE.
     * Construction alone completes ORDER Con; no follow-up call is required.
     */
    public void test08ConstructAndDiscard() {
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);

        new IvParameterSpec(iv);
    }

    // =========================================================================
    // SECTION 2: COMPLIANT DATAFLOW AND CONTROL FLOW - 09-14
    // =========================================================================

    /**
     * 09. Random bytes produced in a helper, constructor in the caller -
     * NO ISSUE. randomized travels with the array through the return.
     */
    public IvParameterSpec test09IvBytesReturnedByHelper() {
        byte[] iv = freshIvBytes();

        return new IvParameterSpec(iv);
    }

    /**
     * 10. Random bytes produced here, constructor inside a helper - NO ISSUE.
     * wrapRandomizedBytes is called only from this fixture.
     */
    public IvParameterSpec test10ConstructionInHelper() {
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);

        return wrapRandomizedBytes(iv);
    }

    /**
     * 11. Randomized bytes stored in and read back from a holder field -
     * NO ISSUE. Field storage does not create a second array.
     * The array is stored after nextBytes, so the read is a forward alias.
     */
    public IvParameterSpec test11IvBytesStoredInField() {
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);

        IvHolder holder = new IvHolder();
        holder.bytes = iv;

        return new IvParameterSpec(holder.bytes);
    }

    /**
     * 12. A fresh array and specification in each loop iteration - NO ISSUE.
     * Zero iterations create no object. Every constructed object completes
     * its own lifecycle and receives its own randomized array.
     */
    public IvParameterSpec[] test12FreshIvPerLoopIteration(int count) {
        if (count < 0) {
            throw new IllegalArgumentException("count must not be negative");
        }

        SecureRandom random = new SecureRandom();
        IvParameterSpec[] specifications = new IvParameterSpec[count];

        for (int i = 0; i < count; i++) {
            byte[] iv = new byte[16];
            random.nextBytes(iv);
            specifications[i] = new IvParameterSpec(iv);
        }

        return specifications;
    }

    /**
     * 13. Both branches supply randomized bytes - NO ISSUE.
     * One branch uses generateSeed, the other nextBytes.
     */
    public IvParameterSpec test13BothBranchesRandomized(boolean useSeedGenerator) {
        byte[] iv;

        if (useSeedGenerator) {
            iv = new SecureRandom().generateSeed(16);
        } else {
            iv = new byte[16];
            new SecureRandom().nextBytes(iv);
        }

        return new IvParameterSpec(iv);
    }

    /**
     * 14. A static placeholder is overwritten before construction - NO ISSUE.
     * No IvParameterSpec is ever built from the discarded reference.
     */
    public IvParameterSpec test14PlaceholderOverwrittenBeforeConstruction() {
        byte[] iv = STATIC_IV;

        iv = freshIvBytes();

        return new IvParameterSpec(iv);
    }

    // =========================================================================
    // SECTION 3: MISSING randomized PROVENANCE - 15-30
    // =========================================================================

    /**
     * 15. All-zero IV: the array is allocated but never filled - ISSUE.
     */
    public IvParameterSpec test15AllZeroIv() {
        byte[] iv = new byte[16];

        return new IvParameterSpec(iv); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 16. Hardcoded IV read from a static final field - ISSUE.
     */
    public IvParameterSpec test16HardcodedStaticIv() {
        return new IvParameterSpec(STATIC_IV); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 17. Hardcoded IV from a local array literal - ISSUE.
     */
    public IvParameterSpec test17HardcodedLocalIv() {
        byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

        return new IvParameterSpec(iv); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 18. IV derived from a String constant - ISSUE.
     * Only randomized is missing. Unlike SecretKeySpec, this rule has no
     * neverTypeOf constraint, so no ForbiddenType finding is expected.
     */
    public IvParameterSpec test18IvFromStringConstant() {
        byte[] iv = STATIC_IV_TEXT.getBytes(StandardCharsets.UTF_8);

        return new IvParameterSpec(iv); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 19. IV filled by java.util.Random - ISSUE.
     * java.util.Random has no rule and therefore ensures nothing.
     */
    public IvParameterSpec test19IvFromJavaUtilRandom() {
        byte[] iv = new byte[16];
        new Random().nextBytes(iv);

        return new IvParameterSpec(iv); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 20. External bytes without analyzer-proven randomized - ISSUE.
     * Missing provenance is not proof that the supplied bytes are weak.
     */
    public IvParameterSpec test20UnprovenExternalIvBytes(byte[] externalIv) {
        return new IvParameterSpec(externalIv); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 21. Null IV - ISSUE.
     * A null argument carries no randomized predicate. The one-argument
     * constructor additionally throws NullPointerException at runtime.
     */
    public IvParameterSpec test21NullIv() {
        return new IvParameterSpec(null); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 22. Deterministic nonce-and-counter block - ISSUE.
     * A unique counter block can be a legitimate CTR input, but the rule
     * accepts randomized provenance only. This is a policy finding.
     */
    public IvParameterSpec test22DeterministicCounterBlock(long nonce, long counter) {
        byte[] counterBlock = ByteBuffer.allocate(16).putLong(nonce).putLong(counter).array();

        return new IvParameterSpec(counterBlock); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 23. The array is randomized only after construction - ISSUE.
     * The constructor copies the still all-zero array; the later nextBytes
     * call cannot change the specification. At the constructor, randomized
     * has not yet been established.
     */
    public IvParameterSpec test23RandomizationAfterConstruction() {
        byte[] iv = new byte[16];

        IvParameterSpec parameters = new IvParameterSpec(iv); // CC: KEY_MATERIAL/ImproperGenerated
        new SecureRandom().nextBytes(iv);

        return parameters;
    }

    /**
     * 24. IV drawn from a SecureRandom seeded with a constant - ISSUE.
     * setSeed requires a randomized seed. Its failure withholds randomized
     * from the generated bytes and so reaches the constructor.
     * No claim about the actual runtime output of this provider is made.
     */
    public IvParameterSpec test24PredictablySeededRandom() {
        SecureRandom random = new SecureRandom();
        random.setSeed(12345L); // CC: KEY_MATERIAL/ImproperGenerated

        byte[] iv = new byte[16];
        random.nextBytes(iv);

        return new IvParameterSpec(iv); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 25. IV drawn from a SecureRandom algorithm outside the allowlist -
     * ISSUE. DRBG is a standard Java 17 algorithm; this is a policy finding
     * of the SecureRandom rule, which then withholds randomized.
     */
    public IvParameterSpec test25DisallowedRandomAlgorithm()
            throws NoSuchAlgorithmException {
        SecureRandom random = SecureRandom.getInstance("DRBG"); // CC: ALGORITHM/InvalidValue "DRBG"

        byte[] iv = new byte[16];
        random.nextBytes(iv);

        return new IvParameterSpec(iv); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 26. SecureRandom held in an instance field - ISSUE (analysis limit).
     * The field is assigned in the constructor, but this method is analyzed
     * as its own entry point and no analyzed caller links the two. The
     * nextBytes call is therefore not attributed to a tracked SecureRandom.
     * The IV is random at runtime. Compare fixture 01.
     */
    public IvParameterSpec test26SharedFieldRandom() {
        byte[] iv = new byte[16];
        sharedRandom.nextBytes(iv);

        return new IvParameterSpec(iv); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 27. Library copy of a randomized array - ISSUE (analysis limit).
     * Arrays.copyOf returns a new array that does not inherit randomized.
     * The copied bytes are random at runtime.
     */
    public IvParameterSpec test27CopyOfRandomizedBytes() {
        byte[] iv = freshIvBytes();
        byte[] copy = Arrays.copyOf(iv, iv.length);

        return new IvParameterSpec(copy); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 28. Rewrapping the bytes returned by getIV - ISSUE.
     * The source object is compliant, but getIV is unmodeled and its result
     * carries no randomized predicate. The finding belongs to the second
     * constructor only.
     */
    public IvParameterSpec test28RewrappedGetterOutput() {
        IvParameterSpec original = freshIvParameters();

        return new IvParameterSpec(original.getIV()); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /**
     * 29. Reassigning a reference does not repair the earlier object - ISSUE.
     * The retained alias still identifies the all-zero specification.
     * The replacement object is independently compliant.
     */
    public IvParameterSpec[] test29ReplacementDoesNotRepairEarlierObject() {
        IvParameterSpec parameters = new IvParameterSpec(new byte[16]); // CC: KEY_MATERIAL/ImproperGenerated
        IvParameterSpec retained = parameters;

        parameters = freshIvParameters();

        return new IvParameterSpec[] {retained, parameters};
    }

    /**
     * 30. Unproven bytes passed to a constructing helper - ISSUE.
     * The CC annotation is on the actual constructor inside
     * wrapUnprovenBytes, not on this ordinary helper invocation.
     */
    public IvParameterSpec test30UnprovenBytesWrappedInHelper(byte[] externalIv) {
        return wrapUnprovenBytes(externalIv);
    }

    // =========================================================================
    // SECTION 4: PROVENANCE-ONLY SEMANTICS AND RULE GAPS - 31-33
    // =========================================================================

    /**
     * 31. Randomization skipped on one branch - NO CC FINDING EXPECTED.
     * ANALYSIS GAP, not compliant code: when randomize is false the IV is
     * all zero. The nextBytes call reaches the constructor on the other
     * path, and that is sufficient for randomized to count as established.
     * Contrast with fixture 15, where no path randomizes the array.
     */
    public IvParameterSpec test31RandomizationSkippedOnOneBranch(boolean randomize) {
        byte[] iv = new byte[16];

        if (randomize) {
            new SecureRandom().nextBytes(iv);
        }

        return new IvParameterSpec(iv); // ANALYSIS GAP: all-zero IV when randomize is false; no CC finding expected.
    }

    /**
     * 32. Randomized array overwritten before construction -
     * SECURITY BUG, NO CC FINDING EXPECTED.
     * randomized describes the origin of the array object, not its
     * contents at the constructor. Arrays.fill is an unmodeled library call.
     */
    public IvParameterSpec test32RandomizedThenOverwritten() {
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);
        Arrays.fill(iv, (byte) 0);

        return new IvParameterSpec(iv); // SECURITY BUG: IV zeroed after randomization; no CC finding expected.
    }

    /**
     * 33. Eight-byte and empty randomized IVs - NO ISSUE under the rule.
     * RULE GAP: the rule has no IV-size constraint. JCA constructs both
     * objects, but SunJCE rejects either as an AES IV at Cipher.init.
     * Constructor-only: no cipher is initialized here.
     */
    public IvParameterSpec[] test33UnconstrainedIvLength() {
        SecureRandom random = new SecureRandom();

        byte[] shortIv = new byte[8];
        random.nextBytes(shortIv);

        byte[] emptyIv = new byte[0];
        random.nextBytes(emptyIv);

        IvParameterSpec shortParameters = new IvParameterSpec(shortIv);
        IvParameterSpec emptyParameters = new IvParameterSpec(emptyIv);

        return new IvParameterSpec[] {shortParameters, emptyParameters};
    }

    // =========================================================================
    // SECTION 5: RANGED-CONSTRUCTOR COMPARISON CONSTRAINTS - 34-41
    //
    // Fixtures 34-40 use a randomized local array so that randomized[iv]
    // holds and the comparison constraints are isolated.
    // =========================================================================

    /**
     * 34. Negative offset - ISSUE.
     * Only offset >= 0 fails: len is positive and offset + len is zero.
     * JCA also rejects this call at runtime.
     */
    public IvParameterSpec test34NegativeOffset() {
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);

        return new IvParameterSpec(iv, -1, 1); // CC: GENERAL/Undefined
    }

    /**
     * 35. Explicit zero length - ISSUE.
     * Violates len > 0. JCA accepts the call and builds an empty IV, so
     * this is a rule-policy finding rather than a runtime error.
     * Contrast with the one-argument empty array in fixture 33.
     */
    public IvParameterSpec test35ZeroLength() {
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);

        return new IvParameterSpec(iv, 0, 0); // CC: GENERAL/Undefined
    }

    /**
     * 36. Requested range exceeds the array - ISSUE.
     * Offset eight plus length nine exceeds the 16-byte array.
     * JCA also throws IllegalArgumentException.
     */
    public IvParameterSpec test36RangeExceedsArray() {
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);

        return new IvParameterSpec(iv, 8, 9); // CC: GENERAL/Undefined
    }

    /**
     * 37. Invalid offset returned by a helper - ISSUE.
     * The finding belongs to the constructor, not the helper invocation.
     * Exercises interprocedural extraction of a constrained argument.
     */
    public IvParameterSpec test37OffsetReturnedByHelper() {
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);
        int offset = negativeOffset();

        return new IvParameterSpec(iv, offset, 1); // CC: GENERAL/Undefined
    }

    /**
     * 38. One branch selects a negative offset - ISSUE.
     * The finding applies when useNegativeOffset is true; offset zero,
     * considered alone, satisfies all three comparisons.
     */
    public IvParameterSpec test38ConditionalOffset(boolean useNegativeOffset) {
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);
        int offset = useNegativeOffset ? -1 : 0;

        return new IvParameterSpec(iv, offset, 1); // CC: GENERAL/Undefined
    }

    /**
     * 39. Offset that overflows offset + len - NO CC FINDING EXPECTED.
     * RULE GAP: Integer.MAX_VALUE + 1 wraps to a negative int, which the
     * array length trivially exceeds; offset >= 0 and len > 0 also hold.
     * JCA nevertheless throws IllegalArgumentException, because the range
     * lies far outside the 16-byte array.
     */
    public IvParameterSpec test39OffsetOverflowEscapesComparison() {
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);

        return new IvParameterSpec(iv, Integer.MAX_VALUE, 1); // JCA ONLY: IllegalArgumentException; the wrapped sum satisfies the rule.
    }

    /**
     * 40. Buffer whose length is not a compile-time constant - ISSUE.
     * Runtime-valid: the guard guarantees at least 16 bytes. The analyzer
     * cannot evaluate length[iv] for an array sized by a variable, so the
     * length comparison is reported as unevaluable. randomized[iv] holds.
     */
    public IvParameterSpec test40UnresolvedBufferLength(int bufferSize) {
        if (bufferSize < 16) {
            throw new IllegalArgumentException("bufferSize must be at least 16");
        }

        byte[] buffer = new byte[bufferSize];
        new SecureRandom().nextBytes(buffer);

        return new IvParameterSpec(buffer, 0, 16); // CC: GENERAL/Undefined
    }

    /**
     * 41. Ranged constructor over an external message prefix - ISSUE.
     * The usual way to recover a transmitted IV. Two findings: the bytes
     * lack randomized, and the length of an external array is unknown, so
     * the length comparison cannot be evaluated.
     * The message is assumed to hold at least 16 bytes.
     */
    public IvParameterSpec test41RangedConstructorOnUnprovenMessage(byte[] message) {
        return new IvParameterSpec(message, 0, 16); // CC: KEY_MATERIAL/ImproperGenerated, GENERAL/Undefined
    }

    // =========================================================================
    // SECTION 6: preparedIV CONSUMED BY Cipher - 42-47
    //
    // AES-CTR isolates the preparedIV requirement. CTR provides no
    // authentication and these fixtures are not complete protocols.
    // =========================================================================

    /**
     * 42. AES-CTR encryption with a fresh IV - NO ISSUE.
     * The compliant constructor supplies preparedIV to Cipher.init.
     * Returns the IV together with the ciphertext.
     */
    public byte[][] test42CtrEncryptionWithFreshIv(byte[] plaintext)
            throws GeneralSecurityException {
        IvParameterSpec parameters = freshIvParameters();

        Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, newAesKey(), parameters);
        byte[] ciphertext = cipher.doFinal(plaintext);

        return new byte[][] {parameters.getIV(), ciphertext};
    }

    /**
     * 43. AES-CTR encryption with a static IV - ISSUE.
     * The constructor lacks randomized, so preparedIV is not ensured and
     * the encrypting Cipher.init reports the missing predicate as well.
     */
    public byte[] test43CtrEncryptionWithStaticIv(byte[] plaintext)
            throws GeneralSecurityException {
        IvParameterSpec parameters = new IvParameterSpec(STATIC_IV); // CC: KEY_MATERIAL/ImproperGenerated

        Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, newAesKey(), parameters); // CC: GENERAL/ImproperGenerated

        return cipher.doFinal(plaintext);
    }

    /**
     * 44. AES-CTR decryption with the IV transmitted in the message - ISSUE.
     * A decryption IV must be the sender's, so it cannot be randomized here.
     * The rule still requires randomized[iv] at the constructor: a rule
     * limitation, not a defect in this code.
     *
     * Cipher.init has NO finding: preparedIV is required only for
     * ENCRYPT_MODE. Contrast with fixture 43.
     *
     * The message is assumed to hold a 16-byte IV followed by ciphertext.
     * A locally generated key isolates the IV behavior; it is not the key
     * a real receiver would use.
     */
    public byte[] test44CtrDecryptionWithTransmittedIv(byte[] message)
            throws GeneralSecurityException {
        ByteBuffer buffer = ByteBuffer.wrap(message);

        byte[] iv = new byte[16];
        buffer.get(iv);

        byte[] ciphertext = new byte[buffer.remaining()];
        buffer.get(ciphertext);

        IvParameterSpec parameters = new IvParameterSpec(iv); // CC: KEY_MATERIAL/ImproperGenerated

        Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, newAesKey(), parameters);

        return cipher.doFinal(ciphertext);
    }

    /**
     * 45. AES-CBC encryption with a static IV - ISSUE.
     * Two findings: the constructor lacks randomized, and CBC is outside
     * the AES mode allowlist.
     *
     * Cipher.init has NO finding: the preparedIV requirement lists CTR,
     * CTS, CFB and OFB only, so a static CBC IV is reported at the
     * constructor but not at initialization.
     */
    public byte[] test45CbcEncryptionWithStaticIv(byte[] plaintext)
            throws GeneralSecurityException {
        IvParameterSpec parameters = new IvParameterSpec(STATIC_IV); // CC: KEY_MATERIAL/ImproperGenerated

        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding"); // CC: MODE/InvalidValue "CBC"
        cipher.init(Cipher.ENCRYPT_MODE, newAesKey(), parameters);

        return cipher.doFinal(plaintext);
    }

    /**
     * 46. Compliant IvParameterSpec passed to AES-GCM - ISSUE.
     * The constructor has no finding. GCM requires preparedGCM, which only
     * GCMParameterSpec ensures; preparedIV does not substitute for it.
     * SunJCE also rejects this parameter type with
     * InvalidAlgorithmParameterException, so doFinal is not reached.
     */
    public byte[] test46IvParameterSpecUsedForGcm(byte[] plaintext)
            throws GeneralSecurityException {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        IvParameterSpec parameters = new IvParameterSpec(iv);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, newAesKey(), parameters); // CC: GENERAL/ImproperGenerated

        return cipher.doFinal(plaintext);
    }

    /**
     * 47. One key and IV used for two independent CTR encryptions -
     * SECURITY BUG, NO CC FINDING EXPECTED.
     * Both ciphertexts share one keystream. preparedIV expresses approved
     * origin, not per-encryption uniqueness, so both initializations
     * satisfy the rule.
     */
    public byte[][] test47SameIvReusedForTwoEncryptions(
            byte[] firstPlaintext, byte[] secondPlaintext)
            throws GeneralSecurityException {
        SecretKey key = newAesKey();
        IvParameterSpec reusedParameters = freshIvParameters();

        Cipher first = Cipher.getInstance("AES/CTR/NoPadding");
        first.init(Cipher.ENCRYPT_MODE, key, reusedParameters);
        byte[] firstCiphertext = first.doFinal(firstPlaintext);

        Cipher second = Cipher.getInstance("AES/CTR/NoPadding");
        second.init(Cipher.ENCRYPT_MODE, key, reusedParameters); // SECURITY BUG: key and IV pair reused; no CC finding expected.
        byte[] secondCiphertext = second.doFinal(secondPlaintext);

        return new byte[][] {firstCiphertext, secondCiphertext};
    }

    // =========================================================================
    // HELPERS: NOT ADDITIONAL NUMBERED FIXTURES
    // =========================================================================

    /** Follows Get, Init, GenKey with an allowlisted algorithm and key size. */
    private static SecretKey newAesKey()
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        return generator.generateKey();
    }

    /** Returns a new array carrying randomized. NO ISSUE. */
    private static byte[] freshIvBytes() {
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);
        return iv;
    }

    /**
     * Returns a new compliant specification carrying preparedIV. NO ISSUE.
     * Returning the object is not an incomplete lifecycle.
     */
    private static IvParameterSpec freshIvParameters() {
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);
        return new IvParameterSpec(iv);
    }

    /** Called only by fixture 10, with a randomized array. NO ISSUE. */
    private static IvParameterSpec wrapRandomizedBytes(byte[] randomizedIv) {
        return new IvParameterSpec(randomizedIv);
    }

    /** Called only by fixture 30; actual finding location for that fixture. */
    private static IvParameterSpec wrapUnprovenBytes(byte[] unprovenIv) {
        return new IvParameterSpec(unprovenIv); // CC: KEY_MATERIAL/ImproperGenerated
    }

    /** Called only by fixture 37. */
    private static int negativeOffset() {
        return -1;
    }

    private static final class IvHolder {
        private byte[] bytes;
    }
}