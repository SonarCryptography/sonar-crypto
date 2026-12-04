package com.example.crypto;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import javax.crypto.Cipher;
import javax.crypto.CipherInputStream;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;

/**
 * 30 static-analysis fixtures for javax.crypto.CipherInputStream.
 *
 * These are source fixtures, not a runnable JUnit suite.
 * DO NOT use intentionally invalid cases in production.
 *
 * Expectations target Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Inspected CipherInputStream rule:
 * - Models the public constructor accepting InputStream and Cipher.
 * - Models read(), read(byte[]), and read(byte[], int, int).
 * - ORDER: Con, Read+, Close.
 * - Requires generatedCipher[cipher] at construction.
 * - Requires offset >= 0, len > 0, and
 *   length[data] >= offset + len for the ranged read overload.
 * - Does not model available(), skip(), or markSupported().
 * - Does not constrain algorithms or modes directly.
 *
 * Rule/API distinctions:
 * - A read returning EOF still constitutes a Read event.
 * - The rule requires a read CALL, not successful consumption of data.
 * - The whole-array read overload has no explicit len argument.
 * - Reading through EOF is not required by this rule.
 * - Closing without reading is legal JCA usage but violates this ORDER.
 * - Repeated close is harmless in OpenJDK but violates this ORDER.
 *
 * Converter distinctions:
 * - Missing generatedCipher -> GENERAL/ImproperGenerated.
 * - Unsupported comparison-constraint conversion -> GENERAL/Undefined.
 * - Order violations -> API_MISUSE/UnexpectedCall or IncompleteOperation.
 *
 * Analysis assumptions:
 * - Application-level analysis; JDK/provider implementation bodies are
 *   not analyzed as additional source fixtures.
 * - Each numbered method is an independent fixture entry point.
 * - Supplied input arrays are non-null.
 * - External Cipher arguments are non-null and runtime-compatible, but
 *   deliberately lack analyzer-proven generatedCipher provenance.
 * - Helpers are analyzed in their callers' contexts.
 *
 * AES-CTR is used to isolate the stream rule. CTR does not authenticate
 * ciphertext and these fixtures are not complete encryption protocols.
 * In particular, do not interpret stream closure as authentication.
 * CipherInputStream's documented integrity-failure handling also makes it
 * unsuitable as a general authenticated-decryption recommendation.
 *
 * "NO ISSUE" means no intended violation of the inspected source-level
 * rules, not a production-security guarantee.
 *
 * CC annotations identify intended primary findings. Conditional labels
 * apply only to the stated path. Incomplete-operation labels are placed
 * on the last modeled call, following the supplied fixture convention.
 * Exact diagnostic locations, counts, exception-path findings, and
 * interprocedural precision still require scanner validation.
 *
 * Compilation, execution, and scanner validation were not performed.
 */
public class CipherInputStreamTests {

    // =========================================================================
    // SECTION 1: READ OVERLOADS AND RULE/API DISTINCTIONS
    // =========================================================================

    /** 01. Encrypt while reading one byte at a time through EOF - NO ISSUE. */
    public byte[] test01SingleByteReadLoop(byte[] input)
            throws GeneralSecurityException, IOException {
        CipherInputStream stream = new CipherInputStream(
                new ByteArrayInputStream(input),
                newReadyCtrCipher());

        ByteArrayOutputStream output = new ByteArrayOutputStream();

        try {
            int value;
            while ((value = stream.read()) != -1) {
                output.write(value);
            }
            return output.toByteArray();
        } finally {
            stream.close();
        }
    }

    /** 02. Whole-array reads through EOF - NO ISSUE. */
    public byte[] test02WholeArrayReadLoop(byte[] input)
            throws GeneralSecurityException, IOException {
        CipherInputStream stream = new CipherInputStream(
                new ByteArrayInputStream(input),
                newReadyCtrCipher());

        byte[] buffer = new byte[64];
        ByteArrayOutputStream output = new ByteArrayOutputStream();

        try {
            int count;
            while ((count = stream.read(buffer)) != -1) {
                if (count > 0) {
                    output.write(buffer, 0, count);
                }
            }
            return output.toByteArray();
        } finally {
            stream.close();
        }
    }

    /**
     * 03. Ranged reads with a nonzero destination offset - NO ISSUE.
     * Offset four plus length 32 fits in the 40-byte destination.
     */
    public byte[] test03RangedReadLoop(byte[] input)
            throws GeneralSecurityException, IOException {
        CipherInputStream stream = new CipherInputStream(
                new ByteArrayInputStream(input),
                newReadyCtrCipher());

        byte[] buffer = new byte[40];
        ByteArrayOutputStream output = new ByteArrayOutputStream();

        try {
            int count;
            while ((count = stream.read(buffer, 4, 32)) != -1) {
                if (count > 0) {
                    output.write(buffer, 4, count);
                }
            }
            return output.toByteArray();
        } finally {
            stream.close();
        }
    }

    /**
     * 04. All three modeled read overloads on the same instance - NO ISSUE.
     * Later reads may return EOF; Read events may be repeated.
     */
    public int[] test04AllReadOverloads(byte[] input)
            throws GeneralSecurityException, IOException {
        CipherInputStream stream = new CipherInputStream(
                new ByteArrayInputStream(input),
                newReadyCtrCipher());

        byte[] buffer = new byte[32];

        try {
            int singleByte = stream.read();
            int wholeArrayCount = stream.read(buffer);
            int rangedCount = stream.read(buffer, 4, 8);

            return new int[] {
                    singleByte,
                    wholeArrayCount,
                    rangedCount
            };
        } finally {
            stream.close();
        }
    }

    /**
     * 05. Read from an empty underlying input - NO ISSUE.
     * Returning -1 still counts as the required Read event.
     */
    public int test05EmptyUnderlyingInput()
            throws GeneralSecurityException, IOException {
        CipherInputStream stream = new CipherInputStream(
                new ByteArrayInputStream(new byte[0]),
                newReadyCtrCipher());

        try {
            return stream.read();
        } finally {
            stream.close();
        }
    }

    /**
     * 06. Whole-array read into an empty destination - NO ISSUE under the rule.
     * This overload has no explicit len argument constrained to be positive.
     * The call does not establish that the stream was fully consumed.
     */
    public int test06EmptyWholeArrayDestination()
            throws GeneralSecurityException, IOException {
        CipherInputStream stream = new CipherInputStream(
                new ByteArrayInputStream(sampleInput()),
                newReadyCtrCipher());

        try {
            return stream.read(new byte[0]);
        } finally {
            stream.close();
        }
    }

    /**
     * 07. Read once and close before EOF - NO ISSUE under the rule.
     * Unreturned ciphertext is intentionally discarded.
     * This is not a complete ciphertext-consumption example.
     */
    public int test07CloseAfterOnlyOneRead()
            throws GeneralSecurityException, IOException {
        CipherInputStream stream = new CipherInputStream(
                new ByteArrayInputStream(sampleInput()),
                newReadyCtrCipher());

        try {
            return stream.read();
        } finally {
            stream.close();
        }
    }

    /**
     * 08. Metadata and nonblocking skip before a modeled read - NO ISSUE.
     * These unmodeled methods neither satisfy nor invalidate Read+.
     */
    public boolean test08MetadataAndSkip()
            throws GeneralSecurityException, IOException {
        CipherInputStream stream = new CipherInputStream(
                new ByteArrayInputStream(sampleInput()),
                newReadyCtrCipher());

        try {
            int initiallyAvailable = stream.available();
            long initiallySkipped = stream.skip(4);
            boolean supportsMark = stream.markSupported();
            int firstByte = stream.read();

            return initiallyAvailable == 0
                    && initiallySkipped == 0
                    && !supportsMark
                    && firstByte >= 0;
        } finally {
            stream.close();
        }
    }

    // =========================================================================
    // SECTION 2: ALIASES, HELPERS, FIELDS, AND VALID CONTROL FLOW
    // =========================================================================

    /**
     * 09. Read through an alias and close through the original - NO ISSUE.
     * Both references identify the same stream.
     */
    public int test09LocalAlias()
            throws GeneralSecurityException, IOException {
        CipherInputStream original = new CipherInputStream(
                new ByteArrayInputStream(sampleInput()),
                newReadyCtrCipher());

        CipherInputStream alias = original;

        try {
            return alias.read();
        } finally {
            original.close();
        }
    }

    /**
     * 10. Stream constructed in a helper and completed by its caller -
     * NO ISSUE. Returning the stream is not inherently incomplete.
     */
    public int test10StreamReturnedByFactory()
            throws GeneralSecurityException, IOException {
        CipherInputStream stream = createStreamInHelper();

        try {
            return stream.read();
        } finally {
            stream.close();
        }
    }

    /** 11. Required read occurs inside a helper - NO ISSUE. */
    public int test11ReadPerformedInHelper()
            throws GeneralSecurityException, IOException {
        CipherInputStream stream = new CipherInputStream(
                new ByteArrayInputStream(sampleInput()),
                newReadyCtrCipher());

        try {
            return readOneByteInHelper(stream);
        } finally {
            stream.close();
        }
    }

    /** 12. Required close occurs inside a helper - NO ISSUE. */
    public int test12ClosePerformedInHelper()
            throws GeneralSecurityException, IOException {
        CipherInputStream stream = new CipherInputStream(
                new ByteArrayInputStream(sampleInput()),
                newReadyCtrCipher());

        try {
            return stream.read();
        } finally {
            closeInHelper(stream);
        }
    }

    /** 13. Stream stored in a local holder field - NO ISSUE. */
    public int test13FieldStoredStream()
            throws GeneralSecurityException, IOException {
        StreamHolder holder = new StreamHolder();
        holder.stream = new CipherInputStream(
                new ByteArrayInputStream(sampleInput()),
                newReadyCtrCipher());

        try {
            return holder.stream.read();
        } finally {
            holder.stream.close();
        }
    }

    /** 14. Both branches perform a read before shared cleanup - NO ISSUE. */
    public int test14BothBranchesRead(boolean singleByte)
            throws GeneralSecurityException, IOException {
        CipherInputStream stream = new CipherInputStream(
                new ByteArrayInputStream(sampleInput()),
                newReadyCtrCipher());

        try {
            if (singleByte) {
                return stream.read();
            } else {
                return stream.read(new byte[16], 2, 8);
            }
        } finally {
            stream.close();
        }
    }

    // =========================================================================
    // SECTION 3: generatedCipher PROVENANCE
    // =========================================================================

    /**
     * 15. External Cipher lacks analyzer-proven generatedCipher.
     * Missing provenance is not proof that the supplied Cipher is insecure.
     */
    public int test15UnprovenExternalCipher(Cipher externalCipher)
            throws IOException {
        CipherInputStream stream = new CipherInputStream(new ByteArrayInputStream(sampleInput()), externalCipher); // CC: GENERAL/ImproperGenerated

        try {
            return stream.read();
        } finally {
            stream.close();
        }
    }

    /**
     * 16. Locally acquired Cipher is never initialized.
     * The Cipher itself is incomplete, and generatedCipher is unavailable
     * at the CipherInputStream constructor.
     *
     * Intentionally runtime-invalid. Exception details are JDK-dependent.
     */
    public int test16UninitializedCipher()
            throws GeneralSecurityException, IOException {
        Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding"); // CC: API_MISUSE/IncompleteOperation "javax.crypto.Cipher"

        CipherInputStream stream = new CipherInputStream(new ByteArrayInputStream(sampleInput()), cipher); // CC: GENERAL/ImproperGenerated

        try {
            return stream.read();
        } finally {
            stream.close();
        }
    }

    /**
     * 17. Conditional Cipher source: prepared local versus unproven external.
     * The constructor finding applies only to the external-Cipher path.
     */
    public int test17ConditionalCipherProvenance(
            Cipher externalCipher,
            boolean useExternal)
            throws GeneralSecurityException, IOException {
        Cipher cipher = useExternal
                ? externalCipher
                : newReadyCtrCipher();

        CipherInputStream stream = new CipherInputStream(new ByteArrayInputStream(sampleInput()), cipher); // CC: GENERAL/ImproperGenerated

        try {
            return stream.read();
        } finally {
            stream.close();
        }
    }

    // =========================================================================
    // SECTION 4: INCOMPLETE OPERATIONS AND UNEXPECTED CALLS
    // =========================================================================

    /** 18. Construct a local stream and abandon it without reading or closing. */
    public void test18AbandonedAfterConstruction()
            throws GeneralSecurityException {
        CipherInputStream unused = new CipherInputStream(new ByteArrayInputStream(sampleInput()), newReadyCtrCipher()); // CC: API_MISUSE/IncompleteOperation "javax.crypto.CipherInputStream"
    }

    /** 19. Perform a read but forget to close the stream. */
    public int test19ReadWithoutClose()
            throws GeneralSecurityException, IOException {
        CipherInputStream stream = new CipherInputStream(
                new ByteArrayInputStream(sampleInput()),
                newReadyCtrCipher());

        return stream.read(); // CC: API_MISUSE/IncompleteOperation "javax.crypto.CipherInputStream"
    }

    /**
     * 20. Close immediately after construction without any read.
     * Legal JCA cleanup, but rejected by the inspected Read+ requirement.
     */
    public void test20CloseWithoutRead()
            throws GeneralSecurityException, IOException {
        CipherInputStream stream = new CipherInputStream(
                new ByteArrayInputStream(sampleInput()),
                newReadyCtrCipher());

        stream.close(); // CC: API_MISUSE/UnexpectedCall "CipherInputStream.close"
    }

    /**
     * 21. Close twice after a read.
     * OpenJDK close is idempotent; the pinned ORDER permits one Close event.
     */
    public void test21DoubleClose()
            throws GeneralSecurityException, IOException {
        CipherInputStream stream = new CipherInputStream(
                new ByteArrayInputStream(sampleInput()),
                newReadyCtrCipher());

        stream.read();
        stream.close();
        stream.close(); // CC: API_MISUSE/UnexpectedCall "CipherInputStream.close"
    }

    /**
     * 22. Read after the modeled lifecycle has ended.
     * Do not assume that every JDK reports this specifically as IOException.
     */
    public int test22ReadAfterClose()
            throws GeneralSecurityException, IOException {
        CipherInputStream stream = new CipherInputStream(
                new ByteArrayInputStream(sampleInput()),
                newReadyCtrCipher());

        stream.read();
        stream.close();

        return stream.read(); // CC: API_MISUSE/UnexpectedCall "CipherInputStream.read"
    }

    /**
     * 23. Read occurs on only one branch.
     * Closing is unexpected under the rule when performRead is false.
     */
    public int test23ConditionallyMissingRead(boolean performRead)
            throws GeneralSecurityException, IOException {
        CipherInputStream stream = new CipherInputStream(
                new ByteArrayInputStream(sampleInput()),
                newReadyCtrCipher());

        try {
            if (performRead) {
                return stream.read();
            }
            return -1;
        } finally {
            stream.close(); // CC: API_MISUSE/UnexpectedCall "CipherInputStream.close"
        }
    }

    /**
     * 24. Early return skips close after a read.
     * Finding applies only when abort is true.
     */
    public int test24EarlyReturnSkipsClose(boolean abort)
            throws GeneralSecurityException, IOException {
        CipherInputStream stream = new CipherInputStream(
                new ByteArrayInputStream(sampleInput()),
                newReadyCtrCipher());

        int firstByte = stream.read(); // CC: API_MISUSE/IncompleteOperation "javax.crypto.CipherInputStream"

        if (abort) {
            return firstByte;
        }

        stream.close();
        return firstByte;
    }

    /**
     * 25. Two independent streams are read, but only one is closed.
     * Closing completed must not complete forgotten's lifecycle.
     */
    public int test25ClosesOnlyOneOfTwoStreams()
            throws GeneralSecurityException, IOException {
        CipherInputStream completed = new CipherInputStream(
                new ByteArrayInputStream(sampleInput()),
                newReadyCtrCipher());

        CipherInputStream forgotten = new CipherInputStream(
                new ByteArrayInputStream(sampleInput()),
                newReadyCtrCipher());

        int firstByte = completed.read();
        forgotten.read(); // CC: API_MISUSE/IncompleteOperation "javax.crypto.CipherInputStream"

        completed.close();
        return firstByte;
    }

    // =========================================================================
    // SECTION 5: RANGED-READ COMPARISON CONSTRAINTS
    // =========================================================================

    /**
     * 26. Negative destination offset.
     * Only offset >= 0 fails: offset + len is zero and len is positive.
     */
    public int test26NegativeDestinationOffset()
            throws GeneralSecurityException, IOException {
        CipherInputStream stream = new CipherInputStream(
                new ByteArrayInputStream(sampleInput()),
                newReadyCtrCipher());

        byte[] destination = new byte[16];

        try {
            return stream.read(destination, -1, 1); // CC: GENERAL/Undefined
        } finally {
            stream.close();
        }
    }

    /**
     * 27. Explicit zero length violates len > 0.
     * This is a rule-policy distinction, not an inherently insecure read.
     * Contrast with the whole-array empty destination in fixture 06.
     */
    public int test27ZeroLengthRangedRead()
            throws GeneralSecurityException, IOException {
        CipherInputStream stream = new CipherInputStream(
                new ByteArrayInputStream(sampleInput()),
                newReadyCtrCipher());

        byte[] destination = new byte[16];

        try {
            return stream.read(destination, 0, 0); // CC: GENERAL/Undefined
        } finally {
            stream.close();
        }
    }

    /**
     * 28. Negative requested length violates len > 0.
     * Offset and the array-length comparison otherwise satisfy the rule.
     * Runtime handling of negative lengths is JDK-specific; no exception
     * type is asserted by this source fixture.
     */
    public int test28NegativeReadLength()
            throws GeneralSecurityException, IOException {
        CipherInputStream stream = new CipherInputStream(
                new ByteArrayInputStream(sampleInput()),
                newReadyCtrCipher());

        byte[] destination = new byte[16];

        try {
            return stream.read(destination, 0, -1); // CC: GENERAL/Undefined
        } finally {
            stream.close();
        }
    }

    /**
     * 29. Requested range exceeds destination capacity.
     * Offset eight plus length nine exceeds the 16-byte destination.
     * The fixed source is long enough to expose the invalid copy range.
     */
    public int test29DestinationRangeExceedsArray()
            throws GeneralSecurityException, IOException {
        CipherInputStream stream = new CipherInputStream(
                new ByteArrayInputStream(sampleInput()),
                newReadyCtrCipher());

        byte[] destination = new byte[16];

        try {
            return stream.read(destination, 8, 9); // CC: GENERAL/Undefined
        } finally {
            stream.close();
        }
    }

    /**
     * 30. Invalid offset returned by a helper.
     * The finding belongs to the ranged read, not the helper invocation.
     * Exercises interprocedural extraction of a constrained argument.
     */
    public int test30InvalidOffsetReturnedByHelper()
            throws GeneralSecurityException, IOException {
        CipherInputStream stream = new CipherInputStream(
                new ByteArrayInputStream(sampleInput()),
                newReadyCtrCipher());

        byte[] destination = new byte[16];
        int offset = negativeOffset();

        try {
            return stream.read(destination, offset, 1); // CC: GENERAL/Undefined
        } finally {
            stream.close();
        }
    }

    // =========================================================================
    // HELPERS: NOT ADDITIONAL NUMBERED FIXTURES
    // =========================================================================

    /**
     * Supplies approved key/IV provenance and a runtime-ready CTR Cipher.
     *
     * The explicit whole-array empty doFinal completes the standalone
     * Cipher CrySL lifecycle before the Cipher is handed to the stream.
     * This avoids relying on unmodeled JDK calls to complete that lifecycle.
     *
     * JCA resets the Cipher to its last initialized state after successful
     * doFinal. AES-CTR therefore remains ready for the stream operation.
     * The empty operation emits no ciphertext and consumes no keystream.
     *
     * Do not substitute zero-argument doFinal here: the pinned Cipher ORDER
     * requires a preceding update for that particular overload.
     */
    private static Cipher newReadyCtrCipher()
            throws GeneralSecurityException {
        SecretKey key = newAesKey();
        IvParameterSpec parameters = freshIvParameters();

        Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, parameters);
        cipher.doFinal(new byte[0]);

        return cipher;
    }

    private static SecretKey newAesKey()
            throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        return generator.generateKey();
    }

    private static IvParameterSpec freshIvParameters() {
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);
        return new IvParameterSpec(iv);
    }

    /** Public synthetic payload, not key material or an IV. */
    private static byte[] sampleInput() {
        return new byte[64];
    }

    /** Called only by fixture 10; its caller reads and closes this instance. */
    private static CipherInputStream createStreamInHelper()
            throws GeneralSecurityException {
        return new CipherInputStream(
                new ByteArrayInputStream(sampleInput()),
                newReadyCtrCipher());
    }

    /** Called only by fixture 11. */
    private static int readOneByteInHelper(CipherInputStream stream)
            throws IOException {
        return stream.read();
    }

    /** Called only by fixture 12, after its required Read event. */
    private static void closeInHelper(CipherInputStream stream)
            throws IOException {
        stream.close();
    }

    private static int negativeOffset() {
        return -1;
    }

    private static final class StreamHolder {
        private CipherInputStream stream;
    }
}