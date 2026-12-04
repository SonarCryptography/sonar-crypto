package com.example.crypto;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.CipherOutputStream;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * 30 static-analysis fixtures for javax.crypto.CipherOutputStream.
 *
 * These are source fixtures, not a runnable JUnit suite.
 * Some cases intentionally violate the rule or fail at runtime.
 * DO NOT use the intentionally invalid cases in production.
 *
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Inspected CipherOutputStream rule:
 * https://github.com/SonarCryptography/Crypto-API-Rules/blob/
 * c946670c5d7bff23d8c5bdd9706bf14a29283646/
 * JavaCryptographicArchitecture/src/CipherOutputStream.crysl
 *
 * The pinned rule models:
 * - CipherOutputStream(OutputStream, Cipher).
 * - write(int), write(byte[]), write(byte[], int, int).
 * - close().
 * - ORDER: Con, Write+, Close.
 * - Constraints: length[data] >= offset + len; offset >= 0; len > 0.
 * - REQUIRES: generatedCipher[cipher].
 *
 * Important distinctions:
 * - flush() is unmodeled and does not finalize encryption.
 * - Closing the underlying sink does not close the CipherOutputStream.
 * - A whole-array write of an empty array still supplies a Write event.
 * - An explicit zero-length ranged write violates len > 0.
 * - Closing without writing and repeated closing are legal JCA operations,
 *   but violate this rule's exact ORDER.
 * - Missing generatedCipher maps to GENERAL/ImproperGenerated in this plugin.
 * - Comparison-constraint violations map to GENERAL/Undefined.
 *
 * Analysis scope:
 * - Expectations assume the pinned application-only CryptoAnalysis scope,
 *   without additional summaries for JDK implementation bodies.
 * - CipherOutputStream's internal update/doFinal calls are therefore not
 *   observed as events on the separately tracked Cipher.
 * - A Cipher initialized and used exclusively through the stream consequently
 *   has a separate modeled incomplete operation at its last init call.
 * - The annotation in newGcmEncryptor() covers that shared producer finding.
 * - generatedCipher is ensured after compliant initialization; an explicit
 *   doFinal before constructing the stream is NOT required.
 *
 * "NO COS ISSUE" means no CipherOutputStream-rule finding is expected.
 * It does not mean no finding from the separate Cipher rule, nor does it
 * certify a complete encryption protocol.
 *
 * Assumptions:
 * - Supplied arrays, chunk arrays, and chunk entries are non-null.
 * - The external Cipher in fixture 27 is non-null and initialized at runtime,
 *   but deliberately lacks analyzer-proven generatedCipher provenance.
 * - Fixture 30 assumes OpenJDK's SunJCE provider is installed.
 * - Helpers are analyzed in their callers' contexts.
 *
 * CC annotations identify intended primary diagnostics at API call sites.
 * Exact counts, exception-path findings, alias precision, and source locations
 * require scanner validation. Compilation and scanning were not performed.
 */
public class CipherOutputStreamTests {

    // =========================================================================
    // SECTION 1: VALID STREAM TRACES AND FALSE-POSITIVE REGRESSIONS
    // =========================================================================

    /**
     * 01. AES-GCM stream encryption followed by direct Cipher decryption.
     * NO COS ISSUE. The stream must close before ciphertext is retrieved.
     */
    public boolean test01GcmRoundTrip(byte[] plaintext)
            throws GeneralSecurityException, IOException {
        SecretKey key = newAesKey();
        GCMParameterSpec parameters = freshGcmParameters();

        Cipher encryptor = Cipher.getInstance("AES/GCM/NoPadding");
        encryptor.init(Cipher.ENCRYPT_MODE, key, parameters); // CC: API_MISUSE/IncompleteOperation "javax.crypto.Cipher"

        ByteArrayOutputStream sink = new ByteArrayOutputStream();

        try (CipherOutputStream stream =
                     new CipherOutputStream(sink, encryptor)) {
            stream.write(plaintext);
        }

        Cipher decryptor = Cipher.getInstance("AES/GCM/NoPadding");
        decryptor.init(Cipher.DECRYPT_MODE, key, parameters);

        byte[] recovered = decryptor.doFinal(sink.toByteArray());
        return Arrays.equals(plaintext, recovered);
    }

    /**
     * 02. write(int) followed by close - NO COS ISSUE.
     * The JCA method writes the low eight bits of the integer.
     */
    public byte[] test02SingleByteWrite()
            throws GeneralSecurityException, IOException {
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        CipherOutputStream stream =
                new CipherOutputStream(sink, newGcmEncryptor());

        stream.write(0x1234);
        stream.close();

        return sink.toByteArray();
    }

    /**
     * 03. A valid bounded slice - NO COS ISSUE.
     * Offset two plus length four is within the eight-byte array.
     */
    public byte[] test03RangedWrite()
            throws GeneralSecurityException, IOException {
        byte[] data = {10, 11, 12, 13, 14, 15, 16, 17};
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        CipherOutputStream stream =
                new CipherOutputStream(sink, newGcmEncryptor());

        stream.write(data, 2, 4);
        stream.close();

        return sink.toByteArray();
    }

    /**
     * 04. All three write overloads with an intervening flush.
     * NO COS ISSUE. flush is not a terminal event.
     */
    public byte[] test04AllWriteOverloadsAndFlush()
            throws GeneralSecurityException, IOException {
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        CipherOutputStream stream =
                new CipherOutputStream(sink, newGcmEncryptor());

        stream.write(0x01);
        stream.write(new byte[] {2, 3});
        stream.flush();
        stream.write(new byte[] {4, 5, 6, 7}, 1, 2);
        stream.close();

        return sink.toByteArray();
    }

    /**
     * 05. Empty whole-array write followed by close - NO COS ISSUE.
     * write(byte[]) has no explicit len argument constrained to be positive.
     * GCM encryption of empty plaintext still produces an authentication tag.
     */
    public byte[] test05EmptyWholeArrayWrite()
            throws GeneralSecurityException, IOException {
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        CipherOutputStream stream =
                new CipherOutputStream(sink, newGcmEncryptor());

        stream.write(new byte[0]);
        stream.close();

        return sink.toByteArray();
    }

    /** 06. Consecutive whole-array writes - NO COS ISSUE; Write+ permits them. */
    public byte[] test06MultipleArrayWrites(byte[] first, byte[] second)
            throws GeneralSecurityException, IOException {
        ByteArrayOutputStream sink = new ByteArrayOutputStream();

        try (CipherOutputStream stream =
                     new CipherOutputStream(sink, newGcmEncryptor())) {
            stream.write(first);
            stream.write(second);
        }

        return sink.toByteArray();
    }

    /**
     * 07. Write through an alias and close through the original reference.
     * NO COS ISSUE. Both references identify the same stream.
     */
    public byte[] test07LocalAlias(byte[] data)
            throws GeneralSecurityException, IOException {
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        CipherOutputStream original =
                new CipherOutputStream(sink, newGcmEncryptor());
        CipherOutputStream alias = original;

        alias.write(data);
        original.close();

        return sink.toByteArray();
    }

    /** 08. Store and consume the stream through a holder field - NO COS ISSUE. */
    public byte[] test08FieldStoredStream(byte[] data)
            throws GeneralSecurityException, IOException {
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        StreamHolder holder = new StreamHolder();

        holder.stream = new CipherOutputStream(sink, newGcmEncryptor());
        holder.stream.write(data);
        holder.stream.close();

        return sink.toByteArray();
    }

    /**
     * 09. A helper constructs the stream; its caller writes and closes it.
     * NO COS ISSUE. Returning an unfinished stream is not inherently misuse.
     */
    public byte[] test09StreamReturnedByHelper(byte[] data)
            throws GeneralSecurityException, IOException {
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        CipherOutputStream stream = newEncryptedStream(sink);

        stream.write(data);
        stream.close();

        return sink.toByteArray();
    }

    /** 10. Write and close occur in separate helpers - NO COS ISSUE. */
    public byte[] test10WriteAndCloseInHelpers(byte[] data)
            throws GeneralSecurityException, IOException {
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        CipherOutputStream stream =
                new CipherOutputStream(sink, newGcmEncryptor());

        writeInHelper(stream, data);
        closeInHelper(stream);

        return sink.toByteArray();
    }

    /**
     * 11. A mandatory prefix write precedes a possibly empty chunk loop.
     * NO COS ISSUE, including when chunks.length is zero.
     */
    public byte[] test11PrefixBeforeOptionalWriteLoop(byte[][] chunks)
            throws GeneralSecurityException, IOException {
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        CipherOutputStream stream =
                new CipherOutputStream(sink, newGcmEncryptor());

        stream.write(0x01);

        for (byte[] chunk : chunks) {
            stream.write(chunk);
        }

        stream.close();
        return sink.toByteArray();
    }

    /**
     * 12. finally closes the stream even when the try block returns early.
     * NO COS ISSUE. Every normal branch has a preceding Write event.
     */
    public void test12CloseInFinallyOnEarlyReturn(boolean returnEarly)
            throws GeneralSecurityException, IOException {
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        CipherOutputStream stream =
                new CipherOutputStream(sink, newGcmEncryptor());

        try {
            stream.write(new byte[] {1, 2, 3});

            if (returnEarly) {
                return;
            }

            stream.flush();
        } finally {
            stream.close();
        }
    }

    // =========================================================================
    // SECTION 2: INCOMPLETE AND UNEXPECTED STREAM OPERATIONS
    // =========================================================================

    /** 13. Locally constructed stream is abandoned without writing or closing. */
    public void test13IncompleteAfterConstruction()
            throws GeneralSecurityException {
        ByteArrayOutputStream sink = new ByteArrayOutputStream();

        CipherOutputStream unused =
                new CipherOutputStream(sink, newGcmEncryptor()); // CC: API_MISUSE/IncompleteOperation "javax.crypto.CipherOutputStream"
    }

    /** 14. A write is not followed by close. GCM finalization is missing. */
    public void test14IncompleteAfterWrite()
            throws GeneralSecurityException, IOException {
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        CipherOutputStream stream =
                new CipherOutputStream(sink, newGcmEncryptor());

        stream.write(new byte[] {1, 2, 3}); // CC: API_MISUSE/IncompleteOperation "javax.crypto.CipherOutputStream"
    }

    /**
     * 15. flush does not replace close.
     * The annotation belongs to the last modeled event: write, not flush.
     */
    public void test15FlushDoesNotCompleteLifecycle()
            throws GeneralSecurityException, IOException {
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        CipherOutputStream stream =
                new CipherOutputStream(sink, newGcmEncryptor());

        stream.write(new byte[] {1, 2, 3}); // CC: API_MISUSE/IncompleteOperation "javax.crypto.CipherOutputStream"
        stream.flush();
    }

    /**
     * 16. Closing the underlying sink does not finalize the wrapper's cipher.
     * ByteArrayOutputStream.close is harmless, but supplies no wrapper Close.
     */
    public void test16ClosingUnderlyingSinkIsInsufficient()
            throws GeneralSecurityException, IOException {
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        CipherOutputStream stream =
                new CipherOutputStream(sink, newGcmEncryptor());

        stream.write(new byte[] {1, 2, 3}); // CC: API_MISUSE/IncompleteOperation "javax.crypto.CipherOutputStream"
        sink.close();
    }

    /**
     * 17. close immediately after construction.
     * Legal JCA empty-message finalization, but ORDER requires Write+ first.
     */
    public byte[] test17CloseWithoutWrite()
            throws GeneralSecurityException, IOException {
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        CipherOutputStream stream =
                new CipherOutputStream(sink, newGcmEncryptor());

        stream.close(); // CC: API_MISUSE/UnexpectedCall "CipherOutputStream.close"

        return sink.toByteArray();
    }

    /**
     * 18. Repeated close.
     * OpenJDK makes close idempotent, but the rule permits exactly one Close.
     * Explicit closing avoids an additional compiler-generated resource close.
     */
    public byte[] test18CloseTwice()
            throws GeneralSecurityException, IOException {
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        CipherOutputStream stream =
                new CipherOutputStream(sink, newGcmEncryptor());

        stream.write(new byte[] {1, 2, 3});
        stream.close();
        stream.close(); // CC: API_MISUSE/UnexpectedCall "CipherOutputStream.close"

        return sink.toByteArray();
    }

    /**
     * 19. A write follows the terminal Close event.
     * Runtime failure details depend on the cipher/provider implementation.
     */
    public void test19WriteAfterClose()
            throws GeneralSecurityException, IOException {
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        CipherOutputStream stream =
                new CipherOutputStream(sink, newGcmEncryptor());

        stream.write(new byte[] {1});
        stream.close();

        stream.write(0x02); // CC: API_MISUSE/UnexpectedCall "CipherOutputStream.write"
    }

    /**
     * 20. An early return skips close on the abort path.
     * The non-aborting path completes the same stream normally.
     */
    public void test20EarlyReturnSkipsClose(boolean abort)
            throws GeneralSecurityException, IOException {
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        CipherOutputStream stream =
                new CipherOutputStream(sink, newGcmEncryptor());

        stream.write(new byte[] {1, 2, 3}); // CC: API_MISUSE/IncompleteOperation "javax.crypto.CipherOutputStream"

        if (abort) {
            return;
        }

        stream.close();
    }

    /**
     * 21. A possibly empty loop is the only source of Write events.
     * close is unexpected only on the zero-iteration path.
     * Java can nevertheless finalize an empty GCM message on that path.
     */
    public byte[] test21ZeroIterationWriteLoop(byte[][] chunks)
            throws GeneralSecurityException, IOException {
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        CipherOutputStream stream =
                new CipherOutputStream(sink, newGcmEncryptor());

        for (byte[] chunk : chunks) {
            stream.write(chunk);
        }

        stream.close(); // CC: API_MISUSE/UnexpectedCall "CipherOutputStream.close"

        return sink.toByteArray();
    }

    /**
     * 22. Two independent streams are written, but only one is closed.
     * Completing one instance must not complete the other instance's lifecycle.
     */
    public byte[] test22OnlyOneOfTwoStreamsClosed()
            throws GeneralSecurityException, IOException {
        ByteArrayOutputStream completedSink = new ByteArrayOutputStream();
        ByteArrayOutputStream forgottenSink = new ByteArrayOutputStream();

        CipherOutputStream completed =
                new CipherOutputStream(completedSink, newGcmEncryptor());
        CipherOutputStream forgotten =
                new CipherOutputStream(forgottenSink, newGcmEncryptor());

        completed.write(new byte[] {1});
        forgotten.write(new byte[] {2}); // CC: API_MISUSE/IncompleteOperation "javax.crypto.CipherOutputStream"

        completed.close();
        return completedSink.toByteArray();
    }

    // =========================================================================
    // SECTION 3: RANGED-WRITE CONSTRAINTS
    //
    // These annotations describe the ranged call's constraint violation.
    // Runtime-throwing cases can additionally have exception-path diagnostics.
    // =========================================================================

    /**
     * 23. Negative offset.
     * len is positive and offset + len is zero; only offset >= 0 fails.
     */
    public void test23NegativeOffset()
            throws GeneralSecurityException, IOException {
        byte[] data = new byte[8];
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        CipherOutputStream stream =
                new CipherOutputStream(sink, newGcmEncryptor());

        stream.write(data, -1, 1); // CC: GENERAL/Undefined
        stream.close();
    }

    /**
     * 24. Explicit zero-length ranged write.
     * Legal JCA, but len > 0 fails. Contrast with whole-array fixture 05.
     */
    public byte[] test24ZeroRangedLength()
            throws GeneralSecurityException, IOException {
        byte[] data = new byte[8];
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        CipherOutputStream stream =
                new CipherOutputStream(sink, newGcmEncryptor());

        stream.write(data, 0, 0); // CC: GENERAL/Undefined
        stream.close();

        return sink.toByteArray();
    }

    /**
     * 25. Range exceeds the array.
     * Offset four plus length five exceeds the eight-byte array by one byte.
     */
    public void test25RangeExceedsArray()
            throws GeneralSecurityException, IOException {
        byte[] data = new byte[8];
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        CipherOutputStream stream =
                new CipherOutputStream(sink, newGcmEncryptor());

        stream.write(data, 4, 5); // CC: GENERAL/Undefined
        stream.close();
    }

    /**
     * 26. Negative length.
     * Offset zero is valid and the array-length comparison passes;
     * the violated constraint is len > 0.
     */
    public void test26NegativeLength()
            throws GeneralSecurityException, IOException {
        byte[] data = new byte[8];
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        CipherOutputStream stream =
                new CipherOutputStream(sink, newGcmEncryptor());

        stream.write(data, 0, -1); // CC: GENERAL/Undefined
        stream.close();
    }

    // =========================================================================
    // SECTION 4: CIPHER PROVENANCE AND DEPENDENT FINDINGS
    // =========================================================================

    /**
     * 27. External Cipher lacks analyzer-proven generatedCipher.
     * Assume it is initialized and compatible at runtime.
     * Missing provenance is not proof that its cryptography is weak.
     */
    public byte[] test27UnprovenExternalCipher(
            Cipher unprovenCipher, byte[] data)
            throws IOException {
        ByteArrayOutputStream sink = new ByteArrayOutputStream();

        CipherOutputStream stream =
                new CipherOutputStream(sink, unprovenCipher); // CC: GENERAL/ImproperGenerated

        stream.write(data);
        stream.close();

        return sink.toByteArray();
    }

    /**
     * 28. A locally acquired Cipher is never initialized.
     * No generatedCipher predicate exists at the stream constructor.
     * Stream writing fails at runtime with this uninitialized cipher.
     */
    public void test28UninitializedCipher()
            throws GeneralSecurityException, IOException {
        Cipher cipher =
                Cipher.getInstance("AES/GCM/NoPadding"); // CC: API_MISUSE/IncompleteOperation "javax.crypto.Cipher"

        ByteArrayOutputStream sink = new ByteArrayOutputStream();

        CipherOutputStream stream =
                new CipherOutputStream(sink, cipher); // CC: GENERAL/ImproperGenerated

        stream.write(new byte[] {1, 2, 3});
        stream.close();
    }

    /**
     * 29. An all-zero IV lacks randomized provenance.
     * This prevents preparedGCM, then compliant generatedCipher propagation.
     *
     * The labels describe the pinned preparation policy. Because this fixture
     * generates a fresh key, the fixed IV alone does not establish nonce reuse.
     */
    public byte[] test29FixedIvPredicateCascade()
            throws GeneralSecurityException, IOException {
        SecretKey key = newAesKey();
        byte[] fixedIv = new byte[12];

        GCMParameterSpec parameters =
                new GCMParameterSpec(128, fixedIv); // CC: KEY_MATERIAL/ImproperGenerated

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");

        cipher.init(Cipher.ENCRYPT_MODE, key, parameters); // CC: KEY_MATERIAL/ImproperGenerated, API_MISUSE/IncompleteOperation "javax.crypto.Cipher"

        ByteArrayOutputStream sink = new ByteArrayOutputStream();

        CipherOutputStream stream =
                new CipherOutputStream(sink, cipher); // CC: GENERAL/ImproperGenerated

        stream.write(new byte[] {1, 2, 3});
        stream.close();

        return sink.toByteArray();
    }

    // =========================================================================
    // SECTION 5: AUTHENTICATION-FAILURE COVERAGE GAP
    // =========================================================================

    /**
     * 30. Corrupted GCM tag is processed through a decrypting output stream.
     * NO COS ISSUE, but SECURITY/API COVERAGE GAP.
     *
     * CipherOutputStream.close catches BadPaddingException, including
     * AEADBadTagException, rather than notifying its caller.
     *
     * SunJCE withholds plaintext until authentication succeeds, so this case
     * returns normally with an empty sink despite an invalid tag. Returning
     * normally must NOT be interpreted as successful authentication.
     *
     * Use Cipher.doFinal directly when authentication failure must be reported.
     * The separate decryptor incomplete finding below is the opaque-library
     * modeling distinction, not an authentication-failure diagnostic.
     */
    public boolean test30SuppressedGcmAuthenticationFailure()
            throws GeneralSecurityException, IOException {
        SecretKey key = newAesKey();
        GCMParameterSpec parameters = freshGcmParameters();

        Cipher encryptor =
                Cipher.getInstance("AES/GCM/NoPadding", "SunJCE");
        encryptor.init(Cipher.ENCRYPT_MODE, key, parameters);

        byte[] ciphertext = encryptor.doFinal(new byte[] {1, 2, 3});
        ciphertext[ciphertext.length - 1] ^= 0x01;

        Cipher decryptor =
                Cipher.getInstance("AES/GCM/NoPadding", "SunJCE");

        decryptor.init(Cipher.DECRYPT_MODE, key, parameters); // CC: API_MISUSE/IncompleteOperation "javax.crypto.Cipher"

        ByteArrayOutputStream recovered = new ByteArrayOutputStream();

        try (CipherOutputStream stream =
                     new CipherOutputStream(recovered, decryptor)) {
            stream.write(ciphertext);
        } // API GAP: authentication failure is swallowed by close.

        return recovered.size() == 0;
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

    private static GCMParameterSpec freshGcmParameters() {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        return new GCMParameterSpec(128, iv);
    }

    /**
     * All callers use this Cipher exclusively through CipherOutputStream.
     * Its internal finalization is not observed by the pinned analysis scope.
     * The separate Cipher finding therefore belongs to this last modeled init.
     */
    private static Cipher newGcmEncryptor()
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");

        cipher.init(Cipher.ENCRYPT_MODE, newAesKey(), freshGcmParameters()); // CC: API_MISUSE/IncompleteOperation "javax.crypto.Cipher"

        return cipher;
    }

    /** Fixture 09 completes the returned stream in its caller. */
    private static CipherOutputStream newEncryptedStream(
            ByteArrayOutputStream sink)
            throws GeneralSecurityException {
        return new CipherOutputStream(sink, newGcmEncryptor());
    }

    /** Called only by fixture 10 with its locally constructed stream. */
    private static void writeInHelper(
            CipherOutputStream stream, byte[] data)
            throws IOException {
        stream.write(data);
    }

    /** Called only after fixture 10 supplies a Write event. */
    private static void closeInHelper(CipherOutputStream stream)
            throws IOException {
        stream.close();
    }

    private static final class StreamHolder {
        private CipherOutputStream stream;
    }
}