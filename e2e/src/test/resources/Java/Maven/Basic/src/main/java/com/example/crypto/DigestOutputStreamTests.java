package com.example.crypto;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.DigestOutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * This class contains correct and intentionally incorrect usages of the JCA class
 * {@link java.security.DigestOutputStream} for testing the SonarCrypto plugin.
 * DO NOT use this code in production!
 * <p>
 * Rule under test (DigestOutputStream.crysl):
 * <ul>
 *   <li>ORDER: constructor, at least one {@code write(int)} or {@code write(byte[], int, int)}, then {@code close()}</li>
 *   <li>CONSTRAINTS: {@code length[data] >= offset + len}, {@code offset >= 0}, {@code len > 0}</li>
 *   <li>REQUIRES: the digest must be a properly generated {@code MessageDigest}</li>
 *   <li>FORBIDDEN: {@code on(boolean)}</li>
 * </ul>
 * <p>
 * Note: CC does not look into the JDK. It therefore does not know that writing to the stream
 * updates the wrapped {@code MessageDigest}. For the digest object itself, the MessageDigest rule
 * applies: {@code digest()} is only accepted after a visible {@code update(...)}, whereas
 * {@code digest(byte[])} is always accepted. The issue-free examples below finalize the digest
 * with a trailer for that reason.
 */
public class DigestOutputStreamTests {

    // ---------------------------------------------------------------------------------------
    // Basic cases - correct usage
    // ---------------------------------------------------------------------------------------

    /**
     * Writes a single byte, closes the stream and finalizes the digest - NO ISSUE
     */
    public byte[] writeSingleByte(OutputStream out, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md);
        dos.write(42);
        dos.close();
        return md.digest(trailer);
    }

    /**
     * Writes a range of a buffer whose size is known and that is fully inside the bounds - NO ISSUE
     */
    public byte[] writeByteRange(OutputStream out, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md);
        byte[] chunk = "0123456789abcdef".getBytes(); // 16 bytes
        dos.write(chunk, 0, 16);
        dos.close();
        return md.digest(trailer);
    }

    /**
     * Mixes both supported write methods before closing the stream - NO ISSUE
     */
    public byte[] writeSeveralTimes(OutputStream out, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md);
        byte[] chunk = "0123456789abcdef".getBytes(); // 16 bytes
        dos.write(1);
        dos.write(chunk, 0, 8);
        dos.write(chunk, 8, 8);
        dos.close();
        return md.digest(trailer);
    }

    /**
     * Finalizes the digest with an explicit update followed by digest() - NO ISSUE
     */
    public byte[] finalizeDigestWithUpdate(OutputStream out, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md);
        dos.write(42);
        dos.close();
        md.update(trailer);
        return md.digest();
    }

    /**
     * Flushes the stream between two writes; flush() is not restricted by the rule - NO ISSUE
     */
    public byte[] flushBetweenWrites(OutputStream out, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md);
        dos.write(1);
        dos.flush();
        dos.write(2);
        dos.close();
        return md.digest(trailer);
    }

    // ---------------------------------------------------------------------------------------
    // Basic cases - weak or improperly generated digest
    // ---------------------------------------------------------------------------------------

    /**
     * Wraps an MD5 digest - VULNERABILITY
     */
    public byte[] wrapMd5Digest(OutputStream out, byte[] trailer) throws Exception {
        // MD5 is cryptographically broken
        MessageDigest md = MessageDigest.getInstance("MD5"); // CC: ALGORITHM/InvalidValue "MD5"
        DigestOutputStream dos = new DigestOutputStream(out, md); // CC: GENERAL/ImproperGenerated
        dos.write(42);
        dos.close();
        return md.digest(trailer);
    }

    /**
     * Wraps a SHA-1 digest - VULNERABILITY
     */
    public byte[] wrapSha1Digest(OutputStream out, byte[] trailer) throws Exception {
        // SHA-1 is considered weak
        MessageDigest md = MessageDigest.getInstance("SHA-1"); // CC: ALGORITHM/InvalidValue "SHA-1"
        DigestOutputStream dos = new DigestOutputStream(out, md); // CC: GENERAL/ImproperGenerated
        dos.write(42);
        dos.close();
        return md.digest(trailer);
    }

    /**
     * Wraps a digest that was created somewhere else, so its origin is unknown - VULNERABILITY
     */
    public byte[] wrapDigestOfUnknownOrigin(OutputStream out, MessageDigest md, byte[] trailer) throws Exception {
        DigestOutputStream dos = new DigestOutputStream(out, md); // CC: GENERAL/ImproperGenerated
        dos.write(42);
        dos.close();
        return md.digest(trailer);
    }

    // ---------------------------------------------------------------------------------------
    // Basic cases - wrong call order
    // ---------------------------------------------------------------------------------------

    /**
     * Creates the stream but never writes to it nor closes it - VULNERABILITY
     */
    public byte[] createStreamOnly(OutputStream out, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md); // CC: API_MISUSE/IncompleteOperation "java.security.DigestOutputStream"
        return md.digest(trailer);
    }

    /**
     * Writes to the stream but never closes it - VULNERABILITY
     */
    public byte[] writeWithoutClose(OutputStream out, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md);
        dos.write(1);
        dos.write(2); // Oops ... forgot to close the stream; CC: API_MISUSE/IncompleteOperation "java.security.DigestOutputStream"
        return md.digest(trailer);
    }

    /**
     * Closes the stream without writing anything - VULNERABILITY
     */
    public byte[] closeWithoutWrite(OutputStream out, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md);
        dos.close(); // CC: API_MISUSE/UnexpectedCall "DigestOutputStream.close"
        return md.digest(trailer);
    }

    /**
     * Writes to the stream after it has been closed - VULNERABILITY
     */
    public byte[] writeAfterClose(OutputStream out, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md);
        dos.write(1);
        dos.close();
        dos.write(2); // CC: API_MISUSE/UnexpectedCall "DigestOutputStream.write"
        return md.digest(trailer);
    }

    /**
     * Closes the stream twice - VULNERABILITY
     */
    public byte[] closeTwice(OutputStream out, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md);
        dos.write(1);
        dos.close();
        dos.close(); // CC: API_MISUSE/UnexpectedCall "DigestOutputStream.close"
        return md.digest(trailer);
    }

    // ---------------------------------------------------------------------------------------
    // Basic cases - forbidden method
    // ---------------------------------------------------------------------------------------

    /**
     * Switches the digest function off (and on again) while writing - VULNERABILITY
     */
    public byte[] switchDigestOff(OutputStream out, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md);
        dos.on(false); // The next byte is not hashed; CC: FORBIDDEN_METHOD/ForbiddenMethod "DigestOutputStream.on"
        dos.write(1);
        dos.on(true); // CC: FORBIDDEN_METHOD/ForbiddenMethod "DigestOutputStream.on"
        dos.write(2);
        dos.close();
        return md.digest(trailer);
    }

    // ---------------------------------------------------------------------------------------
    // Edge cases - buffer, offset and length constraints
    // ---------------------------------------------------------------------------------------

    /**
     * Writes exactly the last byte of the buffer (offset + len == length) - NO ISSUE
     */
    public byte[] writeLastByteOfBuffer(OutputStream out, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md);
        byte[] chunk = "0123456789abcdef".getBytes(); // 16 bytes
        dos.write(chunk, 15, 1);
        dos.close();
        return md.digest(trailer);
    }

    /**
     * Writes a locally allocated buffer of constant size using its own length - NO ISSUE
     */
    public byte[] writeWholeAllocatedBuffer(OutputStream out, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md);
        byte[] padding = new byte[32];
        dos.write(padding, 0, padding.length);
        dos.close();
        return md.digest(trailer);
    }

    /**
     * Uses a negative offset - VULNERABILITY
     */
    public byte[] writeWithNegativeOffset(OutputStream out, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md);
        byte[] chunk = "0123456789abcdef".getBytes(); // 16 bytes
        dos.write(chunk, -1, 4); // Violates "offset >= 0"; CC: GENERAL/Undefined
        dos.close();
        return md.digest(trailer);
    }

    /**
     * Uses a length of zero, so nothing is written and hashed - VULNERABILITY
     */
    public byte[] writeWithZeroLength(OutputStream out, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md);
        byte[] chunk = "0123456789abcdef".getBytes(); // 16 bytes
        dos.write(chunk, 0, 0); // Violates "len > 0"; CC: GENERAL/Undefined
        dos.close();
        return md.digest(trailer);
    }

    /**
     * Exceeds the buffer by exactly one byte (off-by-one) - VULNERABILITY
     */
    public byte[] writeOneByteBeyondBuffer(OutputStream out, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md);
        byte[] chunk = "0123456789abcdef".getBytes(); // 16 bytes
        dos.write(chunk, 15, 2); // Violates "length[data] >= offset + len"; CC: GENERAL/Undefined
        dos.close();
        return md.digest(trailer);
    }

    /**
     * Writes a buffer that is supplied by the caller - VULNERABILITY
     * <p>
     * Note: The size of the buffer is unknown, so CC cannot evaluate the constraints on the buffer
     * and on the length and reports them.
     */
    public byte[] writeBufferOfUnknownSize(OutputStream out, byte[] data, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md);
        dos.write(data, 0, data.length); // CC: GENERAL/Undefined
        dos.close();
        return md.digest(trailer);
    }

    // ---------------------------------------------------------------------------------------
    // Edge cases - calls that the rule does not know
    // ---------------------------------------------------------------------------------------

    /**
     * Only uses the inherited write(byte[]) method - VULNERABILITY
     * <p>
     * Note: The rule only accepts write(int) and write(byte[], int, int). The inherited
     * write(byte[]) is not counted as a write, hence close() is reported as unexpected.
     */
    public byte[] writeWholeArrayOnly(OutputStream out, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md);
        byte[] chunk = "0123456789abcdef".getBytes(); // 16 bytes
        dos.write(chunk);
        dos.close(); // CC: API_MISUSE/UnexpectedCall "DigestOutputStream.close"
        return md.digest(trailer);
    }

    /**
     * Replaces the digest of the stream by an MD5 digest via setMessageDigest - VULNERABILITY
     * <p>
     * Note: Only the creation of the MD5 digest and the abandoned SHA-256 digest are reported.
     * The stream itself is not reported, because setMessageDigest is not covered by the rule.
     */
    public byte[] replaceDigestWithMd5(OutputStream out, byte[] trailer) throws Exception {
        MessageDigest strong = MessageDigest.getInstance("SHA-256"); // Never finalized; CC: API_MISUSE/IncompleteOperation "java.security.MessageDigest"
        MessageDigest weak = MessageDigest.getInstance("MD5"); // CC: ALGORITHM/InvalidValue "MD5"
        DigestOutputStream dos = new DigestOutputStream(out, strong);
        dos.setMessageDigest(weak);
        dos.write(42);
        dos.close();
        return weak.digest(trailer);
    }

    // ---------------------------------------------------------------------------------------
    // Edge cases - aliases and static types
    // ---------------------------------------------------------------------------------------

    /**
     * Declares the stream as a plain OutputStream and uses it correctly - NO ISSUE
     */
    public byte[] useStreamAsOutputStream(OutputStream out, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        OutputStream os = new DigestOutputStream(out, md);
        os.write(42);
        os.close();
        return md.digest(trailer);
    }

    /**
     * Declares the stream as a plain OutputStream and closes it without writing - VULNERABILITY
     */
    public byte[] closeOutputStreamWithoutWrite(OutputStream out, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        OutputStream os = new DigestOutputStream(out, md);
        os.close(); // CC: API_MISUSE/UnexpectedCall "OutputStream.close"
        return md.digest(trailer);
    }

    /**
     * Writes via one reference and closes via an alias of the same stream - NO ISSUE
     */
    public byte[] closeViaAlias(OutputStream out, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md);
        DigestOutputStream alias = dos;
        dos.write(42);
        alias.close();
        return md.digest(trailer);
    }

    // ---------------------------------------------------------------------------------------
    // Edge cases - obtaining the hash value
    // ---------------------------------------------------------------------------------------

    /**
     * Finalizes the digest with digest() directly after closing the stream - VULNERABILITY
     * <p>
     * Note: This is the usual way to use a DigestOutputStream. It is reported, because CC does
     * not see that writing to the stream updates the digest.
     */
    public byte[] finalizeDigestWithoutUpdate(OutputStream out) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md);
        dos.write(42);
        dos.close();
        return md.digest(); // CC: API_MISUSE/UnexpectedCall "MessageDigest.digest"
    }

    /**
     * Uses the stream correctly but never finalizes the digest - VULNERABILITY
     */
    public void neverFinalizeDigest(OutputStream out) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256"); // CC: API_MISUSE/IncompleteOperation "java.security.MessageDigest"
        DigestOutputStream dos = new DigestOutputStream(out, md);
        dos.write(42);
        dos.close();
    }

    /**
     * Obtains the digest from the stream and finalizes it with digest() - VULNERABILITY
     * <p>
     * Note: CC treats the object returned by getMessageDigest as a new MessageDigest without a
     * visible update. The original digest object is reported as never finalized.
     */
    public byte[] finalizeDigestFromGetter(OutputStream out) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256"); // CC: API_MISUSE/IncompleteOperation "java.security.MessageDigest"
        DigestOutputStream dos = new DigestOutputStream(out, md);
        dos.write(42);
        dos.close();
        return dos.getMessageDigest().digest(); // CC: API_MISUSE/UnexpectedCall "MessageDigest.digest"
    }

    /**
     * Creates the digest inline, so it is only reachable through the stream - VULNERABILITY
     * <p>
     * Note: The inline created digest object is reported as never finalized, although the digest
     * obtained from getMessageDigest is finalized.
     */
    public byte[] createDigestInline(OutputStream out, byte[] trailer) throws Exception {
        DigestOutputStream dos = new DigestOutputStream(out, MessageDigest.getInstance("SHA-256")); // CC: API_MISUSE/IncompleteOperation "java.security.MessageDigest"
        dos.write(42);
        dos.close();
        return dos.getMessageDigest().digest(trailer);
    }

    /**
     * Creates an MD5 digest inline - VULNERABILITY
     */
    public byte[] createMd5DigestInline(OutputStream out, byte[] trailer) throws Exception {
        DigestOutputStream dos = new DigestOutputStream(out, MessageDigest.getInstance("MD5")); // CC: ALGORITHM/InvalidValue "MD5", GENERAL/ImproperGenerated, API_MISUSE/IncompleteOperation "java.security.MessageDigest"
        dos.write(42);
        dos.close();
        return dos.getMessageDigest().digest(trailer);
    }

    // ---------------------------------------------------------------------------------------
    // Complex cases - control flow
    // ---------------------------------------------------------------------------------------

    /**
     * Writes only on one branch, so the stream may be closed without any write - VULNERABILITY
     */
    public byte[] writeOnOneBranchOnly(OutputStream out, byte[] trailer, boolean withHeader) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md);
        if (withHeader) {
            dos.write(1);
        }
        dos.close(); // CC: API_MISUSE/UnexpectedCall "DigestOutputStream.close"
        return md.digest(trailer);
    }

    /**
     * Writes on both branches before closing the stream - NO ISSUE
     */
    public byte[] writeOnBothBranches(OutputStream out, byte[] trailer, boolean withHeader) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md);
        if (withHeader) {
            dos.write(1);
        } else {
            dos.write(2);
        }
        dos.close();
        return md.digest(trailer);
    }

    /**
     * Closes the stream only on one branch - VULNERABILITY
     */
    public byte[] closeOnOneBranchOnly(OutputStream out, byte[] trailer, boolean finish) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md);
        dos.write(42); // CC: API_MISUSE/IncompleteOperation "java.security.DigestOutputStream"
        if (finish) {
            dos.close();
        }
        return md.digest(trailer);
    }

    /**
     * Writes in a for loop that may not be entered, so the stream may be closed without any write - VULNERABILITY
     */
    public byte[] writeInForLoop(OutputStream out, byte[] trailer, int count) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md);
        for (int i = 0; i < count; i++) {
            dos.write(i);
        }
        dos.close(); // CC: API_MISUSE/UnexpectedCall "DigestOutputStream.close"
        return md.digest(trailer);
    }

    /**
     * Writes in a do-while loop, so at least one write happens before the stream is closed - NO ISSUE
     */
    public byte[] writeInDoWhileLoop(OutputStream out, byte[] trailer, int count) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md);
        int remaining = count;
        do {
            dos.write(remaining);
            remaining--;
        } while (remaining > 0);
        dos.close();
        return md.digest(trailer);
    }

    /**
     * Copies an input stream through the digest stream with the usual read/write loop - VULNERABILITY
     * <p>
     * Note: The number of bytes read is unknown, so the constraints on the length cannot be
     * evaluated. In addition, the loop may not be entered, so close() may follow no write at all.
     */
    public byte[] copyInputStream(InputStream in, OutputStream out, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md);
        byte[] buffer = new byte[4096];
        int read;
        while ((read = in.read(buffer)) != -1) {
            dos.write(buffer, 0, read); // CC: GENERAL/Undefined
        }
        dos.close(); // CC: API_MISUSE/UnexpectedCall "DigestOutputStream.close"
        return md.digest(trailer);
    }

    // ---------------------------------------------------------------------------------------
    // Complex cases - try blocks
    // ---------------------------------------------------------------------------------------

    /**
     * Uses try-with-resources and writes inside the block - NO ISSUE
     */
    public byte[] writeInTryWithResources(OutputStream out, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        try (DigestOutputStream dos = new DigestOutputStream(out, md)) {
            dos.write(42);
        }
        return md.digest(trailer);
    }

    /**
     * Uses try-with-resources but only calls the inherited write(byte[]) method - VULNERABILITY
     * <p>
     * Note: The inherited write(byte[]) is not counted as a write. The implicit close() at the
     * end of the try block is therefore reported as unexpected.
     */
    public byte[] writeWholeArrayInTryWithResources(OutputStream out, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] chunk = "0123456789abcdef".getBytes(); // 16 bytes
        try (DigestOutputStream dos = new DigestOutputStream(out, md)) {
            dos.write(chunk);
        } // Implicit close(); CC: API_MISUSE/UnexpectedCall "DigestOutputStream.close"
        return md.digest(trailer);
    }

    /**
     * Writes in a try block and closes the stream in the finally block - NO ISSUE
     */
    public byte[] closeInFinallyBlock(OutputStream out, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md);
        try {
            dos.write(42);
        } finally {
            dos.close();
        }
        return md.digest(trailer);
    }

    // ---------------------------------------------------------------------------------------
    // Complex cases - several objects and methods
    // ---------------------------------------------------------------------------------------

    /**
     * Hands the stream to a helper method that writes to it and closes it - NO ISSUE
     */
    public byte[] delegateWriteAndClose(OutputStream out, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(out, md);
        writeAndClose(dos);
        return md.digest(trailer);
    }

    /**
     * Helper method used by {@link #delegateWriteAndClose(OutputStream, byte[])}.
     */
    private static void writeAndClose(DigestOutputStream dos) throws IOException {
        dos.write(42);
        dos.close();
    }

    /**
     * Obtains the stream from a factory method and uses it correctly - VULNERABILITY
     * <p>
     * Note: Only the digest object inside the factory method is reported as never finalized.
     */
    public byte[] useStreamFromFactory(OutputStream out, byte[] trailer) throws Exception {
        DigestOutputStream dos = openDigestStream(out);
        dos.write(42);
        dos.close();
        return dos.getMessageDigest().digest(trailer);
    }

    /**
     * Factory method used by {@link #useStreamFromFactory(OutputStream, byte[])}.
     */
    private static DigestOutputStream openDigestStream(OutputStream out) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-256"); // CC: API_MISUSE/IncompleteOperation "java.security.MessageDigest"
        return new DigestOutputStream(out, md);
    }

    /**
     * Feeds one digest through two streams, one after the other - NO ISSUE
     */
    public byte[] shareDigestBetweenStreams(OutputStream first, OutputStream second, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream header = new DigestOutputStream(first, md);
        header.write(1);
        header.close();
        DigestOutputStream body = new DigestOutputStream(second, md);
        body.write(2);
        body.close();
        return md.digest(trailer);
    }

    /**
     * Chains two digest streams and only uses the outer one - VULNERABILITY
     * <p>
     * Note: The inner stream is written and closed through the outer stream only. CC does not
     * see these calls and reports the inner stream as incomplete.
     */
    public byte[] chainDigestStreams(OutputStream out, byte[] trailer) throws Exception {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        MessageDigest sha512 = MessageDigest.getInstance("SHA-512");
        DigestOutputStream inner = new DigestOutputStream(out, sha256); // CC: API_MISUSE/IncompleteOperation "java.security.DigestOutputStream"
        DigestOutputStream outer = new DigestOutputStream(inner, sha512);
        outer.write(42);
        outer.close();
        byte[] innerHash = sha256.digest(trailer);
        return sha512.digest(innerHash);
    }

    /**
     * Abandons a stream without closing it and reuses the variable for a second stream - VULNERABILITY
     */
    public byte[] replaceStreamWithoutClose(OutputStream first, OutputStream second, byte[] trailer) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        DigestOutputStream dos = new DigestOutputStream(first, md);
        dos.write(1); // The first stream is never closed; CC: API_MISUSE/IncompleteOperation "java.security.DigestOutputStream"
        dos = new DigestOutputStream(second, md);
        dos.write(2);
        dos.close();
        return md.digest(trailer);
    }
}