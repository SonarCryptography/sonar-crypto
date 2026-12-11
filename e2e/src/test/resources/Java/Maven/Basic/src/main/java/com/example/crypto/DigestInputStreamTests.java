package com.example.crypto;

import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.DigestInputStream;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;

/**
 * 49 static-analysis source fixtures for java.security.DigestInputStream.
 *
 * These are source fixtures, not a runnable JUnit suite.
 * DO NOT use the intentionally invalid cases in production.
 *
 * Target: Java 17.
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Inspected rules:
 * - JavaCryptographicArchitecture/src/DigestInputStream.crysl
 * - JavaCryptographicArchitecture/src/MessageDigest.crysl
 *
 * DigestInputStream rule:
 * - Models DigestInputStream(InputStream stream, MessageDigest digest).
 * - Models read() and read(byte[] data, int offset, int len).
 * - Models close().
 * - ORDER: Con, Read+, Close.
 * - CONSTRAINTS: length[data] >= offset + len; offset >= 0; len > 0.
 * - REQUIRES: generatedMessageDigest[digest] at construction.
 * - FORBIDDEN: on(boolean).
 * - ENSURES: digestedInputStream[stream, digest].
 * - Does NOT model the inherited whole-array overload read(byte[]).
 *   This differs from the CipherInputStream rule, which models it.
 * - Does not model readAllBytes(), skip(), mark(), reset(), available(),
 *   markSupported(), getMessageDigest(), or setMessageDigest().
 *
 * MessageDigest rule, as far as these fixtures depend on it:
 * - ORDER: Get, (DWOU | (Update+, Digest))+
 *   DWOU is digest(byte[]). Digest additionally covers digest() and
 *   digest(byte[], int, int).
 * - ENSURES generatedMessageDigest[this] after Get. The predicate holds in
 *   every non-error state reached after getInstance.
 * - Allowed algorithms: SHA-256, SHA-384, SHA-512. The plugin scans with the
 *   JCA-BouncyCastle-JCA bundle, whose MessageDigest allowlist is longer.
 *   These fixtures only use names with the same verdict in both variants:
 *   SHA-256, SHA-384, SHA-512 (allowed) and MD5 (not allowed).
 *
 * Rule/API distinctions:
 * - A read returning EOF still constitutes a Read event.
 * - Reading through EOF is not required by the rule.
 * - Unmodeled calls neither satisfy nor break Read+. A stream consumed only
 *   through read(byte[]) or readAllBytes() therefore reaches close() without
 *   a Read event, although DigestInputStream digests those bytes at runtime.
 * - Closing without reading and repeated closing are legal JCA operations,
 *   but violate this ORDER.
 * - on(boolean) is ordinary JCA API; the rule forbids every call to it.
 * - skip(), mark() and reset() change which bytes reach the digest, and
 *   setMessageDigest() replaces the digest. The rule sees none of them.
 *
 * Completing the MessageDigest:
 * - The stream updates its digest inside JDK code, which is not analyzed.
 *   No Update event is therefore observed on the MessageDigest object.
 * - The idiomatic zero-argument digest() after consuming the stream is
 *   consequently an unexpected call under the pinned MessageDigest ORDER
 *   (fixture 29).
 * - A MessageDigest that is never finalized in analyzed code is an
 *   incomplete operation at its getInstance call (fixture 31).
 * - Fixtures that isolate the stream rule finish with
 *   digest.digest(new byte[0]). This input-bearing overload may follow Get
 *   directly, adds no data, and returns the same hash as digest().
 *
 * Converter distinctions:
 * - Missing generatedMessageDigest -> GENERAL/ImproperGenerated.
 * - Violated comparison constraints -> GENERAL/Undefined.
 * - Comparison operands that cannot be resolved to constants are reported
 *   as imprecise extractions, which also convert to GENERAL/Undefined.
 * - Call to on(boolean) -> FORBIDDEN_METHOD/ForbiddenMethod.
 * - Order violations -> API_MISUSE/UnexpectedCall or IncompleteOperation.
 * - UnexpectedCall names the class through which the call is declared at
 *   the call site: "DigestInputStream.close" for a DigestInputStream-typed
 *   reference, "InputStream.close" for an InputStream-typed one (fixture 49).
 *
 * Analysis assumptions:
 * - Application-level analysis; JDK implementation bodies are not analyzed.
 * - Exception-handler code, including the compiler-generated handler copy
 *   of a finally block, is not on an analyzed control-flow path.
 * - Each numbered method is an independent fixture entry point.
 * - Supplied byte arrays are non-null.
 * - External MessageDigest and DigestInputStream arguments are non-null and
 *   usable at runtime, but deliberately lack analyzer-proven provenance.
 * - Helpers are analyzed in their callers' contexts.
 * - Ranged reads in NO ISSUE fixtures use constant offsets and lengths and
 *   locally allocated constant-size arrays, so every comparison operand is
 *   resolvable.
 *
 * ISSUE means at least one expected CC finding in the fixture.
 * NO ISSUE means no expected finding under the inspected rules.
 * Neither label is a general runtime or security guarantee.
 *
 * CC annotations identify the expected findings on their source lines.
 * Conditional labels apply only to the stated path. Incomplete-operation
 * labels are placed on the last modeled call of the incomplete object.
 *
 * Validation:
 * - Compiled with javac --release 17. Every fixture was executed to confirm
 *   the runtime behavior stated in its comment.
 * - Every expected finding, and the absence of findings on all other lines,
 *   was reproduced by running the analysis engine built from the
 *   CryptoAnalysis, Boomerang and SootUp sources pinned by the sonar-crypto
 *   repository on the compiled fixtures.
 * - For that run the two inspected rules were transcribed by hand from the
 *   pinned .crysl files and the plugin's error converter was mirrored.
 *   The plugin's own Maven/SonarQube test was NOT run.
 */
public class DigestInputStreamTests {

    // =========================================================================
    // SECTION 1: BASE CASES - VALID LIFECYCLES AND MODELED READ OVERLOADS
    // =========================================================================

    /** 01. Single-byte reads through EOF, close in finally - NO ISSUE. */
    public byte[] test01SingleByteReadLoop(byte[] input)
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(input), digest);

        try {
            while (stream.read() != -1) {
                // Each returned byte has already been folded into the digest.
            }
        } finally {
            stream.close();
        }

        return digest.digest(new byte[0]);
    }

    /**
     * 02. Ranged reads with a nonzero destination offset - NO ISSUE.
     * Offset four plus length 32 fits in the 40-byte destination.
     */
    public byte[] test02RangedReadLoop(byte[] input)
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-384");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(input), digest);
        byte[] buffer = new byte[40];

        try {
            while (stream.read(buffer, 4, 32) != -1) {
                // The destination content is irrelevant for the digest.
            }
        } finally {
            stream.close();
        }

        return digest.digest(new byte[0]);
    }

    /**
     * 03. Conventional read(buffer, 0, buffer.length) loop - NO ISSUE.
     * The length operand resolves to the local constant allocation size 64.
     * Contrast with the caller-supplied destination in fixture 23.
     */
    public byte[] test03WholeBufferRangedReadLoop(byte[] input)
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-512");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(input), digest);
        byte[] buffer = new byte[64];

        try {
            while (stream.read(buffer, 0, buffer.length) != -1) {
                // The destination content is irrelevant for the digest.
            }
        } finally {
            stream.close();
        }

        return digest.digest(new byte[0]);
    }

    /**
     * 04. Both modeled read overloads on the same instance - NO ISSUE.
     * Read events may be repeated and mixed.
     */
    public byte[] test04BothModeledReadOverloads(byte[] input)
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(input), digest);
        byte[] buffer = new byte[32];

        try {
            stream.read();
            stream.read(buffer, 8, 16);
        } finally {
            stream.close();
        }

        return digest.digest(new byte[0]);
    }

    /**
     * 05. Read from an empty underlying input - NO ISSUE.
     * Returning -1 still counts as the required Read event.
     * The result is the digest of the empty message.
     */
    public byte[] test05EmptyUnderlyingInput()
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(new byte[0]), digest);

        try {
            stream.read();
        } finally {
            stream.close();
        }

        return digest.digest(new byte[0]);
    }

    /**
     * 06. Read once and close before EOF - NO ISSUE under the rule.
     * The digest covers only the single consumed byte.
     * This is not a complete-content hashing example.
     */
    public byte[] test06CloseBeforeEndOfStream()
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest);

        try {
            stream.read();
        } finally {
            stream.close();
        }

        return digest.digest(new byte[0]);
    }

    /**
     * 07. Digest obtained through the provider-name factory overload - NO ISSUE.
     * SUN supplies SHA-512 in the OpenJDK reference implementation.
     * Provider arguments are not constrained by the MessageDigest rule.
     */
    public byte[] test07DigestFromNamedProvider(byte[] input)
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-512", "SUN");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(input), digest);

        try {
            while (stream.read() != -1) {
                // Each returned byte has already been folded into the digest.
            }
        } finally {
            stream.close();
        }

        return digest.digest(new byte[0]);
    }

    /**
     * 08. try-with-resources supplies the single Close event - NO ISSUE.
     * The resource is initialized by a constructor call, so the compiler
     * emits exactly one close on the normal path and no null check.
     */
    public byte[] test08TryWithResources(byte[] input)
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");

        try (DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(input), digest)) {
            while (stream.read() != -1) {
                // Each returned byte has already been folded into the digest.
            }
        }

        return digest.digest(new byte[0]);
    }

    /**
     * 09. Unmodeled status queries before the first modeled read - NO ISSUE.
     * available() and markSupported() neither satisfy nor invalidate Read+.
     */
    public byte[] test09StatusQueriesBeforeRead()
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest);

        try {
            stream.available();
            stream.markSupported();
            stream.read();
        } finally {
            stream.close();
        }

        return digest.digest(new byte[0]);
    }

    // =========================================================================
    // SECTION 2: EDGE CASES - UNMODELED READS AND ORDER VIOLATIONS
    // =========================================================================

    /**
     * 10. Stream consumed only through the whole-array overload - ISSUE.
     * read(byte[]) is inherited from FilterInputStream and is not a modeled
     * Read event. At runtime it delegates to the ranged overload, so every
     * byte IS digested; the rule nevertheless sees close() without a read.
     */
    public byte[] test10WholeArrayReadLoopOnly(byte[] input)
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(input), digest);
        byte[] buffer = new byte[64];

        while (stream.read(buffer) != -1) {
            // The destination content is irrelevant for the digest.
        }

        stream.close(); // CC: API_MISUSE/UnexpectedCall "DigestInputStream.close"

        return digest.digest(new byte[0]);
    }

    /**
     * 11. Stream consumed only through readAllBytes() - ISSUE.
     * readAllBytes() is unmodeled as well. Runtime digesting is correct;
     * the rule still sees close() without a preceding Read event.
     */
    public byte[] test11ReadAllBytesOnly(byte[] input)
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(input), digest);

        stream.readAllBytes();
        stream.close(); // CC: API_MISUSE/UnexpectedCall "DigestInputStream.close"

        return digest.digest(new byte[0]);
    }

    /**
     * 12. Whole-array read followed by one modeled read - NO ISSUE.
     * The unmodeled call is ignored; the single-byte read supplies Read+.
     */
    public byte[] test12WholeArrayReadThenModeledRead()
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest);
        byte[] buffer = new byte[16];

        try {
            stream.read(buffer);
            stream.read();
        } finally {
            stream.close();
        }

        return digest.digest(new byte[0]);
    }

    /**
     * 13. Stream constructed and abandoned - ISSUE.
     * The incomplete-operation location is the last modeled call:
     * the constructor.
     */
    public byte[] test13AbandonedAfterConstruction()
            throws GeneralSecurityException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream unused = new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest); // CC: API_MISUSE/IncompleteOperation "java.security.DigestInputStream"

        return digest.digest(new byte[0]);
    }

    /**
     * 14. Read performed, close forgotten - ISSUE.
     * The incomplete-operation location is the read, not the constructor.
     */
    public byte[] test14ReadWithoutClose()
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest);

        stream.read(); // CC: API_MISUSE/IncompleteOperation "java.security.DigestInputStream"

        return digest.digest(new byte[0]);
    }

    /**
     * 15. Close immediately after construction - ISSUE.
     * Legal JCA cleanup, but rejected by the Read+ requirement.
     */
    public byte[] test15CloseWithoutRead()
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest);

        stream.close(); // CC: API_MISUSE/UnexpectedCall "DigestInputStream.close"

        return digest.digest(new byte[0]);
    }

    /**
     * 16. Close twice after a read - ISSUE.
     * Repeated close is harmless at runtime; the ORDER permits one Close.
     */
    public byte[] test16DoubleClose()
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest);

        stream.read();
        stream.close();
        stream.close(); // CC: API_MISUSE/UnexpectedCall "DigestInputStream.close"

        return digest.digest(new byte[0]);
    }

    /**
     * 17. Read after the modeled lifecycle has ended - ISSUE.
     * ByteArrayInputStream remains readable after close, so this particular
     * source does not fail at runtime. Other sources may throw.
     */
    public byte[] test17ReadAfterClose()
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest);

        stream.read();
        stream.close();
        stream.read(); // CC: API_MISUSE/UnexpectedCall "DigestInputStream.read"

        return digest.digest(new byte[0]);
    }

    // =========================================================================
    // SECTION 3: EDGE CASES - RANGED-READ CONSTRAINTS AND THE FORBIDDEN METHOD
    //
    // A ranged read remains a Read event when one of its constraints fails,
    // so none of these fixtures has an additional order finding.
    // =========================================================================

    /**
     * 18. Negative destination offset - ISSUE.
     * Only offset >= 0 fails: offset + len is zero and len is positive.
     * Intentionally runtime-invalid: IndexOutOfBoundsException.
     */
    public byte[] test18NegativeDestinationOffset()
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest);
        byte[] destination = new byte[16];

        try {
            stream.read(destination, -1, 1); // CC: GENERAL/Undefined
        } finally {
            stream.close();
        }

        return digest.digest(new byte[0]);
    }

    /**
     * 19. Explicit zero length - ISSUE.
     * Legal JCA no-op returning zero, but len > 0 fails.
     * This is a rule-policy distinction, not an inherently insecure read.
     */
    public byte[] test19ZeroLengthRangedRead()
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest);
        byte[] destination = new byte[16];

        try {
            stream.read(destination, 0, 0); // CC: GENERAL/Undefined
        } finally {
            stream.close();
        }

        return digest.digest(new byte[0]);
    }

    /**
     * 20. Negative requested length - ISSUE.
     * Only len > 0 fails: offset is valid and 16 >= 0 + (-1) holds.
     * Intentionally runtime-invalid: IndexOutOfBoundsException.
     */
    public byte[] test20NegativeReadLength()
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest);
        byte[] destination = new byte[16];

        try {
            stream.read(destination, 0, -1); // CC: GENERAL/Undefined
        } finally {
            stream.close();
        }

        return digest.digest(new byte[0]);
    }

    /**
     * 21. Requested range exceeds the destination - ISSUE.
     * Only length[data] >= offset + len fails: eight plus nine exceeds 16.
     * Intentionally runtime-invalid: IndexOutOfBoundsException.
     */
    public byte[] test21DestinationRangeExceedsArray()
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest);
        byte[] destination = new byte[16];

        try {
            stream.read(destination, 8, 9); // CC: GENERAL/Undefined
        } finally {
            stream.close();
        }

        return digest.digest(new byte[0]);
    }

    /**
     * 22. Range ends exactly at the end of the destination - NO ISSUE.
     * Eight plus eight equals 16, and the comparison is non-strict.
     * Contrast with fixture 21.
     */
    public byte[] test22RangeEndsExactlyAtArrayEnd()
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest);
        byte[] destination = new byte[16];

        try {
            stream.read(destination, 8, 8);
        } finally {
            stream.close();
        }

        return digest.digest(new byte[0]);
    }

    /**
     * 23. Ranged read into a caller-supplied destination - ISSUE.
     * The array enters through a parameter, so length[data] cannot be
     * resolved and the comparison is reported as an imprecise extraction.
     * This is an analysis-precision finding, not proof of an invalid range.
     * Assume the destination holds at least eight bytes at runtime.
     */
    public byte[] test23CallerSuppliedDestination(byte[] destination)
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest);

        try {
            stream.read(destination, 0, 8); // CC: GENERAL/Undefined
        } finally {
            stream.close();
        }

        return digest.digest(new byte[0]);
    }

    /**
     * 24. Digest updates switched off and on again - ISSUE.
     * The rule forbids every call to on(boolean), including on(true).
     * Bytes read while the digest function is off never reach the digest.
     * The modeled lifecycle itself is complete.
     */
    public byte[] test24DigestFunctionToggled()
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest);

        try {
            stream.on(false); // CC: FORBIDDEN_METHOD/ForbiddenMethod "DigestInputStream.on"
            stream.read();
            stream.on(true); // CC: FORBIDDEN_METHOD/ForbiddenMethod "DigestInputStream.on"
            stream.read();
        } finally {
            stream.close();
        }

        return digest.digest(new byte[0]);
    }

    // =========================================================================
    // SECTION 4: DIGEST PROVENANCE AND MESSAGEDIGEST-SIDE FINDINGS
    // =========================================================================

    /**
     * 25. MD5 digest - ISSUE.
     * MD5 is outside the algorithm allowlist. The MessageDigest therefore
     * does not ensure generatedMessageDigest, and the missing predicate
     * surfaces at the stream constructor.
     */
    public byte[] test25DisallowedDigestAlgorithm(byte[] input)
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("MD5"); // CC: ALGORITHM/InvalidValue "MD5"
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(input), digest); // CC: GENERAL/ImproperGenerated

        try {
            while (stream.read() != -1) {
                // Each returned byte has already been folded into the digest.
            }
        } finally {
            stream.close();
        }

        return digest.digest(new byte[0]);
    }

    /**
     * 26. External digest lacks analyzer-proven generatedMessageDigest - ISSUE.
     * Missing provenance is not proof that the supplied digest is weak.
     * The external object is not tracked, so its zero-argument digest() has
     * no finding here. Contrast with fixture 29.
     */
    public byte[] test26UnprovenExternalDigest(MessageDigest externalDigest, byte[] input)
            throws IOException {
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(input), externalDigest); // CC: GENERAL/ImproperGenerated

        try {
            while (stream.read() != -1) {
                // Each returned byte has already been folded into the digest.
            }
        } finally {
            stream.close();
        }

        return externalDigest.digest();
    }

    /**
     * 27. Null digest - ISSUE.
     * The constructor stores null without validation; no predicate exists.
     * The empty source keeps this runtime-harmless: a nonempty source would
     * throw NullPointerException on the first digested byte.
     */
    public int test27NullDigest()
            throws IOException {
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(new byte[0]), null); // CC: GENERAL/ImproperGenerated

        try {
            return stream.read();
        } finally {
            stream.close();
        }
    }

    /**
     * 28. Conditional digest source: unproven external versus local - NO ISSUE.
     * COVERAGE GAP. The predicate check is per call site, not per path: the
     * locally created digest ensures generatedMessageDigest at the
     * constructor, which also covers the external-digest path.
     * Contrast with fixture 26.
     */
    public byte[] test28ConditionalDigestSource(MessageDigest externalDigest, boolean useExternal)
            throws GeneralSecurityException, IOException {
        MessageDigest digest = useExternal
                ? externalDigest
                : MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest);

        try {
            stream.read();
        } finally {
            stream.close();
        }

        return digest.digest(new byte[0]);
    }

    /**
     * 29. Idiomatic zero-argument digest() after consuming the stream - ISSUE.
     * The stream lifecycle is complete; the finding belongs to the
     * MessageDigest. Its ORDER requires an Update event before digest(),
     * and the stream's internal updates are not observed.
     * This is correct JCA usage and yields the expected hash at runtime.
     */
    public byte[] test29ZeroArgumentDigestAfterStream(byte[] input)
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(input), digest);

        try {
            while (stream.read() != -1) {
                // Each returned byte has already been folded into the digest.
            }
        } finally {
            stream.close();
        }

        return digest.digest(); // CC: API_MISUSE/UnexpectedCall "MessageDigest.digest"
    }

    /**
     * 30. Explicit prefix update before wrapping, zero-argument digest() - NO ISSUE.
     * The application-level update supplies the Update event that fixture 29
     * lacks. generatedMessageDigest still holds after the update, so the
     * constructor requirement is satisfied.
     */
    public byte[] test30PrefixUpdateBeforeWrapping(byte[] input)
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update((byte) 0x01);

        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(input), digest);

        try {
            while (stream.read() != -1) {
                // Each returned byte has already been folded into the digest.
            }
        } finally {
            stream.close();
        }

        return digest.digest();
    }

    /**
     * 31. Digest value never retrieved - ISSUE.
     * The stream lifecycle is complete; the MessageDigest is left after Get.
     * The incomplete-operation location is its getInstance call.
     */
    public int test31DigestNeverCompleted(byte[] input)
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256"); // CC: API_MISUSE/IncompleteOperation "java.security.MessageDigest"
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(input), digest);
        int count = 0;

        try {
            while (stream.read() != -1) {
                count++;
            }
        } finally {
            stream.close();
        }

        return count;
    }

    /**
     * 32. Digest retrieved only through getMessageDigest() - ISSUE.
     * At runtime the getter returns the wrapped digest and the hash is
     * correct. The analysis does not connect the returned reference to the
     * original object, which therefore stays incomplete after Get.
     */
    public byte[] test32DigestRetrievedThroughGetter(byte[] input)
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256"); // CC: API_MISUSE/IncompleteOperation "java.security.MessageDigest"
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(input), digest);

        try {
            while (stream.read() != -1) {
                // Each returned byte has already been folded into the digest.
            }
        } finally {
            stream.close();
        }

        return stream.getMessageDigest().digest(new byte[0]);
    }

    /**
     * 33. Digest replaced through setMessageDigest() - NO ISSUE.
     * COVERAGE GAP. The replacement is an unproven external digest, yet
     * setMessageDigest() is unmodeled and carries no predicate requirement.
     * The original digest receives no data and is finalized empty.
     * Contrast with fixture 26.
     */
    public byte[][] test33DigestReplacedThroughSetter(MessageDigest externalReplacement)
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest);

        stream.setMessageDigest(externalReplacement);

        try {
            while (stream.read() != -1) {
                // Bytes are folded into the replacement digest.
            }
        } finally {
            stream.close();
        }

        byte[] originalHash = digest.digest(new byte[0]);
        byte[] replacementHash = externalReplacement.digest();

        return new byte[][] {originalHash, replacementHash};
    }

    // =========================================================================
    // SECTION 5: COMPLEX CASES - ALIASES, HELPERS, FIELDS AND CONTROL FLOW
    // =========================================================================

    /**
     * 34. Read through an alias and close through the original - NO ISSUE.
     * Both references identify the same stream.
     */
    public byte[] test34LocalAlias()
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream original = new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest);
        DigestInputStream alias = original;

        try {
            alias.read();
        } finally {
            original.close();
        }

        return digest.digest(new byte[0]);
    }

    /**
     * 35. Stream used through an InputStream-typed reference - NO ISSUE.
     * read() and close() declared on the supertype still match the modeled
     * events of the tracked DigestInputStream object.
     */
    public byte[] test35UsedThroughInputStreamReference(byte[] input)
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        InputStream stream = new DigestInputStream(new ByteArrayInputStream(input), digest);

        try {
            while (stream.read() != -1) {
                // Each returned byte has already been folded into the digest.
            }
        } finally {
            stream.close();
        }

        return digest.digest(new byte[0]);
    }

    /**
     * 36. Stream constructed in a helper and completed by its caller -
     * NO ISSUE. Returning the stream is not inherently incomplete, and the
     * digest keeps its predicate when passed into the helper.
     */
    public byte[] test36StreamReturnedByHelper()
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = openSampleStream(digest);

        try {
            stream.read();
        } finally {
            stream.close();
        }

        return digest.digest(new byte[0]);
    }

    /**
     * 37. Required read and close both occur in helpers - NO ISSUE.
     * The complete caller-context sequence is Con, Read, Close.
     */
    public byte[] test37ReadAndCloseInHelpers()
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest);

        readOneByteInHelper(stream);
        closeInHelper(stream);

        return digest.digest(new byte[0]);
    }

    /**
     * 38. Stream stored in a fresh holder field - NO ISSUE.
     * Field storage does not create a second stream or lifecycle.
     */
    public byte[] test38FieldStoredStream()
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        StreamHolder holder = new StreamHolder();
        holder.stream = new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest);

        try {
            holder.stream.read();
        } finally {
            holder.stream.close();
        }

        return digest.digest(new byte[0]);
    }

    /**
     * 39. Fresh digest and stream completed in each loop iteration - NO ISSUE.
     * Zero iterations create no object and therefore no incomplete lifecycle.
     * Neither object is reused across iterations.
     */
    public byte[][] test39FreshStreamPerIteration(int count)
            throws GeneralSecurityException, IOException {
        byte[][] hashes = new byte[Math.max(count, 0)][];

        for (int i = 0; i < count; i++) {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest);

            stream.read();
            stream.close();

            hashes[i] = digest.digest(new byte[0]);
        }

        return hashes;
    }

    /**
     * 40. Read occurs on only one branch - ISSUE.
     * close() is unexpected under the rule when performRead is false.
     */
    public byte[] test40ConditionallyMissingRead(boolean performRead)
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest);

        if (performRead) {
            stream.read();
        }

        stream.close(); // CC: API_MISUSE/UnexpectedCall "DigestInputStream.close"

        return digest.digest(new byte[0]);
    }

    /**
     * 41. A possibly empty loop is the only source of Read events - ISSUE.
     * close() is unexpected only on the zero-iteration path.
     */
    public byte[] test41ZeroIterationReadLoop(int count)
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest);

        for (int i = 0; i < count; i++) {
            stream.read();
        }

        stream.close(); // CC: API_MISUSE/UnexpectedCall "DigestInputStream.close"

        return digest.digest(new byte[0]);
    }

    /**
     * 42. Early return skips close after a read - ISSUE.
     * The finding applies only when abort is true; the other path completes
     * the same stream. The digest is finalized on both paths.
     */
    public byte[] test42EarlyReturnSkipsClose(boolean abort)
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest);

        stream.read(); // CC: API_MISUSE/IncompleteOperation "java.security.DigestInputStream"

        if (abort) {
            return digest.digest(new byte[0]);
        }

        stream.close();

        return digest.digest(new byte[0]);
    }

    /**
     * 43. Two independent streams are read, but only one is closed - ISSUE.
     * Closing completed must not complete forgotten's lifecycle.
     */
    public byte[][] test43ClosesOnlyOneOfTwoStreams()
            throws GeneralSecurityException, IOException {
        MessageDigest completedDigest = MessageDigest.getInstance("SHA-256");
        MessageDigest forgottenDigest = MessageDigest.getInstance("SHA-256");
        DigestInputStream completed = new DigestInputStream(new ByteArrayInputStream(sampleInput()), completedDigest);
        DigestInputStream forgotten = new DigestInputStream(new ByteArrayInputStream(sampleInput()), forgottenDigest);

        completed.read();
        forgotten.read(); // CC: API_MISUSE/IncompleteOperation "java.security.DigestInputStream"

        completed.close();

        byte[] completedHash = completedDigest.digest(new byte[0]);
        byte[] forgottenHash = forgottenDigest.digest(new byte[0]);

        return new byte[][] {completedHash, forgottenHash};
    }

    /**
     * 44. Invalid offset returned by a helper - ISSUE.
     * The finding belongs to the ranged read, not the helper invocation.
     * Exercises interprocedural extraction of a constrained argument.
     * Intentionally runtime-invalid: IndexOutOfBoundsException.
     */
    public byte[] test44InvalidOffsetReturnedByHelper()
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest);
        byte[] destination = new byte[16];
        int offset = negativeOffset();

        try {
            stream.read(destination, offset, 1); // CC: GENERAL/Undefined
        } finally {
            stream.close();
        }

        return digest.digest(new byte[0]);
    }

    /**
     * 45. Stream consumed and closed only through a buffering wrapper - ISSUE.
     * Runtime digesting and cleanup are correct: the wrapper reads from and
     * closes the DigestInputStream inside JDK code. No Read or Close event is
     * observed on the tracked object, which stays incomplete after Con.
     */
    public byte[] test45ConsumedThroughBufferingWrapper(byte[] input)
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream digesting = new DigestInputStream(new ByteArrayInputStream(input), digest); // CC: API_MISUSE/IncompleteOperation "java.security.DigestInputStream"
        BufferedInputStream buffered = new BufferedInputStream(digesting);

        try {
            while (buffered.read() != -1) {
                // Bytes reach the digest through the wrapped stream.
            }
        } finally {
            buffered.close();
        }

        return digest.digest(new byte[0]);
    }

    /**
     * 46. Unfinished stream handed to an unknown caller - ISSUE.
     * No analyzed code reads or closes the stream or finalizes the digest,
     * so both objects are incomplete at their last modeled calls.
     * Contrast with fixture 36, whose caller is part of the analyzed code.
     */
    public DigestInputStream test46StreamEscapesToUnknownCaller(byte[] input)
            throws GeneralSecurityException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256"); // CC: API_MISUSE/IncompleteOperation "java.security.MessageDigest"

        return new DigestInputStream(new ByteArrayInputStream(input), digest); // CC: API_MISUSE/IncompleteOperation "java.security.DigestInputStream"
    }

    /**
     * 47. Externally created stream closed without any read - NO ISSUE.
     * COVERAGE GAP. No construction is visible, so the object is not
     * tracked and the missing Read event goes unnoticed.
     * Contrast with fixture 15.
     */
    public void test47ExternalStreamClosedWithoutRead(DigestInputStream externalStream)
            throws IOException {
        externalStream.close();
    }

    /**
     * 48. mark/reset and skip distort the digested content - NO ISSUE.
     * COVERAGE GAP. The first byte is digested twice because reset() replays
     * it, and the four skipped bytes never reach the digest. The modeled
     * lifecycle is nevertheless complete.
     */
    public byte[] test48RepositioningDistortsDigest()
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        DigestInputStream stream = new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest);

        try {
            stream.mark(8);
            stream.read();
            stream.reset();
            stream.read();
            stream.skip(4);
        } finally {
            stream.close();
        }

        return digest.digest(new byte[0]);
    }

    /**
     * 49. Close without read through an InputStream-typed reference - ISSUE.
     * Same order violation as fixture 15 on the same kind of object.
     * The finding names the call as declared at the call site:
     * InputStream.close. Contrast with the complete lifecycle in fixture 35.
     */
    public byte[] test49CloseWithoutReadThroughInputStreamReference()
            throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        InputStream stream = new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest);

        stream.close(); // CC: API_MISUSE/UnexpectedCall "InputStream.close"

        return digest.digest(new byte[0]);
    }

    // =========================================================================
    // HELPERS: NOT ADDITIONAL NUMBERED FIXTURES
    // =========================================================================

    /** Public synthetic payload, not key material. */
    private static byte[] sampleInput() {
        return new byte[64];
    }

    /** Called only by fixture 36; its caller reads and closes this instance. */
    private static DigestInputStream openSampleStream(MessageDigest digest) {
        return new DigestInputStream(new ByteArrayInputStream(sampleInput()), digest);
    }

    /** Called only by fixture 37. */
    private static int readOneByteInHelper(DigestInputStream stream)
            throws IOException {
        return stream.read();
    }

    /** Called only by fixture 37, after its required Read event. */
    private static void closeInHelper(DigestInputStream stream)
            throws IOException {
        stream.close();
    }

    /** Called only by fixture 44. */
    private static int negativeOffset() {
        return -1;
    }

    private static final class StreamHolder {
        private DigestInputStream stream;
    }
}