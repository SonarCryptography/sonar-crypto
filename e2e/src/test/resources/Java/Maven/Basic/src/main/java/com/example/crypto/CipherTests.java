package com.example.crypto;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Security;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;
import java.util.Random;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;

/**
 * Static-analysis fixtures for javax.crypto.Cipher.
 *
 * These are source fixtures, not a runnable JUnit suite.
 * DO NOT use intentionally insecure or runtime-error cases in production.
 *
 * Expectations target Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * "NO ISSUE" means no finding expected under the inspected CrySL rules,
 * not that an entire encryption protocol is production-ready.
 * In particular, CTR, CFB and OFB do not supply authentication themselves.
 *
 * General assumptions:
 * - Supplied byte arrays, chunk arrays and chunk entries are non-null.
 * - Provider-specific fixtures assume OpenJDK's SunJCE is installed.
 * - External-key fixtures assume runtime-compatible AES keys but deliberately
 *   provide no generatedKey provenance.
 * - Ciphertext-storage formats and key-management protocols are not modeled.
 *
 * Important rule/API distinctions:
 * - Input-bearing doFinal overloads can follow initialization directly.
 * - Zero-argument/output-only doFinal requires a preceding Update event.
 * - Consecutive initialization is allowed before AAD or message processing.
 * - Reinitialization while data is pending is outside the inspected order.
 * - AES/CBC and AES/ECB are excluded by the inspected mode allowlist.
 * - Randomized IV origin does not establish per-encryption nonce uniqueness.
 * - wrap is modeled, but unwrap is absent from this Cipher rule.
 *
 * CC annotations identify intended primary diagnostics. Additional findings,
 * diagnostic locations and path sensitivity must be verified by scanning.
 */
public class CipherTests {

    private static final String HARDCODED_AES_KEY = "0123456789abcdef";

    private static final byte[] STATIC_AES_KEY = new byte[] {
            0, 1, 2, 3, 4, 5, 6, 7,
            8, 9, 10, 11, 12, 13, 14, 15
    };

    // =========================================================================
    // SECTION 1: VALID USAGES, OVERLOADS AND FALSE-POSITIVE REGRESSIONS
    // =========================================================================

    /**
     * 01. AES-GCM round trip and rejection of a corrupted authentication tag -
     * NO ISSUE. Authentication failure is expected, not API misuse.
     */
    public boolean test01GcmRoundTripAndTamperRejection(byte[] plaintext)
            throws GeneralSecurityException {
        SecretKey key = newAesKey();
        GCMParameterSpec parameters = freshGcmParameters();

        Cipher encryptor = Cipher.getInstance("AES/GCM/NoPadding");
        encryptor.init(Cipher.ENCRYPT_MODE, key, parameters);
        byte[] ciphertext = encryptor.doFinal(plaintext);

        Cipher decryptor = Cipher.getInstance("AES/GCM/NoPadding");
        decryptor.init(Cipher.DECRYPT_MODE, key, parameters);
        byte[] recovered = decryptor.doFinal(ciphertext);

        byte[] tampered = ciphertext.clone();
        tampered[tampered.length - 1] ^= 0x01;

        Cipher tagVerifier = Cipher.getInstance("AES/GCM/NoPadding");
        tagVerifier.init(Cipher.DECRYPT_MODE, key, parameters);

        try {
            tagVerifier.doFinal(tampered);
            return false;
        } catch (AEADBadTagException expected) {
            return Arrays.equals(plaintext, recovered);
        }
    }

    /**
     * 02. Empty plaintext with all three updateAAD overloads - NO ISSUE.
     * Every AAD event precedes message processing; the result contains a tag.
     */
    public byte[] test02EmptyGcmMessageWithAllAadOverloads(byte[] externalAad)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, newAesKey(), freshGcmParameters());

        byte[] framedAad = new byte[] {
                10, 11, 12, 13, 14, 15, 16, 17
        };

        cipher.updateAAD(new byte[] {1, 2});
        cipher.updateAAD(framedAad, 2, 4);
        cipher.updateAAD(ByteBuffer.wrap(externalAad).asReadOnlyBuffer());

        return cipher.doFinal(new byte[0]);
    }

    /**
     * 03. Incremental encryption followed by zero-argument doFinal - NO ISSUE.
     * update may return null; every produced ciphertext fragment is retained.
     */
    public byte[] test03GcmIncrementalEncryption(byte[] first, byte[] second)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, newAesKey(), freshGcmParameters());

        byte[] firstOutput = cipher.update(first);
        byte[] secondOutput = cipher.update(second);
        byte[] finalOutput = cipher.doFinal();

        return concatenate(firstOutput, secondOutput, finalOutput);
    }

    /**
     * 04. Ranged input and output-buffer offset - NO ISSUE.
     * Eight input bytes plus the 16-byte tag fit at output offset four.
     */
    public byte[] test04GcmRangedInputAndOutputOffset()
            throws GeneralSecurityException {
        byte[] input = new byte[] {
                0, 1, 2, 3, 4, 5, 6, 7,
                8, 9, 10, 11, 12, 13, 14, 15
        };
        byte[] output = new byte[40];

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, newAesKey(), freshGcmParameters());

        int written = cipher.doFinal(input, 2, 8, output, 4);
        return Arrays.copyOfRange(output, 4, 4 + written);
    }

    /**
     * 05. Read-only direct input buffer and writable direct output buffer -
     * NO ISSUE. doFinal(ByteBuffer, ByteBuffer) is input-bearing.
     */
    public byte[] test05GcmDirectByteBuffers(byte[] plaintext)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, newAesKey(), freshGcmParameters());

        ByteBuffer directInput = ByteBuffer.allocateDirect(plaintext.length);
        directInput.put(plaintext);
        directInput.flip();

        ByteBuffer input = directInput.asReadOnlyBuffer();
        ByteBuffer output =
                ByteBuffer.allocateDirect(cipher.getOutputSize(input.remaining()));

        int written = cipher.doFinal(input, output);
        output.flip();

        byte[] result = new byte[written];
        output.get(result);
        return result;
    }

    /**
     * 06. Both getInstance provider overloads - NO ISSUE.
     * The named provider and Provider object both refer to SunJCE.
     */
    public boolean test06ProviderNameAndProviderObject(byte[] plaintext)
            throws GeneralSecurityException {
        SecretKey key = newAesKey();
        GCMParameterSpec parameters = freshGcmParameters();
        Provider provider = Security.getProvider("SunJCE");

        Cipher encryptor =
                Cipher.getInstance("AES/GCM/NoPadding", "SunJCE");
        encryptor.init(Cipher.ENCRYPT_MODE, key, parameters);
        byte[] ciphertext = encryptor.doFinal(plaintext);

        Cipher decryptor =
                Cipher.getInstance("AES/GCM/NoPadding", provider);
        decryptor.init(Cipher.DECRYPT_MODE, key, parameters);

        return Arrays.equals(plaintext, decryptor.doFinal(ciphertext));
    }

    /**
     * 07. Allowlisted AES-CTR with fresh IV and explicit SecureRandom -
     * NO ISSUE. Covers init(int, Key, AlgorithmParameterSpec, SecureRandom).
     */
    public byte[] test07CtrWithExplicitRandom(byte[] plaintext)
            throws GeneralSecurityException {
        SecureRandom random = new SecureRandom();
        byte[] iv = new byte[16];
        random.nextBytes(iv);

        IvParameterSpec parameters = new IvParameterSpec(iv);

        Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, newAesKey(), parameters, random);
        return cipher.doFinal(plaintext);
    }

    /**
     * 08. Allowlisted OFB and CFB transformations - NO ISSUE.
     * Each independent encryption receives a fresh IV.
     */
    public byte[][] test08FeedbackModes(byte[] plaintext)
            throws GeneralSecurityException {
        SecretKey key = newAesKey();

        Cipher ofb = Cipher.getInstance("AES/OFB/NoPadding");
        ofb.init(Cipher.ENCRYPT_MODE, key, freshIvParameters());
        byte[] ofbCiphertext = ofb.doFinal(plaintext);

        Cipher cfb = Cipher.getInstance("AES/CFB/NoPadding");
        cfb.init(Cipher.ENCRYPT_MODE, key, freshIvParameters());
        byte[] cfbCiphertext = cfb.doFinal(plaintext);

        return new byte[][] {ofbCiphertext, cfbCiphertext};
    }

    /**
     * 09. RSA-OAEP wrapping of a generated AES key - NO ISSUE.
     * The wrapping branch is completed by wrap, not doFinal.
     */
    public byte[] test09RsaOaepKeyWrapping()
            throws GeneralSecurityException {
        KeyPair pair = newRsaKeyPair();
        SecretKey keyToWrap = newAesKey();

        Cipher wrapper =
                Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        wrapper.init(
                Cipher.WRAP_MODE,
                pair.getPublic(),
                oaepSha256Parameters());

        return wrapper.wrap(keyToWrap);
    }

    /**
     * 10. RSA-OAEP encryption/decryption with explicit SHA-256 MGF1 -
     * NO ISSUE. The short public test message fits the OAEP input limit.
     */
    public boolean test10RsaOaepRoundTrip()
            throws GeneralSecurityException {
        KeyPair pair = newRsaKeyPair();
        OAEPParameterSpec parameters = oaepSha256Parameters();
        byte[] plaintext = new byte[] {1, 2, 3, 4};

        Cipher encryptor =
                Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        encryptor.init(Cipher.ENCRYPT_MODE, pair.getPublic(), parameters);
        byte[] ciphertext = encryptor.doFinal(plaintext);

        Cipher decryptor =
                Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        decryptor.init(Cipher.DECRYPT_MODE, pair.getPrivate(), parameters);

        return Arrays.equals(plaintext, decryptor.doFinal(ciphertext));
    }

    // =========================================================================
    // SECTION 2: ALGORITHM AND MODE FINDINGS
    // =========================================================================

    /**
     * 11. DES combined with a hardcoded String key.
     * Uses eight key bytes so that key length is not a separate runtime error.
     */
    public byte[] test11DesWithHardcodedStringKey(byte[] plaintext)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("DES"); // CC: ALGORITHM/InvalidValue "DES"

        SecretKeySpec key = new SecretKeySpec("12345678".getBytes(StandardCharsets.UTF_8), "DES"); // CC: ALGORITHM/InvalidValue "DES", KEY_MATERIAL/ForbiddenType "java.lang.String", KEY_MATERIAL/ImproperGenerated

        cipher.init(Cipher.ENCRYPT_MODE, key); // CC: KEY_MATERIAL/ImproperGenerated
        return cipher.doFinal(plaintext);
    }

    /**
     * 12. AES-ECB with a securely generated key - MODE FINDING.
     * Fixed, block-aligned input isolates the mode issue.
     */
    public byte[] test12EcbWithGeneratedKey()
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/ECB/NoPadding"); // CC: MODE/InvalidValue "ECB"
        cipher.init(Cipher.ENCRYPT_MODE, newAesKey());

        return cipher.doFinal(new byte[32]);
    }

    /**
     * 13. AES-CBC with a securely generated IV - MODE POLICY FINDING.
     * CBC is excluded by this rule even when IV generation is sound.
     */
    public byte[] test13CbcWithFreshIv(byte[] plaintext)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding"); // CC: MODE/InvalidValue "CBC"
        cipher.init(Cipher.ENCRYPT_MODE, newAesKey(), freshIvParameters());

        return cipher.doFinal(plaintext);
    }

    /**
     * 14. Bare AES transformation - MODE FINDING.
     * The rule sees an empty mode; SunJCE defaults to ECB/PKCS5Padding.
     */
    public byte[] test14ProviderDefaultAesTransformation(byte[] plaintext)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES"); // CC: MODE/InvalidValue "AES"
        cipher.init(Cipher.ENCRYPT_MODE, newAesKey());

        return cipher.doFinal(plaintext);
    }

    /**
     * 15. Disallowed transformation returned by a helper.
     * The finding belongs on the consuming Cipher factory invocation.
     */
    public byte[] test15WeakTransformationThroughHelper()
            throws GeneralSecurityException {
        String transformation = legacyEcbTransformation();

        Cipher cipher = Cipher.getInstance(transformation); // CC: MODE/InvalidValue "ECB"
        cipher.init(Cipher.ENCRYPT_MODE, newAesKey());

        return cipher.doFinal(new byte[16]);
    }

    /**
     * 16. Unsupported NULL transformation and abandoned lifecycle.
     * Mirrors the source-level expectation in WeakCryptoExamples.
     * Cipher.getInstance("NULL") is not the same as constructing NullCipher.
     */
    public void test16UnsupportedNullTransformation()
            throws GeneralSecurityException {
        Cipher unused = Cipher.getInstance("NULL"); // CC: ALGORITHM/InvalidValue "NULL", API_MISUSE/IncompleteOperation "javax.crypto.Cipher"
    }

    // =========================================================================
    // SECTION 3: KEY AND PARAMETER PROVENANCE FINDINGS
    // =========================================================================

    /** 17. Hardcoded String AES key; failure propagates to Cipher.init. */
    public byte[] test17HardcodedStringAesKey(byte[] plaintext)
            throws GeneralSecurityException {
        SecretKeySpec key = new SecretKeySpec(HARDCODED_AES_KEY.getBytes(StandardCharsets.UTF_8), "AES"); // CC: KEY_MATERIAL/ForbiddenType "java.lang.String", KEY_MATERIAL/ImproperGenerated

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, freshGcmParameters()); // CC: KEY_MATERIAL/ImproperGenerated

        return cipher.doFinal(plaintext);
    }

    /** 18. Hardcoded byte-array AES key without a String origin. */
    public byte[] test18HardcodedByteArrayAesKey(byte[] plaintext)
            throws GeneralSecurityException {
        SecretKeySpec key = new SecretKeySpec(STATIC_AES_KEY, "AES"); // CC: KEY_MATERIAL/ImproperGenerated

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, freshGcmParameters()); // CC: KEY_MATERIAL/ImproperGenerated

        return cipher.doFinal(plaintext);
    }

    /** 19. java.util.Random key material does not establish approved provenance. */
    public byte[] test19WeakRandomAesKey(byte[] plaintext)
            throws GeneralSecurityException {
        byte[] material = new byte[32];
        new Random().nextBytes(material);

        SecretKeySpec key = new SecretKeySpec(material, "AES"); // CC: KEY_MATERIAL/ImproperGenerated

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, freshGcmParameters()); // CC: KEY_MATERIAL/ImproperGenerated

        return cipher.doFinal(plaintext);
    }

    /**
     * 20. External AES key without generatedKey evidence.
     * Missing analyzer provenance is not proof that the key is weak.
     */
    public byte[] test20UnprovenExternalKey(
            SecretKey unprovenKey, byte[] plaintext)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, unprovenKey, freshGcmParameters()); // CC: KEY_MATERIAL/ImproperGenerated

        return cipher.doFinal(plaintext);
    }

    /** 21. All-zero GCM IV; missing preparedGCM propagates to initialization. */
    public byte[] test21FixedGcmIv(byte[] plaintext)
            throws GeneralSecurityException {
        byte[] iv = new byte[12];
        GCMParameterSpec parameters = new GCMParameterSpec(128, iv); // CC: KEY_MATERIAL/ImproperGenerated

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, newAesKey(), parameters); // CC: KEY_MATERIAL/ImproperGenerated

        return cipher.doFinal(plaintext);
    }

    /** 22. GCM IV generated by java.util.Random instead of SecureRandom. */
    public byte[] test22WeakRandomGcmIv(byte[] plaintext)
            throws GeneralSecurityException {
        byte[] iv = new byte[12];
        new Random().nextBytes(iv);

        GCMParameterSpec parameters = new GCMParameterSpec(128, iv); // CC: KEY_MATERIAL/ImproperGenerated

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, newAesKey(), parameters); // CC: KEY_MATERIAL/ImproperGenerated

        return cipher.doFinal(plaintext);
    }

    // =========================================================================
    // SECTION 4: LIFECYCLE AND UNEXPECTED-CALL FINDINGS
    // =========================================================================

    /**
     * 23. update before initialization - RULE AND JCA ERROR.
     * The primary annotation follows the linked repository fixture.
     */
    public byte[] test23UpdateBeforeInitialization(byte[] input)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");

        cipher.update(input); // CC: API_MISUSE/UnexpectedCall "Cipher.update"
        return cipher.doFinal(input);
    }

    /** 24. Input-bearing doFinal before initialization - RULE AND JCA ERROR. */
    public byte[] test24DoFinalBeforeInitialization(byte[] input)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");

        return cipher.doFinal(input); // CC: API_MISUSE/UnexpectedCall "Cipher.doFinal"
    }

    /**
     * 25. AAD supplied after nonempty message processing.
     * Violates the rule order; SunJCE also rejects this sequence.
     */
    public byte[] test25AadAfterMessageData()
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, newAesKey(), freshGcmParameters());

        cipher.update(new byte[] {1});
        cipher.updateAAD(new byte[] {2}); // CC: API_MISUSE/UnexpectedCall "Cipher.updateAAD"

        return cipher.doFinal();
    }

    /**
     * 26. Zero-argument doFinal immediately after initialization.
     * Legal JCA empty-message encryption, but rejected by the inspected order.
     */
    public byte[] test26ZeroArgumentFinalWithoutUpdate()
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, newAesKey(), freshGcmParameters());

        return cipher.doFinal(); // CC: API_MISUSE/UnexpectedCall "Cipher.doFinal"
    }

    /** 27. Locally created cipher is abandoned without initialization. */
    public void test27IncompleteAfterCreation()
            throws GeneralSecurityException {
        Cipher unused = Cipher.getInstance("AES/GCM/NoPadding"); // CC: API_MISUSE/IncompleteOperation "javax.crypto.Cipher"
    }

    /** 28. Initialization is not followed by encryption or wrapping. */
    public void test28IncompleteAfterInitialization()
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");

        cipher.init(Cipher.ENCRYPT_MODE, newAesKey(), freshGcmParameters()); // CC: API_MISUSE/IncompleteOperation "javax.crypto.Cipher"
    }

    /** 29. Pending message data is abandoned without finalization. */
    public void test29IncompleteAfterUpdate(byte[] input)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, newAesKey(), freshGcmParameters());

        cipher.update(input); // CC: API_MISUSE/IncompleteOperation "javax.crypto.Cipher"
    }

    /**
     * 30. Reinitialization while message data is pending.
     * Legal JCA: it discards the pending operation. The rule rejects it.
     */
    public byte[] test30ReinitializeWhileDataIsPending(byte[] replacementInput)
            throws GeneralSecurityException {
        SecretKey key = newAesKey();

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, freshGcmParameters());
        cipher.update(new byte[] {1, 2, 3});

        cipher.init(Cipher.ENCRYPT_MODE, key, freshGcmParameters()); // CC: API_MISUSE/UnexpectedCall "Cipher.init"
        return cipher.doFinal(replacementInput);
    }

    // =========================================================================
    // SECTION 5: INTERPROCEDURAL, FIELD, ALIAS AND CONTROL-FLOW CASES
    // =========================================================================

    /**
     * 31. Created and initialized in a helper, updated through an alias,
     * finalized by another helper - NO ISSUE.
     */
    public byte[] test31InterproceduralLifecycleAndAlias(byte[] plaintext)
            throws GeneralSecurityException {
        Cipher cipher = newInitializedGcmCipher();
        Cipher alias = cipher;

        byte[] updateOutput = alias.update(plaintext);
        byte[] finalOutput = finishCipher(cipher);

        return concatenate(updateOutput, finalOutput);
    }

    /**
     * 32. Field-stored cipher with consecutive initialization - NO ISSUE.
     * Init+ permits both calls because no AAD or data has been processed.
     */
    public byte[] test32FieldStoredCipherAndConsecutiveInit(byte[] plaintext)
            throws GeneralSecurityException {
        SecretKey key = newAesKey();
        CipherHolder holder = new CipherHolder();

        holder.cipher = Cipher.getInstance("AES/GCM/NoPadding");
        holder.cipher.init(Cipher.ENCRYPT_MODE, key, freshGcmParameters());
        holder.cipher.init(Cipher.ENCRYPT_MODE, key, freshGcmParameters());

        return holder.cipher.doFinal(plaintext);
    }

    /**
     * 33. Conditional key source: generated key versus hardcoded fallback.
     * Findings are expected on the fallback path.
     */
    public byte[] test33ConditionalKeySources(
            byte[] plaintext, boolean useFallback)
            throws GeneralSecurityException {
        SecretKey key;

        if (useFallback) {
            key = new SecretKeySpec(STATIC_AES_KEY, "AES"); // CC: KEY_MATERIAL/ImproperGenerated
        } else {
            key = newAesKey();
        }

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, freshGcmParameters()); // CC: KEY_MATERIAL/ImproperGenerated

        return cipher.doFinal(plaintext);
    }

    /**
     * 34. Initialization occurs on only one branch.
     * The shared doFinal is unexpected on the false branch.
     */
    public byte[] test34ConditionallyMissingInitialization(
            byte[] plaintext, boolean initialize)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");

        if (initialize) {
            cipher.init(Cipher.ENCRYPT_MODE, newAesKey(), freshGcmParameters());
        }

        return cipher.doFinal(plaintext); // CC: API_MISUSE/UnexpectedCall "Cipher.doFinal"
    }

    /**
     * 35. Update loop may execute zero times.
     * Java can encrypt an empty message, but this zero-argument finalization
     * violates the rule on the empty-chunks path.
     */
    public byte[] test35ZeroIterationUpdateLoop(byte[][] chunks)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, newAesKey(), freshGcmParameters());

        ByteArrayOutputStream output = new ByteArrayOutputStream();

        for (byte[] chunk : chunks) {
            appendIfPresent(output, cipher.update(chunk));
        }

        byte[] finalOutput = cipher.doFinal(); // CC: API_MISUSE/UnexpectedCall "Cipher.doFinal"
        appendIfPresent(output, finalOutput);

        return output.toByteArray();
    }

    /**
     * 36. Early return leaves an updated cipher unfinished on one path.
     * The normal path retains update output and finalizes the operation.
     */
    public byte[] test36EarlyReturnSkipsFinalization(
            byte[] plaintext, boolean abort)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, newAesKey(), freshGcmParameters());

        byte[] updateOutput = cipher.update(plaintext); // CC: API_MISUSE/IncompleteOperation "javax.crypto.Cipher"

        if (abort) {
            return null;
        }

        return concatenate(updateOutput, cipher.doFinal());
    }

    // =========================================================================
    // SECTION 6: RANGE CONSTRAINTS AND RULE/API COVERAGE GAPS
    // =========================================================================

    /**
     * 37. Negative update offset - COMPARISON-CONSTRAINT FINDING.
     * Other comparisons pass: len is positive and offset + len is zero.
     */
    public byte[] test37NegativeUpdateOffset()
            throws GeneralSecurityException {
        byte[] input = new byte[16];

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, newAesKey(), freshGcmParameters());

        cipher.update(input, -1, 1); // CC: GENERAL/Undefined
        return cipher.doFinal();
    }

    /**
     * 38. Zero-length ranged finalization - RULE-POLICY CONSTRAINT FINDING.
     * JCA permits it, but the rule requires plainTextLen > 0.
     * Contrast with the accepted whole-array empty input in fixture 02.
     */
    public byte[] test38ZeroLengthRangedFinalization()
            throws GeneralSecurityException {
        byte[] input = new byte[16];

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, newAesKey(), freshGcmParameters());

        return cipher.doFinal(input, 0, 0); // CC: GENERAL/Undefined
    }

    /**
     * 39. Input range exceeds the array length.
     * Offset eight plus length nine exceeds the 16-byte input array.
     */
    public byte[] test39FinalizationRangeExceedsInput()
            throws GeneralSecurityException {
        byte[] input = new byte[16];

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, newAesKey(), freshGcmParameters());

        return cipher.doFinal(input, 8, 9); // CC: GENERAL/Undefined
    }

    /**
     * 40. Insufficient output capacity - NO CRYSL FINDING EXPECTED.
     * GCM needs 48 output bytes for 32 input bytes and a 16-byte tag.
     * The rule checks output offset, not the complete required capacity.
     */
    public int test40OutputBufferTooSmall()
            throws GeneralSecurityException {
        byte[] input = new byte[32];
        byte[] output = new byte[16];

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, newAesKey(), freshGcmParameters());

        return cipher.doFinal(input, 0, 32, output, 0); // API ONLY: throws ShortBufferException.
    }

    /**
     * 41. Same GCM key/nonce pair used for two independent encryptions -
     * SECURITY BUG, NO CRYSL FINDING EXPECTED.
     *
     * Using separate Cipher instances avoids SunJCE's same-instance guard.
     * preparedGCM expresses approved origin, not per-encryption freshness.
     */
    public byte[][] test41GcmNonceReuseAcrossInstances(
            byte[] firstPlaintext, byte[] secondPlaintext)
            throws GeneralSecurityException {
        SecretKey key = newAesKey();
        GCMParameterSpec reusedParameters = freshGcmParameters();

        Cipher first = Cipher.getInstance("AES/GCM/NoPadding");
        first.init(Cipher.ENCRYPT_MODE, key, reusedParameters);
        byte[] firstCiphertext = first.doFinal(firstPlaintext);

        Cipher second = Cipher.getInstance("AES/GCM/NoPadding");
        second.init(Cipher.ENCRYPT_MODE, key, reusedParameters); // SECURITY BUG: key/nonce pair reused; no CC finding expected.
        byte[] secondCiphertext = second.doFinal(secondPlaintext);

        return new byte[][] {firstCiphertext, secondCiphertext};
    }

    /**
     * 42. Runtime-valid RSA-OAEP wrap/unwrap round trip.
     * unwrap is absent from the inspected Cipher rule, so it does not complete
     * the unwrapper's modeled lifecycle. This is a rule-coverage distinction,
     * not a claim that this JCA sequence is intrinsically insecure.
     */
    public Key test42UnwrapMissingFromCipherRule()
            throws GeneralSecurityException {
        KeyPair pair = newRsaKeyPair();
        SecretKey originalKey = newAesKey();
        OAEPParameterSpec parameters = oaepSha256Parameters();

        Cipher wrapper =
                Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        wrapper.init(Cipher.WRAP_MODE, pair.getPublic(), parameters);
        byte[] wrappedKey = wrapper.wrap(originalKey);

        Cipher unwrapper =
                Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        unwrapper.init(Cipher.UNWRAP_MODE, pair.getPrivate(), parameters); // CC: API_MISUSE/IncompleteOperation "javax.crypto.Cipher"

        return unwrapper.unwrap(wrappedKey, "AES", Cipher.SECRET_KEY);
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

    private static KeyPair newRsaKeyPair()
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        return generator.generateKeyPair();
    }

    private static GCMParameterSpec freshGcmParameters() {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        return new GCMParameterSpec(128, iv);
    }

    private static IvParameterSpec freshIvParameters() {
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);
        return new IvParameterSpec(iv);
    }

    private static OAEPParameterSpec oaepSha256Parameters() {
        return new OAEPParameterSpec(
                "SHA-256",
                "MGF1",
                new MGF1ParameterSpec("SHA-256"),
                new PSource.PSpecified(new byte[0]));
    }

    /**
     * Returning an initialized Cipher is not inherently incomplete:
     * fixture 31 completes the same instance in its caller.
     */
    private static Cipher newInitializedGcmCipher()
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, newAesKey(), freshGcmParameters());
        return cipher;
    }

    /** Called only after fixture 31 performs an Update event. */
    private static byte[] finishCipher(Cipher cipher)
            throws GeneralSecurityException {
        return cipher.doFinal();
    }

    private static String legacyEcbTransformation() {
        return "AES/ECB/NoPadding";
    }

    private static void appendIfPresent(
            ByteArrayOutputStream output, byte[] fragment) {
        if (fragment != null) {
            output.writeBytes(fragment);
        }
    }

    private static byte[] concatenate(byte[]... fragments) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();

        for (byte[] fragment : fragments) {
            appendIfPresent(output, fragment);
        }

        return output.toByteArray();
    }

    private static final class CipherHolder {
        private Cipher cipher;
    }
}