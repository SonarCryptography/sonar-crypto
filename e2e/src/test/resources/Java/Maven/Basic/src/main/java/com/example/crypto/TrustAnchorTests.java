package com.example.crypto;

import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import javax.security.auth.x500.X500Principal;

/**
 * 30 static-analysis source fixtures for java.security.cert.TrustAnchor.
 *
 * Target: Java 17. This is not a runnable JUnit suite.
 * Deliberately noncompliant cases are not production examples.
 *
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Inspected TrustAnchor rule:
 * - c1: TrustAnchor(_, publicKey, _).
 * - c2: TrustAnchor(trustedCert, _).
 * - c3: TrustAnchor(caPrincipal, publicKey, _).
 * - Con := c1 | c2 | c3.
 * - ORDER: Con.
 * - REQUIRES: generatedPubkey[publicKey].
 * - ENSURES: generatedTrustAnchor[this].
 * - No CONSTRAINTS, FORBIDDEN or NEGATES clauses.
 *
 * The certificate overload binds trustedCert, not publicKey. In the
 * inspected CryptoAnalysis evaluator, a required predicate on an unbound
 * parameter is not instantiated for that constructor call.
 *
 * Consequently:
 * - The public-key overloads need modeled public-key provenance.
 * - The certificate overload has no relevant public-key prerequisite.
 * - There is no generated-certificate prerequisite in this rule.
 * - Getters are not modeled events and need not be called.
 * - Repeated getters do not violate ORDER.
 * - Separate anchor objects have separate constructor traces.
 * - Name-constraint bytes are ignored by the rule's event parameters.
 *
 * Supporting provenance:
 * - KeyPairGenerator: Get, Init, Gen.
 * - RSA key sizes used here, 3072 and 4096, are allowed.
 * - The EC key size used here, 256, is allowed.
 * - The integer initialize overloads do not bind a params variable.
 * - Generation supplies generatedKeypair[pair, algorithm].
 * - KeyPair.getPublic supplies generatedPubkey[returnedKey].
 * - CertificateFactory uses an allowed X.509 type and completes
 *   Get, GenCert. That rule does not supply generatedPubkey for a
 *   subsequent Certificate.getPublicKey return value.
 *
 * Analysis assumptions:
 * - Numbered public methods are independent fixture entry points.
 * - Private helpers are analyzed in their callers' contexts.
 * - Application-visible aliases, fields, branches and fresh loop objects
 *   are tracked with sufficient precision.
 * - PublicKey parameters have no generatedPubkey predicate on entry.
 *   They are nevertheless assumed to be valid, non-null JCA keys.
 * - Certificate and principal inputs are valid and non-null.
 * - External CA names are valid RFC-2253 distinguished names.
 * - External name constraints are null or valid DER NameConstraints.
 * - Certificate streams are fresh, non-null, caller-owned streams
 *   containing a parseable X.509 certificate. They are not closed here.
 * - Providers support the selected algorithms and key sizes.
 * - JDK implementation bodies are library code. No additional
 *   return-alias or provenance summaries are supplied for
 *   Certificate.getPublicKey or TrustAnchor.getCAPublicKey.
 *   Fixtures 28-30 specifically depend on this last assumption.
 *
 * Diagnostic convention, matching the previous fixture files:
 * - Missing generatedPubkey -> KEY_MATERIAL/ImproperGenerated
 *   (a required-predicate failure).
 * - CC markers identify intended primary findings, not exact counts.
 *   Scanner locations, cascading findings and analysis precision may
 *   change the observed output.
 *
 * Security and runtime distinctions:
 * - NO ISSUE is a rule expectation, not a security guarantee.
 * - Parsing a certificate does not establish that it is trusted.
 * - Constructing an anchor does not validate a certification path or
 *   authorize its key to act as a CA.
 * - Certificate signatures, validity periods, CA extensions and trust
 *   policy are not checked by this TrustAnchor rule.
 * - Null arguments, malformed names and invalid DER may be rejected by
 *   Java. Runtime rejection is not automatically a CrySL InvalidValue.
 *
 * Compilation, execution and scanner validation were not performed.
 */
public class TrustAnchorTests {

    private static final String CA_DN =
            "CN=Fixture Root CA,O=Example,C=DE";

    // =====================================================================
    // SECTION 1: CERTIFICATE CONSTRUCTOR
    // =====================================================================

    /**
     * 01. External certificate, no name constraints - NO ISSUE.
     * This overload has no relevant generatedPubkey prerequisite.
     */
    public TrustAnchor test01ExternalCertificate(
            X509Certificate trustedCert) {
        return new TrustAnchor(trustedCert, null);
    }

    /**
     * 02. Certificate parsed by a compliant CertificateFactory - NO ISSUE.
     * Parsing is not certificate authentication or a trust decision.
     */
    public TrustAnchor test02ParsedCertificate(InputStream certificateInput)
            throws CertificateException {
        X509Certificate trustedCert =
                readX509Certificate(certificateInput);

        return new TrustAnchor(trustedCert, null);
    }

    /**
     * 03. Certificate with external, valid DER name constraints - NO ISSUE.
     * The rule does not require provenance for the constraint bytes.
     */
    public TrustAnchor test03CertificateWithNameConstraints(
            X509Certificate trustedCert,
            byte[] validDerNameConstraints) {
        return new TrustAnchor(trustedCert, validDerNameConstraints);
    }

    // =====================================================================
    // SECTION 2: PUBLIC-KEY CONSTRUCTORS WITH PROVEN PROVENANCE
    // =====================================================================

    /** 04. Generated RSA-3072 key with the String overload - NO ISSUE. */
    public TrustAnchor test04Rsa3072StringForm()
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        KeyPair pair = generator.generateKeyPair();
        PublicKey publicKey = pair.getPublic();

        return new TrustAnchor(CA_DN, publicKey, null);
    }

    /** 05. Generated RSA-4096 key with the principal overload - NO ISSUE. */
    public TrustAnchor test05Rsa4096PrincipalForm()
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(4096);
        KeyPair pair = generator.generateKeyPair();
        PublicKey publicKey = pair.getPublic();

        X500Principal principal = new X500Principal(CA_DN);
        return new TrustAnchor(principal, publicKey, null);
    }

    /**
     * 06. Generated EC-256 key - NO ISSUE.
     * TrustAnchor does not impose an RSA-only requirement.
     */
    public TrustAnchor test06Ec256StringForm()
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        KeyPair pair = generator.generateKeyPair();
        PublicKey publicKey = pair.getPublic();

        return new TrustAnchor(CA_DN, publicKey, null);
    }

    /**
     * 07. Generated key returned by a private helper - NO ISSUE.
     * The helper contains the complete generation/provenance chain.
     */
    public TrustAnchor test07GeneratedKeyFromHelper()
            throws GeneralSecurityException {
        PublicKey publicKey = generatedRsaPublicKey();

        return new TrustAnchor(
                new X500Principal(CA_DN), publicKey, null);
    }

    /**
     * 08. Use an alias of a generated key - NO ISSUE.
     * Aliasing preserves the provenance of the same key object.
     */
    public TrustAnchor test08GeneratedKeyAlias()
            throws GeneralSecurityException {
        PublicKey original = generatedRsaPublicKey();
        PublicKey alias = original;

        return new TrustAnchor(CA_DN, alias, null);
    }

    /**
     * 09. Store a generated key in a fresh object's field - NO ISSUE.
     */
    public TrustAnchor test09GeneratedKeyInField()
            throws GeneralSecurityException {
        KeyHolder holder = new KeyHolder();
        holder.key = generatedRsaPublicKey();

        return new TrustAnchor(
                new X500Principal(CA_DN), holder.key, null);
    }

    /**
     * 10. Pass a generated key through an identity helper - NO ISSUE.
     * The helper preserves existing provenance; it does not create it.
     */
    public TrustAnchor test10GeneratedKeyThroughIdentityHelper()
            throws GeneralSecurityException {
        PublicKey publicKey = identityKey(generatedRsaPublicKey());

        return new TrustAnchor(CA_DN, publicKey, null);
    }

    /**
     * 11. Construct the anchor in a private helper - NO ISSUE.
     * The helper receives a key with established provenance.
     */
    public TrustAnchor test11ConstructionInHelper()
            throws GeneralSecurityException {
        PublicKey publicKey = generatedRsaPublicKey();

        return nameAnchor(publicKey);
    }

    /**
     * 12. Reuse one generated key for two distinct anchors - NO ISSUE.
     * The predicate is not consumed, and ORDER applies per anchor object.
     */
    public TrustAnchor[] test12TwoAnchorsUsingOneGeneratedKey()
            throws GeneralSecurityException {
        PublicKey publicKey = generatedRsaPublicKey();

        TrustAnchor first =
                new TrustAnchor(CA_DN, publicKey, null);
        TrustAnchor second =
                new TrustAnchor(
                        new X500Principal(CA_DN), publicKey, null);

        return new TrustAnchor[] {first, second};
    }

    // =====================================================================
    // SECTION 3: GETTERS, UNCONSTRAINED INPUTS AND CONTROL FLOW
    // =====================================================================

    /**
     * 13. Repeated getters after public-key construction - NO ISSUE.
     * No getter is an event in TrustAnchor.crysl.
     *
     * Returned keys are not used as new provenance-bearing inputs here.
     */
    public TrustAnchor test13RepeatedGetters()
            throws GeneralSecurityException {
        PublicKey publicKey = generatedRsaPublicKey();
        TrustAnchor anchor = new TrustAnchor(CA_DN, publicKey, null);

        anchor.getCA();
        anchor.getCA();
        anchor.getCAName();
        anchor.getCAPublicKey();
        anchor.getCAPublicKey();
        anchor.getNameConstraints();
        anchor.getTrustedCert();
        anchor.toString();

        return anchor;
    }

    /**
     * 14. Getters after certificate construction - NO ISSUE.
     * getCA, getCAName and getCAPublicKey return null for this form.
     * Those normal null returns are not dereferenced here.
     */
    public TrustAnchor test14CertificateFormGetters(
            X509Certificate trustedCert) {
        TrustAnchor anchor = new TrustAnchor(trustedCert, null);

        anchor.getTrustedCert();
        anchor.getTrustedCert();
        anchor.getCA();
        anchor.getCAName();
        anchor.getCAPublicKey();
        anchor.getNameConstraints();

        return anchor;
    }

    /**
     * 15. External valid distinguished name and a generated key - NO ISSUE.
     * There is no CA-name provenance requirement or name allowlist.
     */
    public TrustAnchor test15ExternalCaName(String validCaName)
            throws GeneralSecurityException {
        PublicKey publicKey = generatedRsaPublicKey();

        return new TrustAnchor(validCaName, publicKey, null);
    }

    /**
     * 16. Generated key with external valid DER constraints - NO ISSUE.
     * Constraint-byte provenance is not required.
     */
    public TrustAnchor test16PublicKeyFormWithNameConstraints(
            byte[] validDerNameConstraints)
            throws GeneralSecurityException {
        PublicKey publicKey = generatedRsaPublicKey();

        return new TrustAnchor(
                new X500Principal(CA_DN),
                publicKey,
                validDerNameConstraints);
    }

    /**
     * 17. Choose between the two public-key overloads - NO ISSUE.
     * Both branches use the same proven key and construct one anchor.
     */
    public TrustAnchor test17BothPublicKeyFormsInBranches(
            boolean principalForm)
            throws GeneralSecurityException {
        PublicKey publicKey = generatedRsaPublicKey();

        if (principalForm) {
            return new TrustAnchor(
                    new X500Principal(CA_DN), publicKey, null);
        }

        return new TrustAnchor(CA_DN, publicKey, null);
    }

    /**
     * 18. Construct a fresh anchor in each loop iteration - NO ISSUE.
     * Repeated construction concerns distinct objects, not repeated
     * constructor events on one object.
     */
    public TrustAnchor[] test18FreshAnchorsInLoop()
            throws GeneralSecurityException {
        PublicKey publicKey = generatedRsaPublicKey();
        TrustAnchor[] anchors = new TrustAnchor[3];

        for (int i = 0; i < anchors.length; i++) {
            anchors[i] = new TrustAnchor(CA_DN, publicKey, null);
        }

        return anchors;
    }

    // =====================================================================
    // SECTION 4: MISSING PUBLIC-KEY PROVENANCE
    // =====================================================================

    /**
     * 19. External public key with the String overload - ISSUE.
     * A valid JCA key is not automatically a proven generatedPubkey.
     */
    public TrustAnchor test19ExternalKeyStringForm(
            PublicKey externalKey) {
        return new TrustAnchor(CA_DN, externalKey, null); // CC: KEY_MATERIAL/ImproperGenerated "TrustAnchor.publicKey"
    }

    /** 20. External public key with the principal overload - ISSUE. */
    public TrustAnchor test20ExternalKeyPrincipalForm(
            PublicKey externalKey) {
        X500Principal principal = new X500Principal(CA_DN);

        return new TrustAnchor(principal, externalKey, null); // CC: KEY_MATERIAL/ImproperGenerated "TrustAnchor.publicKey"
    }

    /**
     * 21. Alias an external key - ISSUE.
     * An alias does not manufacture the missing predicate.
     */
    public TrustAnchor test21ExternalKeyAlias(PublicKey externalKey) {
        PublicKey alias = externalKey;

        return new TrustAnchor(CA_DN, alias, null); // CC: KEY_MATERIAL/ImproperGenerated "TrustAnchor.publicKey"
    }

    /**
     * 22. Store an external key in a field - ISSUE.
     * Field storage does not establish generatedPubkey.
     */
    public TrustAnchor test22ExternalKeyInField(PublicKey externalKey) {
        KeyHolder holder = new KeyHolder();
        holder.key = externalKey;

        return new TrustAnchor(CA_DN, holder.key, null); // CC: KEY_MATERIAL/ImproperGenerated "TrustAnchor.publicKey"
    }

    /**
     * 23. Pass an external key through an identity helper - ISSUE.
     * Compare fixture 10: the helper only preserves supplied provenance.
     */
    public TrustAnchor test23ExternalKeyThroughIdentityHelper(
            PublicKey externalKey) {
        PublicKey publicKey = identityKey(externalKey);

        return new TrustAnchor(CA_DN, publicKey, null); // CC: KEY_MATERIAL/ImproperGenerated "TrustAnchor.publicKey"
    }

    /**
     * 24. Generate an unrelated key before using an external key - ISSUE.
     * Provenance for the first key does not prove the second key.
     */
    public TrustAnchor[] test24UnrelatedGeneratedKeyDoesNotHelp(
            PublicKey externalKey)
            throws GeneralSecurityException {
        PublicKey generatedKey = generatedRsaPublicKey();
        TrustAnchor compliant =
                new TrustAnchor(CA_DN, generatedKey, null);

        TrustAnchor noncompliant = new TrustAnchor(CA_DN, externalKey, null); // CC: KEY_MATERIAL/ImproperGenerated "TrustAnchor.publicKey"

        return new TrustAnchor[] {compliant, noncompliant};
    }

    /**
     * 25. Replace a generated-key reference with an external key - ISSUE.
     * The constructor receives the replacement, not the generated key.
     */
    public TrustAnchor test25GeneratedReferenceOverwritten(
            PublicKey externalKey)
            throws GeneralSecurityException {
        PublicKey publicKey = generatedRsaPublicKey();
        publicKey = externalKey;

        return new TrustAnchor(CA_DN, publicKey, null); // CC: KEY_MATERIAL/ImproperGenerated "TrustAnchor.publicKey"
    }

    /**
     * 26. Only one branch supplies a proven key - ISSUE on the false branch.
     * The true branch, considered alone, has NO ISSUE.
     */
    public TrustAnchor test26ConditionalKeyProvenance(
            PublicKey externalKey,
            boolean useGeneratedKey)
            throws GeneralSecurityException {
        PublicKey publicKey;

        if (useGeneratedKey) {
            publicKey = generatedRsaPublicKey();
        } else {
            publicKey = externalKey;
        }

        return new TrustAnchor(CA_DN, publicKey, null); // CC: KEY_MATERIAL/ImproperGenerated "TrustAnchor.publicKey"
    }

    /**
     * 27. Reuse an external key across fresh anchors - ISSUE.
     * Each constructed anchor lacks its public-key prerequisite.
     * This is not an UnexpectedCall: the anchor objects are distinct.
     */
    public TrustAnchor[] test27ExternalKeyInFreshAnchorLoop(
            PublicKey externalKey) {
        TrustAnchor[] anchors = new TrustAnchor[2];

        for (int i = 0; i < anchors.length; i++) {
            anchors[i] = new TrustAnchor(CA_DN, externalKey, null); // CC: KEY_MATERIAL/ImproperGenerated "TrustAnchor.publicKey"
        }

        return anchors;
    }

    // =====================================================================
    // SECTION 5: GETTER / LIBRARY-SUMMARY COVERAGE CASES
    // =====================================================================

    /**
     * 28. Extract the key from an external certificate - ISSUE under the
     * stated opaque-library assumption.
     *
     * Certificate.getPublicKey has no modeled generatedPubkey production
     * in the inspected supporting rules. Compare fixture 01: passing the
     * certificate itself selects an overload without this prerequisite.
     *
     * This is not a claim that certificate-derived keys are insecure.
     */
    public TrustAnchor test28KeyExtractedFromExternalCertificate(
            X509Certificate trustedCert) {
        PublicKey publicKey = trustedCert.getPublicKey();
        X500Principal principal = trustedCert.getSubjectX500Principal();

        return new TrustAnchor(principal, publicKey, null); // CC: KEY_MATERIAL/ImproperGenerated "TrustAnchor.publicKey"
    }

    /**
     * 29. Parse a certificate, then extract its key - ISSUE under the
     * stated opaque-library assumption.
     *
     * The CertificateFactory trace is compliant, but does not establish
     * generatedPubkey for this getter result. Compare fixture 02.
     */
    public TrustAnchor test29KeyExtractedFromParsedCertificate(
            InputStream certificateInput)
            throws CertificateException {
        X509Certificate trustedCert =
                readX509Certificate(certificateInput);
        PublicKey publicKey = trustedCert.getPublicKey();
        X500Principal principal = trustedCert.getSubjectX500Principal();

        return new TrustAnchor(principal, publicKey, null); // CC: KEY_MATERIAL/ImproperGenerated "TrustAnchor.publicKey"
    }

    /**
     * 30. Read a proven key back through TrustAnchor.getCAPublicKey -
     * ISSUE only under the stated absence of a return-alias summary.
     *
     * The first anchor is compliant. At runtime, this getter returns its
     * supplied public key. However, TrustAnchor.crysl does not explicitly
     * ensure generatedPubkey for the getter's return value.
     *
     * With opaque JDK bodies and no alias summary, the second constructor
     * therefore lacks modeled provenance for that result.
     *
     * An analyzer that preserves the getter's return alias can instead
     * report NO ISSUE. This fixture tests summary coverage, not insecurity.
     */
    public TrustAnchor test30PublicKeyGetterRoundTrip()
            throws GeneralSecurityException {
        PublicKey generatedKey = generatedRsaPublicKey();
        TrustAnchor first =
                new TrustAnchor(CA_DN, generatedKey, null);

        PublicKey returnedKey = first.getCAPublicKey();

        return new TrustAnchor(CA_DN, returnedKey, null); // CC: KEY_MATERIAL/ImproperGenerated "TrustAnchor.publicKey"
    }

    // =====================================================================
    // PRIVATE HELPERS: NOT INDEPENDENT NUMBERED FIXTURES
    // =====================================================================

    /** Complete, compliant generation and public-key provenance chain. */
    private static PublicKey generatedRsaPublicKey()
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        KeyPair pair = generator.generateKeyPair();

        return pair.getPublic();
    }

    /** Preserves the supplied key reference and its existing provenance. */
    private static PublicKey identityKey(PublicKey publicKey) {
        return publicKey;
    }

    /** Used only with a proven key by fixture 11. */
    private static TrustAnchor nameAnchor(PublicKey publicKey) {
        return new TrustAnchor(CA_DN, publicKey, null);
    }

    /**
     * Parses one X.509 certificate using a compliant factory trace.
     * Does not authenticate the certificate or close the caller's stream.
     */
    private static X509Certificate readX509Certificate(
            InputStream certificateInput)
            throws CertificateException {
        CertificateFactory factory =
                CertificateFactory.getInstance("X.509");

        return (X509Certificate)
                factory.generateCertificate(certificateInput);
    }

    private static final class KeyHolder {
        private PublicKey key;
    }
}