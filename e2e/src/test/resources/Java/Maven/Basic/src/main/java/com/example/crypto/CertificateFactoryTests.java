package com.example.crypto;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.Provider;
import java.security.cert.CRL;
import java.security.cert.CertPath;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;

/**
 * Thirty static-analysis SOURCE fixtures for java.security.cert.CertificateFactory.
 *
 * These are not JUnit tests or certificate-trust tests. Some fixtures deliberately
 * violate the pinned rule or supply arguments that fail at runtime.
 *
 * Target API: Java 17.
 * Crypto-API-Rules revision:
 * c946670c5d7bff23d8c5bdd9706bf14a29283646
 *
 * Inspected CertificateFactory rule:
 * - Get: getInstance(type) or getInstance(type, _).
 * - GenCert: generateCertificate(inStream).
 * - GenCertPath: generateCertPath(_) or generateCertPath(inStream, encoding).
 * - GenCRL: generateCRL(inStream).
 * - ORDER: Get, (GenCert | GenCertPath | GenCRL)+.
 * - CONSTRAINTS: type in {"X509", "X.509"};
 *                encoding in {"PKCS7", "PkiPath"}.
 * - ENSURES: generatedCert[type]. The rule does not bind a returned Certificate
 *   or CertPath object to this predicate.
 * - No REQUIRES predicates or provider/input-content constraints.
 *
 * Matching and classification details:
 * - The wildcard second factory argument covers both String and Provider.
 * - generateCertPath(_) covers both single-argument overloads: InputStream
 *   and List<? extends Certificate>. It does not bind encoding.
 * - The pinned value evaluator compares allowed string values without regard
 *   to case. It does not remove surrounding whitespace.
 * - Rule variables type and encoding both map to GENERAL/InvalidValue,
 *   not ALGORITHM/InvalidValue.
 * - generateCertificates and generateCRLs are NOT modeled events. They are
 *   ignored by this ORDER, rather than reported as unexpected calls.
 * - An unmodeled plural call alone cannot complete the lifecycle after Get.
 * - Repeated and mixed modeled generation calls are allowed by the plus sign.
 * - Metadata getters neither complete nor invalidate the modeled lifecycle.
 * - CertificateFactory has no initialization or close event in this rule and
 *   is not AutoCloseable. It does not own the streams passed to these fixtures.
 *
 * Fixture assumptions:
 * - Each numbered public method is an independent analysis entry point.
 * - Private helpers are analyzed in their callers' contexts, not as isolated
 *   entry points with an externally supplied factory.
 * - Unless explicitly testing null/malformed input, streams are non-null,
 *   independently positioned, and contain data appropriate for the operation.
 * - The caller manages external stream lifetimes.
 * - External provider names/objects designate providers supporting X.509.
 * - Additional stream arrays are non-null.
 * - Expectations concern the modeled calls on normal-return analysis paths;
 *   provider internals are library code, not additional fixture entry points.
 *
 * ISSUE / NO ISSUE are expected results under the inspected CrySL rule and
 * converter, not general security verdicts. Parsing does not establish trust,
 * check an issuer signature, validate a chain, or enforce revocation policy.
 * A NO ISSUE fixture can still fail at runtime, as tests 21 and 22 demonstrate.
 *
 * Source-derived expectations only: compilation, execution, and scanner
 * validation have not been performed. Dataflow-sensitive cases should be
 * checked against the intended scanner configuration before freezing an oracle.
 */
public class CertificateFactoryTests {

    // =====================================================================
    // BASE CASES: 01-08
    // =====================================================================

    /**
     * 01. Standard X.509 type with single-certificate generation - NO ISSUE.
     * Get followed by GenCert completes the required lifecycle.
     */
    public Certificate test01StandardType(InputStream certificateInput)
            throws CertificateException {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        return factory.generateCertificate(certificateInput);
    }

    /**
     * 02. X509 alias accepted by the pinned type constraint - NO ISSUE.
     * Java requires X.509 support; acceptance of the X509 alias is a separate
     * provider detail, not a guarantee made by this fixture.
     */
    public Certificate test02AllowedTypeAlias(InputStream certificateInput)
            throws CertificateException {
        CertificateFactory factory = CertificateFactory.getInstance("X509");
        return factory.generateCertificate(certificateInput);
    }

    /**
     * 03. Factory overload taking a provider name - NO ISSUE.
     * The provider name is assumed nonempty, registered, and X.509-capable.
     * The rule leaves the provider argument unconstrained.
     */
    public Certificate test03ProviderName(
            InputStream certificateInput,
            String providerName)
            throws GeneralSecurityException {
        CertificateFactory factory =
                CertificateFactory.getInstance("X.509", providerName);
        return factory.generateCertificate(certificateInput);
    }

    /**
     * 04. Factory overload taking a Provider object - NO ISSUE.
     * The provider is assumed non-null and X.509-capable. This overload does
     * not require the provider object to be registered with Security.
     */
    public Certificate test04ProviderObject(
            InputStream certificateInput,
            Provider provider)
            throws CertificateException {
        CertificateFactory factory =
                CertificateFactory.getInstance("X.509", provider);
        return factory.generateCertificate(certificateInput);
    }

    /**
     * 05. CertPath generation using the provider's default encoding - NO ISSUE.
     * generateCertPath(_) models this InputStream overload. No explicit
     * encoding value is bound, so its value constraint is not relevant here.
     */
    public CertPath test05DefaultCertPathEncoding(InputStream pathInput)
            throws CertificateException {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        return factory.generateCertPath(pathInput);
    }

    /**
     * 06. Explicit PkiPath encoding - NO ISSUE.
     * Both type and encoding satisfy their respective allowed-value sets.
     */
    public CertPath test06PkiPathEncoding(InputStream pathInput)
            throws CertificateException {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        return factory.generateCertPath(pathInput, "PkiPath");
    }

    /**
     * 07. Explicit PKCS7 encoding - NO ISSUE.
     * This is a supported CertPath encoding, not a request to validate trust.
     */
    public CertPath test07Pkcs7Encoding(InputStream pathInput)
            throws CertificateException {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        return factory.generateCertPath(pathInput, "PKCS7");
    }

    /**
     * 08. Single-CRL generation - NO ISSUE.
     * GenCRL is an allowed alternative to GenCert and GenCertPath.
     * Parsing a CRL does not verify its issuer signature or freshness.
     */
    public CRL test08SingleCrl(InputStream crlInput)
            throws GeneralSecurityException {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        return factory.generateCRL(crlInput);
    }

    // =====================================================================
    // EDGE CASES: 09-22
    // =====================================================================

    /**
     * 09. Certificate type outside the pinned allowlist - ISSUE.
     * The constrained variable is type, so the category is GENERAL.
     * A missing provider service can separately cause CertificateException.
     */
    public Certificate test09DisallowedType(InputStream certificateInput)
            throws CertificateException {
        CertificateFactory factory = CertificateFactory.getInstance("PGP"); // CC: GENERAL/InvalidValue "PGP"
        return factory.generateCertificate(certificateInput);
    }

    /**
     * 10. Empty certificate type - ISSUE.
     * The empty string is not an allowed type; provider lookup failure is
     * a separate runtime concern.
     */
    /*public Certificate test10EmptyType(InputStream certificateInput)
            throws CertificateException {
        CertificateFactory factory = CertificateFactory.getInstance(""); // GG: GENERAL/InvalidValue ""
        return factory.generateCertificate(certificateInput);
    }*/

    /**
     * 11. Null certificate type - ISSUE.
     * The pinned value evaluator represents the null constant as "null",
     * which is outside the allowlist. Java 17 also specifies an NPE here.
     * The subsequent call only completes the source-level modeled sequence;
     * this fixture is not claimed to return normally at runtime.
     */
    public Certificate test11NullType(InputStream certificateInput)
            throws CertificateException {
        CertificateFactory factory = CertificateFactory.getInstance((String) null); // CC: GENERAL/InvalidValue "null"
        return factory.generateCertificate(certificateInput);
    }

    /**
     * 12. Surrounding whitespace in the certificate type - ISSUE.
     * Case-insensitive comparison does not trim this value.
     */
    public Certificate test12WhitespaceInType(InputStream certificateInput)
            throws CertificateException {
        CertificateFactory factory = CertificateFactory.getInstance(" X.509 "); // CC: GENERAL/InvalidValue " X.509 "
        return factory.generateCertificate(certificateInput);
    }

    /**
     * 13. Mixed-case allowed type and encoding constants - NO ISSUE.
     * The pinned evaluator accepts them case-insensitively. Provider handling
     * of encoding name casing remains a separate runtime consideration.
     */
    public CertPath test13MixedCaseConstants(InputStream pathInput)
            throws CertificateException {
        CertificateFactory factory = CertificateFactory.getInstance("x.509");
        return factory.generateCertPath(pathInput, "pKiPaTh");
    }

    /**
     * 14. PEM requested as the CertPath encoding - ISSUE.
     * PEM is not in this rule's CertPath encoding set. This does not imply
     * that generateCertificate cannot read a PEM-encoded X.509 certificate.
     */
    public CertPath test14DisallowedPathEncoding(InputStream pathInput)
            throws CertificateException {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        return factory.generateCertPath(pathInput, "PEM"); // CC: GENERAL/InvalidValue "PEM"
    }

    /**
     * 15. Empty explicit CertPath encoding - ISSUE.
     * Using this overload with an empty string is not the default-encoding
     * overload, and the empty value is outside the pinned allowlist.
     */
    /*public CertPath test15EmptyPathEncoding(InputStream pathInput)
            throws CertificateException {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        return factory.generateCertPath(pathInput, ""); // GG: GENERAL/InvalidValue ""
    }*/

    /**
     * 16. Null explicit CertPath encoding - ISSUE.
     * The null constant violates the encoding value constraint.
     * No particular provider-specific exception type is asserted here.
     */
    public CertPath test16NullPathEncoding(InputStream pathInput)
            throws CertificateException {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        return factory.generateCertPath(pathInput, (String) null); // CC: GENERAL/InvalidValue "null"
    }

    /**
     * 17. Metadata-only use, without a generation operation - ISSUE.
     * getType is unmodeled and does not complete the required lifecycle.
     * Get is the last modeled call and therefore the expected finding site.
     * Merely inspecting a factory is legal JCA usage; this is a rule-only
     * incomplete-operation expectation, not a required JCA cleanup action.
     */
    public String test17MetadataOnly()
            throws CertificateException {
        CertificateFactory factory = CertificateFactory.getInstance("X.509"); // CC: API_MISUSE/IncompleteOperation "java.security.cert.CertificateFactory"
        return factory.getType();
    }

    /**
     * 18. Only plural certificate generation - ISSUE under the pinned rule.
     * generateCertificates is a legitimate JCA operation but is unmodeled.
     * It leaves Get incomplete; do NOT label the plural call UnexpectedCall.
     * The CC finding belongs to the factory call, not the plural call.
     */
    public Collection<? extends Certificate> test18PluralCertificatesOnly(
            InputStream certificateCollectionInput)
            throws CertificateException {
        CertificateFactory factory = CertificateFactory.getInstance("X.509"); // CC: API_MISUSE/IncompleteOperation "java.security.cert.CertificateFactory"
        return factory.generateCertificates(certificateCollectionInput);
    }

    /**
     * 19. Only plural CRL generation - ISSUE under the pinned rule.
     * generateCRLs is also legitimate JCA usage but is unmodeled here.
     * As in test18, the expected finding is incomplete Get, not an
     * UnexpectedCall on the plural operation.
     */
    public Collection<? extends CRL> test19PluralCrlsOnly(
            InputStream crlCollectionInput)
            throws GeneralSecurityException {
        CertificateFactory factory = CertificateFactory.getInstance("X.509"); // CC: API_MISUSE/IncompleteOperation "java.security.cert.CertificateFactory"
        return factory.generateCRLs(crlCollectionInput);
    }

    /**
     * 20. CertPath from an empty certificate list - NO ISSUE.
     * generateCertPath(_) also models the List overload. The rule has no
     * nonempty-list or trust requirement; the standard X.509 implementation
     * can construct an empty CertPath. It is not thereby a validated chain.
     */
    public CertPath test20EmptyCertificateList()
            throws CertificateException {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        return factory.generateCertPath(Collections.<Certificate>emptyList());
    }

    /**
     * 21. Null certificate input stream - NO ISSUE under this CrySL rule.
     * The rule has no nullness or content constraint on inStream, and the
     * generateCertificate event completes the modeled sequence.
     * This is a runtime-failure example, not recommended or valid parsing.
     * A separate nullness/API checker may report it.
     */
    public Certificate test21NullCertificateInput()
            throws CertificateException {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        return factory.generateCertificate((InputStream) null);
    }

    /**
     * 22. Malformed certificate bytes - NO ISSUE under this CrySL rule.
     * The factory is not a static certificate-data validator. These bytes
     * cannot encode an X.509 certificate and cause a runtime parsing failure.
     * NO ISSUE refers only to the modeled calls and value constraints.
     */
    public Certificate test22MalformedCertificateInput()
            throws CertificateException {
        InputStream malformedInput =
                new ByteArrayInputStream(new byte[] {0x01, 0x02, 0x03});
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        return factory.generateCertificate(malformedInput);
    }

    // =====================================================================
    // COMPLEX CASES: 23-30
    // =====================================================================

    /**
     * 23. Aliases and metadata getters before generation - NO ISSUE.
     * The references identify the same factory. Metadata calls are ignored
     * by ORDER, and the subsequent modeled generation completes it.
     */
    public Certificate test23AliasesAndMetadata(InputStream certificateInput)
            throws CertificateException {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        CertificateFactory alias = factory;

        alias.getType();
        factory.getProvider();
        alias.getCertPathEncodings();

        return factory.generateCertificate(certificateInput);
    }

    /**
     * 24. Factory creation and parsing in separate helpers - NO ISSUE.
     * In the caller's context, the returned factory follows Get, GenCert.
     * Helpers must not be treated as unrelated analysis entry points.
     */
    public Certificate test24LifecycleAcrossHelpers(InputStream certificateInput)
            throws CertificateException {
        CertificateFactory factory = createX509Factory();
        return parseOnce(factory, certificateInput);
    }

    /**
     * 25. A factory flows through a field in a fresh holder - NO ISSUE.
     * Field storage and the helper argument preserve the factory's identity.
     * No second factory or independent lifecycle is created by the alias.
     */
    public Certificate test25FieldAndHelperFlow(InputStream certificateInput)
            throws CertificateException {
        FactoryHolder holder = new FactoryHolder();
        holder.factory = CertificateFactory.getInstance("X.509");
        return parseOnce(holder.factory, certificateInput);
    }

    /**
     * 26. Branch-selected allowed or disallowed encoding - ISSUE.
     * The false branch supplies PEM and violates the encoding constraint.
     * The true branch, considered alone, has NO ISSUE under the rule.
     * The inline annotation identifies the violating extracted value.
     */
    public CertPath test26ConditionalEncoding(
            InputStream pathInput,
            boolean useAllowedEncoding)
            throws CertificateException {
        String encoding = useAllowedEncoding ? "PkiPath" : "PEM";
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        return factory.generateCertPath(pathInput, encoding); // CC: GENERAL/InvalidValue "PEM"
    }

    /**
     * 27. Conditional early return without generation - ISSUE.
     * The skipParsing path leaves Get incomplete. The parsing path has
     * NO ISSUE. The factory call is the last modeled call on the incomplete
     * path and is therefore the expected finding location.
     */
    public Certificate test27ConditionalIncompleteLifecycle(
            InputStream certificateInput,
            boolean skipParsing)
            throws CertificateException {
        CertificateFactory factory = CertificateFactory.getInstance("X.509"); // CC: API_MISUSE/IncompleteOperation "java.security.cert.CertificateFactory"

        if (skipParsing) {
            return null;
        }

        return factory.generateCertificate(certificateInput);
    }

    /**
     * 28. Repeated and mixed modeled generation on one factory - NO ISSUE.
     * The plus quantifier permits multiple GenCert, GenCertPath, and GenCRL
     * events in any mixture after Get. Unlike some other rules, this rule
     * does not reject a second generation operation.
     */
    public void test28RepeatedAndMixedGeneration(
            InputStream firstCertificateInput,
            InputStream secondCertificateInput,
            InputStream crlInput)
            throws GeneralSecurityException {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");

        factory.generateCertificate(firstCertificateInput);
        factory.generateCertificate(secondCertificateInput);
        factory.generateCertPath(Collections.<Certificate>emptyList());
        factory.generateCRL(crlInput);
    }

    /**
     * 29. Reuse in a possibly empty loop after mandatory first generation
     * - NO ISSUE.
     * The first GenCert satisfies the required minimum of one generation.
     * Zero additional iterations therefore do not create an incomplete path,
     * and later iterations are allowed repetitions of GenCert.
     */
    public List<Certificate> test29LoopAfterFirstGeneration(
            InputStream firstCertificateInput,
            InputStream[] additionalCertificateInputs)
            throws CertificateException {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        List<Certificate> certificates = new ArrayList<>();

        certificates.add(factory.generateCertificate(firstCertificateInput));

        for (InputStream input : additionalCertificateInputs) {
            certificates.add(factory.generateCertificate(input));
        }

        return certificates;
    }

    /**
     * 30. Unmodeled plural calls surrounding a modeled generation - NO ISSUE.
     * The singular generateCertificate completes the required lifecycle.
     * The plural calls neither complete it by themselves nor invalidate it.
     * This contrasts with the incomplete-operation expectations in 18 and 19.
     */
    public Collection<? extends Certificate> test30PluralAndModeledGeneration(
            InputStream certificateCollectionInput,
            InputStream singleCertificateInput,
            InputStream crlCollectionInput)
            throws GeneralSecurityException {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        Collection<? extends Certificate> certificates =
                factory.generateCertificates(certificateCollectionInput);

        factory.generateCertificate(singleCertificateInput);
        factory.generateCRLs(crlCollectionInput);
        return certificates;
    }

    // =====================================================================
    // HELPERS: NOT ADDITIONAL NUMBERED FIXTURES
    // =====================================================================

    /**
     * Creation helper for test24 - NO ISSUE in its complete caller context.
     * The returned factory is consumed by parseOnce in that same context.
     */
    private static CertificateFactory createX509Factory()
            throws CertificateException {
        return CertificateFactory.getInstance("X.509");
    }

    /**
     * Parsing helper for tests24 and 25 - NO ISSUE in those caller contexts.
     * Both callers supply a factory with a traced X.509 getInstance event.
     */
    private static Certificate parseOnce(
            CertificateFactory factory,
            InputStream certificateInput)
            throws CertificateException {
        return factory.generateCertificate(certificateInput);
    }

    private static final class FactoryHolder {
        private CertificateFactory factory;
    }
}
