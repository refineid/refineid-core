// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
//! Reading the `XAdES` signatures an `ASiC-E` or `BDOC` container
//! carries in `META-INF/*signatures*.xml`.
//!
//! Each `ds:Signature` is read once into the facts verification needs:
//! the canonical `ds:SignedInfo`, every `ds:Reference` with the octets
//! it digests, the signature value, the signer certificate and the
//! `SigningCertificate` digest that binds it, the signature timestamps
//! with the canonical `ds:SignatureValue` they imprint, and the
//! validation material in the unsigned properties.
//! [`XadesSignature::verify`] then judges the references and the
//! signature value against the container. Timestamp tokens are handed
//! out with their imprint input for the caller's timestamp verifier.
//!
//! Canonicalisation is [`crate::verification::xml`]'s: Canonical XML
//! 1.0 and 1.1 and Exclusive XML Canonicalization 1.0, each with or
//! without comments. [`crate::xades`] writes its signed subtrees already
//! in exclusive canonical form; other producers do not, and are
//! canonicalised here before digesting. A signature whose
//! `ds:SignedInfo` names another canonicalisation, or a reference whose
//! transform is another, is reported unsupported.
//!
//! A `xades:CounterSignature` in the unsigned properties holds a
//! complete `ds:Signature` over this signature's `ds:SignatureValue`;
//! it is read as a signature of its own, with a reference that must
//! resolve to that element, and handed out beside the signature it
//! counter-signs.
//!
//! # Conformance
//!
//! - W3C XML Signature Syntax and Processing 1.1
//!   <https://www.w3.org/TR/xmldsig-core1/>: sec.3.2 core validation,
//!   sec.4.4 `SignedInfo`, sec.4.4.3 `Reference` and same-document
//!   URIs (a bare-name reference drops comment nodes, sec.4.4.3.3),
//!   sec.6.4 the `RSAwithSHA*` and `ECDSAwithSHA*` signature value
//!   forms.
//! - RFC 6931: the `xmldsig-more` digest and signature identifiers,
//!   among them sec.2.3.10 `sha256-rsa-MGF1`.
//! - `ETSI EN 319 132-1` V1.3.1: sec.4.3 the `SignedProperties`
//!   reference and its `Type`, sec.5.2.2 `SigningCertificateV2`,
//!   sec.5.3 `SignatureTimeStamp` over the canonicalised
//!   `ds:SignatureValue` element, sec.5.4 `CertificateValues` and
//!   `RevocationValues`, sec.5.5.1 `TimeStampValidationData`, sec.5.5.2
//!   `ArchiveTimeStamp` and, in sec.5.5.2.3, the input of its imprint
//!   when its time-stamped properties share its parent, sec.5.2.7 the
//!   `CountersignedSignature` reference type and the enveloped
//!   `CounterSignature`, whose reference digests the canonicalised
//!   `ds:SignatureValue` of the signature it is embedded in, sec.4.5
//!   the canonicalisation of a node set.
//! - W3C Canonical XML 1.0, Canonical XML 1.1 and Exclusive XML
//!   Canonicalization 1.0: the algorithm identifiers.
//! - `ETSI EN 319 162-1` V1.1.1 clause A.4: reference URIs resolve
//!   against the container root.

use crate::asic::NAMESPACE_ASIC;
use crate::base64;
use crate::validation::ValidationMaterial;
use crate::verification::asic::{AsicContainer, Entry, uri_names};
use crate::verification::xml::{
    ATTRIBUTE_ID, Algorithm, Canonicalization, Comments, ElementRef, InclusivePrefixes,
    XmlDocument, XmlError,
};
use crate::xades::{
    CANONICALIZATION_EXCLUSIVE, DIGEST_METHOD_SHA256, DIGEST_METHOD_SHA384, DIGEST_METHOD_SHA512,
    NAMESPACE_DSIG, NAMESPACE_XADES, NAMESPACE_XADES_141, SIGNATURE_METHOD_ECDSA_SHA256,
    SIGNATURE_METHOD_ECDSA_SHA384, SIGNATURE_METHOD_RSA_SHA256, SIGNATURE_METHOD_RSA_SHA384,
    TYPE_SIGNED_PROPERTIES,
};
use refineid_cms::x509::{DateTime, MessageSignatureAlgorithm, OwnedCert};
use refineid_digest::{SHA256_LEN, SHA384_LEN, SHA512_LEN, Sha256, Sha384, Sha512};

/// Exclusive canonicalisation with comments (W3C xml-exc-c14n sec.4).
const CANONICALIZATION_EXCLUSIVE_COMMENTS: &str =
    "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";

/// Canonical XML 1.0, without comments (W3C xml-c14n sec.1), the
/// default for a node set (XML Signature 1.1 sec.4.4.3.2).
pub(crate) const CANONICALIZATION_INCLUSIVE_10: &str =
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";

/// Canonical XML 1.0 with comments.
const CANONICALIZATION_INCLUSIVE_10_COMMENTS: &str =
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments";

/// Canonical XML 1.1, without comments (W3C xml-c14n11 sec.1).
pub(crate) const CANONICALIZATION_INCLUSIVE_11: &str = "http://www.w3.org/2006/12/xml-c14n11";

/// Canonical XML 1.1 with comments.
const CANONICALIZATION_INCLUSIVE_11_COMMENTS: &str =
    "http://www.w3.org/2006/12/xml-c14n11#WithComments";

/// `Type` of the reference by which a counter-signature signs the
/// `ds:SignatureValue` it counter-signs (EN 319 132-1 sec.5.2.7.1).
pub(crate) const TYPE_COUNTERSIGNED_SIGNATURE: &str =
    "http://uri.etsi.org/01903#CountersignedSignature";

/// `xades:CounterSignature` (EN 319 132-1 sec.5.2.7.2).
const ELEMENT_COUNTER_SIGNATURE: &str = "CounterSignature";

/// RSA PKCS#1 v1.5 with SHA-512 (RFC 6931 sec.2.3.2).
const SIGNATURE_METHOD_RSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";

/// ECDSA with SHA-512 (RFC 6931 sec.2.3.6).
const SIGNATURE_METHOD_ECDSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512";

/// RSASSA-PSS with SHA-256, MGF1 with SHA-256 and a salt of the
/// digest's length (RFC 6931 sec.2.3.10, RFC 8017 sec.8.1).
const SIGNATURE_METHOD_RSA_PSS_SHA256: &str =
    "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1";

/// `asic:XAdESSignatures`, the root of a signature file (EN 319 162-1
/// annex A.5).
const ELEMENT_XADES_SIGNATURES: &str = "XAdESSignatures";

/// `ds:Signature`.
pub(crate) const ELEMENT_SIGNATURE: &str = "Signature";

/// `ds:SignedInfo`.
pub(crate) const ELEMENT_SIGNED_INFO: &str = "SignedInfo";

/// `ds:SignatureValue`.
pub(crate) const ELEMENT_SIGNATURE_VALUE: &str = "SignatureValue";

/// `ds:CanonicalizationMethod`.
pub(crate) const ELEMENT_CANONICALIZATION_METHOD: &str = "CanonicalizationMethod";

/// `ds:SignatureMethod`.
pub(crate) const ELEMENT_SIGNATURE_METHOD: &str = "SignatureMethod";

/// `ds:Reference`.
pub(crate) const ELEMENT_REFERENCE: &str = "Reference";

/// `ds:Transforms`.
pub(crate) const ELEMENT_TRANSFORMS: &str = "Transforms";

/// `ds:Transform`.
pub(crate) const ELEMENT_TRANSFORM: &str = "Transform";

/// `ds:DigestMethod`.
const ELEMENT_DIGEST_METHOD: &str = "DigestMethod";

/// `ds:DigestValue`.
const ELEMENT_DIGEST_VALUE: &str = "DigestValue";

/// `ds:KeyInfo`.
pub(crate) const ELEMENT_KEY_INFO: &str = "KeyInfo";

/// `ds:X509Data`.
pub(crate) const ELEMENT_X509_DATA: &str = "X509Data";

/// `ds:X509Certificate`.
pub(crate) const ELEMENT_X509_CERTIFICATE: &str = "X509Certificate";

/// `ds:Object`.
pub(crate) const ELEMENT_OBJECT: &str = "Object";

/// `xades:QualifyingProperties`.
pub(crate) const ELEMENT_QUALIFYING_PROPERTIES: &str = "QualifyingProperties";

/// `xades:SignedProperties`.
pub(crate) const ELEMENT_SIGNED_PROPERTIES: &str = "SignedProperties";

/// `xades:SignedSignatureProperties`.
pub(crate) const ELEMENT_SIGNED_SIGNATURE_PROPERTIES: &str = "SignedSignatureProperties";

/// `xades:SigningTime`.
const ELEMENT_SIGNING_TIME: &str = "SigningTime";

/// `xades:SigningCertificateV2`.
pub(crate) const ELEMENT_SIGNING_CERTIFICATE_V2: &str = "SigningCertificateV2";

/// `xades:SigningCertificate`.
pub(crate) const ELEMENT_SIGNING_CERTIFICATE: &str = "SigningCertificate";

/// `xades:Cert`.
const ELEMENT_CERT: &str = "Cert";

/// `xades:CertDigest`.
const ELEMENT_CERT_DIGEST: &str = "CertDigest";

/// `xades:UnsignedProperties`.
const ELEMENT_UNSIGNED_PROPERTIES: &str = "UnsignedProperties";

/// `xades:UnsignedSignatureProperties`.
const ELEMENT_UNSIGNED_SIGNATURE_PROPERTIES: &str = "UnsignedSignatureProperties";

/// `xades:SignatureTimeStamp`.
const ELEMENT_SIGNATURE_TIMESTAMP: &str = "SignatureTimeStamp";

/// `xades:EncapsulatedTimeStamp`.
const ELEMENT_ENCAPSULATED_TIMESTAMP: &str = "EncapsulatedTimeStamp";

/// `xades:ArchiveTimeStamp`, in the 1.4.1 namespace or the 1.3.2 one.
const ELEMENT_ARCHIVE_TIMESTAMP: &str = "ArchiveTimeStamp";

/// `xades141:TimeStampValidationData` (EN 319 132-1 sec.5.5.1).
const ELEMENT_TIMESTAMP_VALIDATION_DATA: &str = "TimeStampValidationData";

/// `xades:Include`, which marks an `ArchiveTimeStamp` whose
/// time-stamped properties do not share its parent (EN 319 132-1
/// sec.5.5.2.4).
const ELEMENT_INCLUDE: &str = "Include";

/// `xades:CertificateValues`.
const ELEMENT_CERTIFICATE_VALUES: &str = "CertificateValues";

/// `xades:EncapsulatedX509Certificate`.
const ELEMENT_ENCAPSULATED_CERTIFICATE: &str = "EncapsulatedX509Certificate";

/// `xades:RevocationValues`.
const ELEMENT_REVOCATION_VALUES: &str = "RevocationValues";

/// `xades:CRLValues`.
const ELEMENT_CRL_VALUES: &str = "CRLValues";

/// `xades:EncapsulatedCRLValue`.
const ELEMENT_ENCAPSULATED_CRL: &str = "EncapsulatedCRLValue";

/// `xades:OCSPValues`.
const ELEMENT_OCSP_VALUES: &str = "OCSPValues";

/// `xades:EncapsulatedOCSPValue`.
const ELEMENT_ENCAPSULATED_OCSP: &str = "EncapsulatedOCSPValue";

/// `ec:InclusiveNamespaces`, in the exclusive canonicalisation
/// namespace (xml-exc-c14n sec.4).
const ELEMENT_INCLUSIVE_NAMESPACES: &str = "InclusiveNamespaces";

/// The attribute of `ec:InclusiveNamespaces` listing its prefixes.
const ATTRIBUTE_PREFIX_LIST: &str = "PrefixList";

/// The attribute every algorithm-naming element carries.
pub(crate) const ATTRIBUTE_ALGORITHM: &str = "Algorithm";

/// A reference's target.
pub(crate) const ATTRIBUTE_URI: &str = "URI";

/// A reference's declared type.
pub(crate) const ATTRIBUTE_TYPE: &str = "Type";

/// Marks a same-document reference (XML Signature 1.1 sec.4.4.3.3).
pub(crate) const FRAGMENT_MARK: char = '#';

/// Why a signature file yielded no signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XadesReadError {
    /// The file is not XML this reader accepts.
    Xml(XmlError),
    /// A signature file holds no `ds:Signature`.
    NoSignature,
    /// A `ds:Signature` lacks a part every signature has, or carries
    /// one that does not decode.
    Malformed(&'static str),
}

impl core::fmt::Display for XadesReadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Xml(error) => write!(f, "signature file: {error}"),
            Self::NoSignature => f.write_str("the signature file holds no signature"),
            Self::Malformed(what) => write!(f, "malformed XAdES signature: {what}"),
        }
    }
}

impl core::error::Error for XadesReadError {}

/// The digest algorithms a reference may name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DigestMethod {
    /// `SHA-256`.
    Sha256,
    /// `SHA-384`.
    Sha384,
    /// `SHA-512`.
    Sha512,
}

impl DigestMethod {
    /// The method a `DigestMethod` `Algorithm` names; `None` for
    /// `SHA-1` and anything unknown.
    pub(crate) fn from_uri(uri: &str) -> Option<Self> {
        match uri {
            DIGEST_METHOD_SHA256 => Some(Self::Sha256),
            DIGEST_METHOD_SHA384 => Some(Self::Sha384),
            DIGEST_METHOD_SHA512 => Some(Self::Sha512),
            _ => None,
        }
    }

    /// The digest of `input`.
    pub(crate) fn digest(self, input: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::of(input).as_bytes().to_vec(),
            Self::Sha384 => Sha384::of(input).as_bytes().to_vec(),
            Self::Sha512 => Sha512::of(input).as_bytes().to_vec(),
        }
    }

    /// The length of a digest under this method.
    const fn len(self) -> usize {
        match self {
            Self::Sha256 => SHA256_LEN,
            Self::Sha384 => SHA384_LEN,
            Self::Sha512 => SHA512_LEN,
        }
    }
}

/// A `ds:DigestValue` under a known `ds:DigestMethod`, its length the
/// method's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DigestValue {
    /// The method.
    method: DigestMethod,
    /// The value, [`DigestMethod::len`] octets.
    value: Vec<u8>,
}

impl DigestValue {
    /// Read the `ds:DigestMethod` and `ds:DigestValue` children of
    /// `parent`. `Ok(None)` when the method is unknown, so the digest
    /// cannot be recomputed.
    pub(crate) fn read(
        parent: ElementRef<'_>,
        what: &'static str,
    ) -> Result<Option<Self>, XadesReadError> {
        let text = parent
            .child(NAMESPACE_DSIG, ELEMENT_DIGEST_VALUE)
            .ok_or(XadesReadError::Malformed(what))?
            .text();
        let value =
            base64::decode_wrapped(&text).map_err(|_ignored| XadesReadError::Malformed(what))?;
        let Some(method) = parent
            .child(NAMESPACE_DSIG, ELEMENT_DIGEST_METHOD)
            .and_then(|method| method.attribute(ATTRIBUTE_ALGORITHM))
            .and_then(DigestMethod::from_uri)
        else {
            return Ok(None);
        };
        if value.len() != method.len() {
            return Err(XadesReadError::Malformed(what));
        }
        Ok(Some(Self { method, value }))
    }

    /// Whether `input` digests to this value.
    pub(crate) fn matches(&self, input: &[u8]) -> bool {
        self.method.digest(input) == self.value
    }
}

/// The signature algorithm a `SignatureMethod` `Algorithm` names.
pub(crate) fn signature_method(uri: &str) -> Option<MessageSignatureAlgorithm> {
    match uri {
        SIGNATURE_METHOD_RSA_SHA256 => Some(MessageSignatureAlgorithm::RsaPkcs1Sha256),
        SIGNATURE_METHOD_RSA_SHA384 => Some(MessageSignatureAlgorithm::RsaPkcs1Sha384),
        SIGNATURE_METHOD_RSA_SHA512 => Some(MessageSignatureAlgorithm::RsaPkcs1Sha512),
        SIGNATURE_METHOD_RSA_PSS_SHA256 => Some(MessageSignatureAlgorithm::RsaPssSha256),
        SIGNATURE_METHOD_ECDSA_SHA256 => Some(MessageSignatureAlgorithm::EcdsaSha256Raw),
        SIGNATURE_METHOD_ECDSA_SHA384 => Some(MessageSignatureAlgorithm::EcdsaSha384Raw),
        SIGNATURE_METHOD_ECDSA_SHA512 => Some(MessageSignatureAlgorithm::EcdsaSha512Raw),
        _ => None,
    }
}

/// The algorithm and comment mode a canonicalisation identifier names;
/// `None` for every canonicalisation this verifier does not compute.
fn canonicalization_named(uri: &str) -> Option<(Algorithm, Comments)> {
    let exclusive = || Algorithm::Exclusive(InclusivePrefixes::default());
    match uri {
        CANONICALIZATION_EXCLUSIVE => Some((exclusive(), Comments::Omitted)),
        CANONICALIZATION_EXCLUSIVE_COMMENTS => Some((exclusive(), Comments::Retained)),
        CANONICALIZATION_INCLUSIVE_10 => Some((Algorithm::Canonical10, Comments::Omitted)),
        CANONICALIZATION_INCLUSIVE_10_COMMENTS => {
            Some((Algorithm::Canonical10, Comments::Retained))
        }
        CANONICALIZATION_INCLUSIVE_11 => Some((Algorithm::Canonical11, Comments::Omitted)),
        CANONICALIZATION_INCLUSIVE_11_COMMENTS => {
            Some((Algorithm::Canonical11, Comments::Retained))
        }
        _ => None,
    }
}

/// The canonicalisation `method` names, read from its `Algorithm` and,
/// for exclusive canonicalisation, the one `ec:InclusiveNamespaces`
/// child it may carry (xml-exc-c14n sec.4). The inclusive algorithms
/// take no parameter. `None` for another canonicalisation, any other
/// child, or a `PrefixList` that does not parse.
pub(crate) fn canonicalization_method(method: ElementRef<'_>) -> Option<Canonicalization> {
    let (algorithm, comments) = method
        .attribute(ATTRIBUTE_ALGORITHM)
        .and_then(canonicalization_named)?;
    let mut children = method.children();
    let algorithm = match (algorithm, children.next(), children.next()) {
        (algorithm, None, _) => algorithm,
        (Algorithm::Exclusive(_), Some(child), None)
            if child.is(CANONICALIZATION_EXCLUSIVE, ELEMENT_INCLUSIVE_NAMESPACES) =>
        {
            Algorithm::Exclusive(InclusivePrefixes::parse(
                child.attribute(ATTRIBUTE_PREFIX_LIST)?,
            )?)
        }
        _ => return None,
    };
    Some(Canonicalization {
        algorithm,
        comments,
    })
}

/// Canonical XML 1.0 without comments: the canonicalisation of a node
/// set no transform names (XML Signature 1.1 sec.4.4.3.2), and of a
/// `SignatureTimeStamp` that names none (EN 319 132-1 sec.4.5).
pub(crate) const fn default_canonicalization() -> Canonicalization {
    Canonicalization {
        algorithm: Algorithm::Canonical10,
        comments: Comments::Omitted,
    }
}

/// What a reference digests.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    /// A container entry, by the URI that names it.
    DataFile(String),
    /// This signature's own `xades:SignedProperties`, named by a
    /// reference of the `SignedProperties` type, canonicalised.
    SignedProperties(Vec<u8>),
    /// The `ds:SignatureValue` of the signature this one is embedded in
    /// as a counter-signature, named by a reference of the
    /// `CountersignedSignature` type (EN 319 132-1 sec.5.2.7.1),
    /// canonicalised.
    Countersigned(Vec<u8>),
    /// Another same-document element, canonicalised.
    SameDocument(Vec<u8>),
    /// Nothing this verifier can recompute, or a typed reference that
    /// does not resolve to what its type claims.
    Unresolvable,
}

/// One `ds:Reference`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Reference {
    /// What it digests.
    target: Target,
    /// The digest, under a method this verifier accepts.
    digest: DigestValue,
}

/// What the signed properties say about the signer certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SignerBinding {
    /// Neither `SigningCertificateV2` nor `SigningCertificate`.
    Absent,
    /// The property names its certificate under a digest method this
    /// verifier does not accept.
    Unverifiable,
    /// The digest of the signer certificate.
    Digest(DigestValue),
}

/// One `EncapsulatedTimeStamp` of a `SignatureTimeStamp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureTimestamp {
    /// The RFC 3161 token.
    token: Vec<u8>,
    /// The canonicalised `ds:SignatureValue` it must imprint.
    imprint_input: Option<Vec<u8>>,
}

impl SignatureTimestamp {
    /// The RFC 3161 `TimeStampToken`, DER, for the timestamp verifier.
    #[must_use]
    pub fn token(&self) -> &[u8] {
        &self.token
    }

    /// The octets the token's message imprint must digest: the
    /// `ds:SignatureValue` element under the canonicalisation the
    /// timestamp names, Canonical XML 1.0 when it names none (EN 319
    /// 132-1 sec.5.3 and sec.4.5). `None` when it names one this
    /// verifier does not compute.
    #[must_use]
    pub fn imprint_input(&self) -> Option<&[u8]> {
        self.imprint_input.as_deref()
    }
}

/// Why the imprint input of an `ArchiveTimeStamp` is not computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveUncomputable {
    /// The element is in the 1.3.2 namespace, whose computation this
    /// verifier does not implement.
    Namespace132,
    /// It carries `xades:Include` children: its time-stamped
    /// properties do not share its parent (EN 319 132-1 sec.5.5.2.4).
    Distributed,
    /// It names a canonicalisation this verifier does not compute.
    Canonicalization,
    /// A reference's octets do not resolve.
    Reference,
}

/// The octets an `ArchiveTimeStamp` token must imprint, or why they are
/// not computed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveInput {
    /// The octets of EN 319 132-1 sec.5.5.2.3: those every
    /// `ds:Reference` digests, in order, after its transform; then
    /// `ds:SignedInfo`, `ds:SignatureValue`, `ds:KeyInfo` when present,
    /// every unsigned signature property before the `ArchiveTimeStamp`
    /// and every `ds:Object` but the one holding `QualifyingProperties`,
    /// each under the timestamp's canonicalisation, Canonical XML 1.0
    /// when it names none.
    Computed(Vec<u8>),
    /// Not computed, for this reason.
    Uncomputable(ArchiveUncomputable),
}

/// One `EncapsulatedTimeStamp` of an `ArchiveTimeStamp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveTimestamp {
    /// The RFC 3161 token.
    token: Vec<u8>,
    /// What it must imprint.
    imprint_input: ArchiveInput,
    /// The validation material it covers.
    covered: ValidationMaterial,
    /// The `TimeStampValidationData` placed after it for it.
    authority_material: ValidationMaterial,
}

impl ArchiveTimestamp {
    /// The RFC 3161 `TimeStampToken`, DER, for the timestamp verifier.
    #[must_use]
    pub fn token(&self) -> &[u8] {
        &self.token
    }

    /// The octets the token's message imprint must digest, or why they
    /// are not computed.
    #[must_use]
    pub const fn imprint_input(&self) -> &ArchiveInput {
        &self.imprint_input
    }

    /// The validation material the token covers: the `ds:KeyInfo`
    /// certificates and the `CertificateValues`, `RevocationValues` and
    /// `TimeStampValidationData` that precede the `ArchiveTimeStamp`.
    /// Material that follows it did not exist when it was made.
    #[must_use]
    pub const fn covered(&self) -> &ValidationMaterial {
        &self.covered
    }

    /// The material of the `TimeStampValidationData` that follow the
    /// `ArchiveTimeStamp` for it (EN 319 132-1 sec.5.5.1): those naming
    /// it by `URI`, and those without a `URI` whose nearest preceding
    /// `ArchiveTimeStamp` it is. It serves the token's own authority
    /// path and revocation only, never the signer's chain or an earlier
    /// timestamp.
    #[must_use]
    pub const fn authority_material(&self) -> &ValidationMaterial {
        &self.authority_material
    }
}

/// One `ArchiveTimeStamp` as read: its tokens, the canonical octets its
/// imprint digests after the references' octets, and the material it
/// covers.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ArchivePlan {
    /// Every `EncapsulatedTimeStamp` token.
    tokens: Vec<Vec<u8>>,
    /// Steps 4 to 6 of EN 319 132-1 sec.5.5.2.3, or why not computed.
    after_references: ArchiveInput,
    /// The material before it.
    covered: ValidationMaterial,
    /// The `TimeStampValidationData` after it for it.
    authority_material: ValidationMaterial,
}

/// A signature feature this verifier does not implement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XadesUnsupported {
    /// `ds:SignedInfo` names a canonicalisation other than Canonical
    /// XML 1.0 or 1.1 or Exclusive XML Canonicalization 1.0, or one
    /// with children other than an exclusive `InclusiveNamespaces`
    /// prefix list.
    SignedInfoCanonicalization,
    /// `ds:SignatureMethod` names an algorithm this verifier does not
    /// verify: SHA-1, MD5, DSA or any other.
    SignatureAlgorithm,
    /// A `ds:DigestMethod` of a reference or of the signing-certificate
    /// binding names an algorithm this verifier does not compute.
    DigestAlgorithm,
    /// A reference carries more than one transform, a transform other
    /// than one of the canonicalisations, or a transform over a data
    /// file: a chain of octet streams (XML Signature 1.1 sec.4.4.3.3)
    /// this verifier does not model.
    TransformChain,
}

/// The judgement on a signature this verifier supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XadesJudgement {
    /// Every reference recomputed and matched.
    document_intact: bool,
    /// The value verifies and the signer is bound.
    signature_valid: bool,
    /// `SignatureTimeStamp` tokens present.
    signature_timestamps_present: usize,
}

impl XadesJudgement {
    /// Every reference recomputed and matched, the `SignedProperties`
    /// reference among them, and every data file in the container
    /// covered by a reference.
    #[must_use]
    pub const fn document_intact(&self) -> bool {
        self.document_intact
    }

    /// The signature value verifies over the canonical `ds:SignedInfo`
    /// under the signer certificate, and the signed properties carry a
    /// `SigningCertificateV2` or `SigningCertificate` whose digest
    /// matches that certificate. The property is mandatory at every
    /// baseline level (`ETSI EN 319 132-1` sec.5.2.2), so a signature
    /// without it is not valid.
    #[must_use]
    pub const fn signature_valid(&self) -> bool {
        self.signature_valid
    }

    /// How many `SignatureTimeStamp` tokens the signature carries; see
    /// [`XadesSignature::signature_timestamps`].
    #[must_use]
    pub const fn signature_timestamps_present(&self) -> usize {
        self.signature_timestamps_present
    }
}

/// The verdict on one signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XadesVerdict {
    /// The signature uses a feature this verifier does not implement
    /// and is not judged.
    Unsupported(XadesUnsupported),
    /// The signature was judged.
    Judged(XadesJudgement),
}

/// One `ds:Signature`, read into the facts verification needs.
#[derive(Debug, Clone)]
pub struct XadesSignature {
    /// The signer certificate.
    signer: Option<OwnedCert>,
    /// Every `X509Certificate` and `EncapsulatedX509Certificate`.
    embedded_certificates: Vec<Vec<u8>>,
    /// `CertificateValues` and `RevocationValues`.
    material: ValidationMaterial,
    /// Why the signature cannot be judged, when it cannot.
    unsupported: Option<XadesUnsupported>,
    /// The canonical `ds:SignedInfo`; empty when unsupported.
    signed_info: Vec<u8>,
    /// The signature algorithm, when one this verifier accepts.
    signature_method: Option<MessageSignatureAlgorithm>,
    /// The decoded `SignatureValue`.
    signature_value: Vec<u8>,
    /// Every `ds:Reference`, in order.
    references: Vec<Reference>,
    /// The `SigningCertificate` binding.
    binding: SignerBinding,
    /// The `SigningTime` property, when present and readable.
    signing_time: Option<DateTime>,
    /// Every `SignatureTimeStamp` token.
    signature_timestamps: Vec<SignatureTimestamp>,
    /// Every `ArchiveTimeStamp`, in document order.
    archive_timestamps: Vec<ArchivePlan>,
    /// Whether this is a counter-signature, whose references must cover
    /// the `ds:SignatureValue` it counter-signs rather than the
    /// container's data files.
    counter_signature: bool,
    /// The signatures each `xades:CounterSignature` holds, in document
    /// order, each read on its own.
    counter_signatures: Vec<Result<XadesSignature, XadesReadError>>,
}

/// Read every `ds:Signature` in the container's signature files: in
/// each file, the root itself, or the children of an
/// `asic:XAdESSignatures` root. Each signature is its own result: one
/// that lacks `ds:SignedInfo`, a decodable `ds:SignatureValue`, a
/// readable digest or a parseable signer certificate is an `Err` beside
/// the others.
///
/// # Errors
/// [`XadesReadError`] when a file is not accepted XML or holds no
/// signature.
pub fn signatures(
    container: &AsicContainer,
) -> Result<Vec<Result<XadesSignature, XadesReadError>>, XadesReadError> {
    let mut all = Vec::new();
    for file in container.xades_signature_files() {
        all.extend(file_signatures(file)?);
    }
    Ok(all)
}

/// Every `ds:Signature` in one signature file, each read on its own so
/// one malformed signature leaves the others readable.
fn file_signatures(
    file: &Entry,
) -> Result<Vec<Result<XadesSignature, XadesReadError>>, XadesReadError> {
    let document = XmlDocument::parse(file.content().to_vec()).map_err(XadesReadError::Xml)?;
    let root = document.root();
    let elements: Vec<ElementRef<'_>> = if root.is(NAMESPACE_DSIG, ELEMENT_SIGNATURE) {
        vec![root]
    } else if root.is(NAMESPACE_ASIC, ELEMENT_XADES_SIGNATURES) {
        root.children_named(NAMESPACE_DSIG, ELEMENT_SIGNATURE)
            .collect()
    } else {
        Vec::new()
    };
    if elements.is_empty() {
        return Err(XadesReadError::NoSignature);
    }
    Ok(elements
        .into_iter()
        .map(|element| XadesSignature::read(&document, element, None, &[]))
        .collect())
}

impl XadesSignature {
    /// Read one `ds:Signature`. `countersigned` is the
    /// `ds:SignatureValue` it counter-signs when it sits in a
    /// `xades:CounterSignature`, and `outer_certificates` the
    /// `CertificateValues` of every signature it is nested in, which
    /// may carry a counter-signer's certificate (EN 319 132-1 sec.5.4.2
    /// item 6).
    fn read(
        document: &XmlDocument,
        signature: ElementRef<'_>,
        countersigned: Option<ElementRef<'_>>,
        outer_certificates: &[Vec<u8>],
    ) -> Result<Self, XadesReadError> {
        let signed_info = signature
            .child(NAMESPACE_DSIG, ELEMENT_SIGNED_INFO)
            .ok_or(XadesReadError::Malformed("no SignedInfo"))?;
        let signature_value_element = signature
            .child(NAMESPACE_DSIG, ELEMENT_SIGNATURE_VALUE)
            .ok_or(XadesReadError::Malformed("no SignatureValue"))?;
        let signature_value = base64::decode_wrapped(&signature_value_element.text())
            .map_err(|_ignored| XadesReadError::Malformed("SignatureValue is not base64"))?;

        let qualifying = signature
            .children_named(NAMESPACE_DSIG, ELEMENT_OBJECT)
            .find_map(|object| object.child(NAMESPACE_XADES, ELEMENT_QUALIFYING_PROPERTIES));
        let signed_properties = qualifying
            .and_then(|properties| properties.child(NAMESPACE_XADES, ELEMENT_SIGNED_PROPERTIES));
        let unsigned = qualifying
            .and_then(|properties| properties.child(NAMESPACE_XADES, ELEMENT_UNSIGNED_PROPERTIES))
            .and_then(|properties| {
                properties.child(NAMESPACE_XADES, ELEMENT_UNSIGNED_SIGNATURE_PROPERTIES)
            });

        let mut material = ValidationMaterial::default();
        let mut signature_timestamps = Vec::new();
        let mut archive_timestamps = Vec::new();
        if let Some(unsigned) = unsigned {
            read_unsigned(
                unsigned,
                signature_value_element,
                &mut material,
                &mut signature_timestamps,
            )?;
            archive_timestamps =
                read_archive_timestamps(signature, signed_info, signature_value_element, unsigned)?;
        }

        let signed_signature_properties = signed_properties.and_then(|properties| {
            properties.child(NAMESPACE_XADES, ELEMENT_SIGNED_SIGNATURE_PROPERTIES)
        });
        let signing_time = signed_signature_properties.and_then(single_signing_time);
        let binding = match signed_signature_properties.and_then(|properties| {
            properties
                .child(NAMESPACE_XADES, ELEMENT_SIGNING_CERTIFICATE_V2)
                .or_else(|| properties.child(NAMESPACE_XADES, ELEMENT_SIGNING_CERTIFICATE))
        }) {
            None => SignerBinding::Absent,
            Some(property) => read_cert_digest(property)?
                .map_or(SignerBinding::Unverifiable, SignerBinding::Digest),
        };

        let key_info_certificates: Vec<Vec<u8>> = signature
            .child(NAMESPACE_DSIG, ELEMENT_KEY_INFO)
            .into_iter()
            .flat_map(|key_info| key_info.children_named(NAMESPACE_DSIG, ELEMENT_X509_DATA))
            .flat_map(|data| data.children_named(NAMESPACE_DSIG, ELEMENT_X509_CERTIFICATE))
            .map(|certificate| base64::decode_wrapped(&certificate.text()))
            .collect::<Result<_, _>>()
            .map_err(|_ignored| XadesReadError::Malformed("X509Certificate is not base64"))?;
        let candidates: Vec<Vec<u8>> = material
            .certificates
            .iter()
            .chain(outer_certificates)
            .cloned()
            .collect();
        let signer = select_signer(&key_info_certificates, &candidates, &binding)?;
        let mut unsupported = None;
        if binding == SignerBinding::Unverifiable {
            unsupported = Some(XadesUnsupported::DigestAlgorithm);
        }
        let mut embedded_certificates = key_info_certificates;
        embedded_certificates.extend(material.certificates.iter().cloned());

        let canonicalization = signed_info
            .child(NAMESPACE_DSIG, ELEMENT_CANONICALIZATION_METHOD)
            .ok_or(XadesReadError::Malformed("no CanonicalizationMethod"))?;
        if canonicalization.attribute(ATTRIBUTE_ALGORITHM).is_none() {
            return Err(XadesReadError::Malformed(
                "CanonicalizationMethod without an Algorithm",
            ));
        }
        let signature_method = signed_info
            .child(NAMESPACE_DSIG, ELEMENT_SIGNATURE_METHOD)
            .and_then(|method| method.attribute(ATTRIBUTE_ALGORITHM))
            .and_then(signature_method);
        let signed_info_bytes = match canonicalization_method(canonicalization) {
            Some(method) => signed_info.canonicalize(&method),
            None => {
                unsupported = Some(XadesUnsupported::SignedInfoCanonicalization);
                Vec::new()
            }
        };
        if signature_method.is_none() {
            unsupported.get_or_insert(XadesUnsupported::SignatureAlgorithm);
        }

        let mut references = Vec::new();
        for reference in signed_info.children_named(NAMESPACE_DSIG, ELEMENT_REFERENCE) {
            match read_reference(document, reference, signed_properties, countersigned)? {
                Ok(reference) => references.push(reference),
                Err(feature) => {
                    unsupported.get_or_insert(feature);
                }
            }
        }

        // A counter-signer's certificate may sit in the CertificateValues
        // of any signature it is nested in.
        let enclosing_certificates: Vec<Vec<u8>> = material
            .certificates
            .iter()
            .chain(outer_certificates)
            .cloned()
            .collect();
        let mut counter_signatures = Vec::new();
        for holder in unsigned.into_iter().flat_map(|unsigned| {
            unsigned.children_named(NAMESPACE_XADES, ELEMENT_COUNTER_SIGNATURE)
        }) {
            let mut inner = holder.children();
            counter_signatures.push(match (inner.next(), inner.next()) {
                (Some(inner), None) if inner.is(NAMESPACE_DSIG, ELEMENT_SIGNATURE) => Self::read(
                    document,
                    inner,
                    Some(signature_value_element),
                    &enclosing_certificates,
                ),
                _ => Err(XadesReadError::Malformed(
                    "CounterSignature does not hold exactly one Signature",
                )),
            });
        }

        Ok(Self {
            signer,
            embedded_certificates,
            material,
            unsupported,
            signed_info: signed_info_bytes,
            signature_method,
            signature_value,
            references,
            binding,
            signing_time,
            signature_timestamps,
            archive_timestamps,
            counter_signature: countersigned.is_some(),
            counter_signatures,
        })
    }

    /// The signatures this one's `xades:CounterSignature` properties
    /// hold, in document order: each counter-signs this signature's
    /// `ds:SignatureValue`, and each that does not read is an `Err`
    /// beside the others.
    #[must_use]
    pub fn counter_signatures(&self) -> &[Result<Self, XadesReadError>] {
        &self.counter_signatures
    }

    /// The time the `SigningTime` property claims (`ETSI EN 319 132-1`
    /// clause 5.2.1), as UTC; `None` when absent or not an
    /// `xsd:dateTime` with a time zone. A claim of the signer's clock,
    /// proving nothing.
    #[must_use]
    pub const fn signing_time(&self) -> Option<DateTime> {
        self.signing_time
    }

    /// The signer certificate: the certificate the
    /// `SigningCertificate` digest names, among the `ds:KeyInfo` and
    /// `CertificateValues` certificates; without a binding, the first
    /// `ds:KeyInfo` certificate. `None` when the binding names a
    /// certificate the signature does not carry.
    #[must_use]
    pub const fn signer_certificate(&self) -> Option<&OwnedCert> {
        self.signer.as_ref()
    }

    /// Every `ds:X509Certificate`, then every `CertificateValues`
    /// certificate, as DER, for the caller's path builder.
    #[must_use]
    pub fn embedded_certificates(&self) -> &[Vec<u8>] {
        &self.embedded_certificates
    }

    /// The `CertificateValues` certificates and the `RevocationValues`
    /// CRLs and OCSP responses.
    #[must_use]
    pub const fn embedded_material(&self) -> &ValidationMaterial {
        &self.material
    }

    /// The profile feature this verifier does not implement, when the
    /// signature uses one.
    #[must_use]
    pub const fn unsupported(&self) -> Option<XadesUnsupported> {
        self.unsupported
    }

    /// Every `SignatureTimeStamp` token, with the octets its imprint
    /// must digest.
    #[must_use]
    pub fn signature_timestamps(&self) -> &[SignatureTimestamp] {
        &self.signature_timestamps
    }

    /// Judge the signature against `container`.
    #[must_use]
    pub fn verify(&self, container: &AsicContainer) -> XadesVerdict {
        if let Some(unsupported) = self.unsupported {
            return XadesVerdict::Unsupported(unsupported);
        }
        XadesVerdict::Judged(XadesJudgement {
            document_intact: self.document_intact(container),
            signature_valid: self.signature_valid(),
            signature_timestamps_present: self.signature_timestamps.len(),
        })
    }

    /// Every `ArchiveTimeStamp` token, in document order, with the
    /// octets its imprint must digest over the data files of
    /// `container`.
    #[must_use]
    pub fn archive_timestamps(&self, container: &AsicContainer) -> Vec<ArchiveTimestamp> {
        let references = self.reference_octets(container);
        self.archive_timestamps
            .iter()
            .flat_map(|plan| {
                let input = match (&references, &plan.after_references) {
                    (_, ArchiveInput::Uncomputable(reason)) => ArchiveInput::Uncomputable(*reason),
                    (None, ArchiveInput::Computed(_)) => {
                        ArchiveInput::Uncomputable(ArchiveUncomputable::Reference)
                    }
                    (Some(references), ArchiveInput::Computed(after)) => {
                        ArchiveInput::Computed([references.as_slice(), after].concat())
                    }
                };
                plan.tokens.iter().map(move |token| ArchiveTimestamp {
                    token: token.clone(),
                    imprint_input: input.clone(),
                    covered: plan.covered.clone(),
                    authority_material: plan.authority_material.clone(),
                })
            })
            .collect()
    }

    /// The octets every `ds:Reference` digests, in order, as reference
    /// verification computes them (EN 319 132-1 sec.5.5.2.3 step 3): a
    /// same-document element after its canonicalisation transform, or a
    /// data file's content. A data file is only ever a target without a
    /// transform; a reference with a transform over one makes the whole
    /// signature unsupported. `None` when one does not resolve.
    fn reference_octets(&self, container: &AsicContainer) -> Option<Vec<u8>> {
        let mut octets = Vec::new();
        for reference in &self.references {
            match &reference.target {
                Target::DataFile(uri) => octets.extend_from_slice(
                    container
                        .data_files()
                        .iter()
                        .find(|entry| uri_names(uri, entry.name()))?
                        .content(),
                ),
                Target::SignedProperties(element)
                | Target::Countersigned(element)
                | Target::SameDocument(element) => octets.extend_from_slice(element),
                Target::Unresolvable => return None,
            }
        }
        Some(octets)
    }

    /// Every reference matches, one covers the signed properties, and
    /// every data file is covered; for a counter-signature, one covers
    /// the `ds:SignatureValue` it counter-signs instead of the data
    /// files (EN 319 132-1 sec.5.2.7.2).
    fn document_intact(&self, container: &AsicContainer) -> bool {
        let every_reference_matches = !self.references.is_empty()
            && self.references.iter().all(|reference| {
                let digest = &reference.digest;
                match &reference.target {
                    Target::DataFile(uri) => container
                        .data_files()
                        .iter()
                        .find(|entry| uri_names(uri, entry.name()))
                        .is_some_and(|entry| digest.matches(entry.content())),
                    Target::SignedProperties(octets)
                    | Target::Countersigned(octets)
                    | Target::SameDocument(octets) => digest.matches(octets),
                    Target::Unresolvable => false,
                }
            });
        let properties_covered = self
            .references
            .iter()
            .any(|reference| matches!(reference.target, Target::SignedProperties(_)));
        let covered = if self.counter_signature {
            self.references
                .iter()
                .any(|reference| matches!(reference.target, Target::Countersigned(_)))
        } else {
            container.data_files().iter().all(|entry| {
                self.references.iter().any(|reference| {
                    matches!(&reference.target, Target::DataFile(uri) if uri_names(uri, entry.name()))
                })
            })
        };
        every_reference_matches && properties_covered && covered
    }

    /// The signature verifies and the mandatory signer binding is
    /// present and holds (EN 319 132-1 sec.5.2.2).
    fn signature_valid(&self) -> bool {
        let (Some(algorithm), Some(signer)) = (self.signature_method, &self.signer) else {
            return false;
        };
        let verifies = signer
            .view()
            .spki
            .verify_message_signature(algorithm, &self.signed_info, &self.signature_value)
            .is_ok();
        let bound = match &self.binding {
            SignerBinding::Digest(digest) => digest.matches(signer.as_der()),
            SignerBinding::Absent | SignerBinding::Unverifiable => false,
        };
        verifies && bound
    }
}

/// Decode every child `name` of `parent` as base64.
fn encapsulated(
    parent: ElementRef<'_>,
    name: &'static str,
) -> Result<Vec<Vec<u8>>, XadesReadError> {
    parent
        .children_named(NAMESPACE_XADES, name)
        .map(|value| base64::decode_wrapped(&value.text()))
        .collect::<Result<_, _>>()
        .map_err(|_ignored| XadesReadError::Malformed("encapsulated value is not base64"))
}

/// Add the validation material of one unsigned signature property to
/// `material`: a `CertificateValues`, a `RevocationValues`, or a
/// `TimeStampValidationData` holding them (EN 319 132-1 sec.5.4 and
/// sec.5.5.1). Any other property adds nothing.
fn property_material(
    property: ElementRef<'_>,
    material: &mut ValidationMaterial,
) -> Result<(), XadesReadError> {
    if property.is(NAMESPACE_XADES_141, ELEMENT_TIMESTAMP_VALIDATION_DATA) {
        for inner in property.children() {
            if !inner.is(NAMESPACE_XADES_141, ELEMENT_TIMESTAMP_VALIDATION_DATA) {
                property_material(inner, material)?;
            }
        }
    } else if property.is(NAMESPACE_XADES, ELEMENT_CERTIFICATE_VALUES) {
        material
            .certificates
            .extend(encapsulated(property, ELEMENT_ENCAPSULATED_CERTIFICATE)?);
    } else if property.is(NAMESPACE_XADES, ELEMENT_REVOCATION_VALUES) {
        for crls in property.children_named(NAMESPACE_XADES, ELEMENT_CRL_VALUES) {
            material
                .crls
                .extend(encapsulated(crls, ELEMENT_ENCAPSULATED_CRL)?);
        }
        for responses in property.children_named(NAMESPACE_XADES, ELEMENT_OCSP_VALUES) {
            material
                .ocsp_responses
                .extend(encapsulated(responses, ELEMENT_ENCAPSULATED_OCSP)?);
        }
    }
    Ok(())
}

/// Read every `ArchiveTimeStamp` of `unsigned`, in either namespace,
/// with steps 4 to 6 of its imprint input (EN 319 132-1 sec.5.5.2.3)
/// when it is in the 1.4.1 namespace, carries no `xades:Include` in
/// either namespace and names a canonicalisation this verifier
/// computes, and with the material it covers: the `ds:KeyInfo`
/// certificates and the material of the properties before it.
fn read_archive_timestamps(
    signature: ElementRef<'_>,
    signed_info: ElementRef<'_>,
    signature_value: ElementRef<'_>,
    unsigned: ElementRef<'_>,
) -> Result<Vec<ArchivePlan>, XadesReadError> {
    let key_info = signature.child(NAMESPACE_DSIG, ELEMENT_KEY_INFO);
    let mut covered = ValidationMaterial::default();
    for certificate in key_info
        .into_iter()
        .flat_map(|key_info| key_info.children_named(NAMESPACE_DSIG, ELEMENT_X509_DATA))
        .flat_map(|data| data.children_named(NAMESPACE_DSIG, ELEMENT_X509_CERTIFICATE))
    {
        covered.certificates.push(
            base64::decode_wrapped(&certificate.text())
                .map_err(|_ignored| XadesReadError::Malformed("X509Certificate is not base64"))?,
        );
    }
    let mut plans: Vec<ArchivePlan> = Vec::new();
    let mut stamps: Vec<ElementRef<'_>> = Vec::new();
    let mut preceding: Vec<ElementRef<'_>> = Vec::new();
    for property in unsigned.children() {
        let current = property.is(NAMESPACE_XADES_141, ELEMENT_ARCHIVE_TIMESTAMP);
        if current || property.is(NAMESPACE_XADES, ELEMENT_ARCHIVE_TIMESTAMP) {
            let method = match property.child(NAMESPACE_DSIG, ELEMENT_CANONICALIZATION_METHOD) {
                None => Some(default_canonicalization()),
                Some(method) => canonicalization_method(method),
            };
            let distributed = property.children().any(|child| {
                child.is(NAMESPACE_XADES, ELEMENT_INCLUDE)
                    || child.is(NAMESPACE_XADES_141, ELEMENT_INCLUDE)
            });
            let after_references = match method {
                _ if !current => ArchiveInput::Uncomputable(ArchiveUncomputable::Namespace132),
                _ if distributed => ArchiveInput::Uncomputable(ArchiveUncomputable::Distributed),
                None => ArchiveInput::Uncomputable(ArchiveUncomputable::Canonicalization),
                Some(method) => {
                    let mut octets = signed_info.canonicalize(&method);
                    octets.extend_from_slice(&signature_value.canonicalize(&method));
                    if let Some(key_info) = key_info {
                        octets.extend_from_slice(&key_info.canonicalize(&method));
                    }
                    for earlier in &preceding {
                        octets.extend_from_slice(&earlier.canonicalize(&method));
                    }
                    for object in signature.children_named(NAMESPACE_DSIG, ELEMENT_OBJECT) {
                        if object
                            .child(NAMESPACE_XADES, ELEMENT_QUALIFYING_PROPERTIES)
                            .is_none()
                        {
                            octets.extend_from_slice(&object.canonicalize(&method));
                        }
                    }
                    ArchiveInput::Computed(octets)
                }
            };
            plans.push(ArchivePlan {
                tokens: encapsulated(property, ELEMENT_ENCAPSULATED_TIMESTAMP)?,
                after_references,
                covered: covered.clone(),
                authority_material: ValidationMaterial::default(),
            });
            stamps.push(property);
        } else if property.is(NAMESPACE_XADES_141, ELEMENT_TIMESTAMP_VALIDATION_DATA) {
            let named = property.attribute(ATTRIBUTE_URI).map(|uri| {
                stamps.iter().position(|stamp| {
                    uri.strip_prefix(FRAGMENT_MARK).is_some_and(|id| {
                        stamp.attribute(ATTRIBUTE_ID) == Some(id)
                            || stamp
                                .children()
                                .any(|token| token.attribute(ATTRIBUTE_ID) == Some(id))
                    })
                })
            });
            let target = match named {
                Some(position) => position,
                None => stamps.len().checked_sub(1),
            };
            if let Some(plan) = target.and_then(|position| plans.get_mut(position)) {
                property_material(property, &mut plan.authority_material)?;
            }
        }
        property_material(property, &mut covered)?;
        preceding.push(property);
    }
    Ok(plans)
}

/// Read `xades:UnsignedSignatureProperties`: the signature timestamps
/// and the validation material, that of `TimeStampValidationData`
/// included.
fn read_unsigned(
    unsigned: ElementRef<'_>,
    signature_value: ElementRef<'_>,
    material: &mut ValidationMaterial,
    timestamps: &mut Vec<SignatureTimestamp>,
) -> Result<(), XadesReadError> {
    for timestamp in unsigned.children_named(NAMESPACE_XADES, ELEMENT_SIGNATURE_TIMESTAMP) {
        // Without a CanonicalizationMethod the XML Signature default,
        // Canonical XML 1.0, applies (EN 319 132-1 sec.4.5).
        let method = match timestamp.child(NAMESPACE_DSIG, ELEMENT_CANONICALIZATION_METHOD) {
            None => Some(default_canonicalization()),
            Some(method) => canonicalization_method(method),
        };
        let imprint_input = method.map(|method| signature_value.canonicalize(&method));
        for token in encapsulated(timestamp, ELEMENT_ENCAPSULATED_TIMESTAMP)? {
            timestamps.push(SignatureTimestamp {
                token,
                imprint_input: imprint_input.clone(),
            });
        }
    }
    for property in unsigned.children() {
        property_material(property, material)?;
    }
    Ok(())
}

/// Read the first `xades:Cert/xades:CertDigest` of a signing
/// certificate property: in `SigningCertificateV2` and
/// `SigningCertificate` alike the first `Cert` names the signer.
pub(crate) fn read_cert_digest(
    property: ElementRef<'_>,
) -> Result<Option<DigestValue>, XadesReadError> {
    const MALFORMED: &str = "SigningCertificate without a readable CertDigest";
    let digest = property
        .child(NAMESPACE_XADES, ELEMENT_CERT)
        .and_then(|cert| cert.child(NAMESPACE_XADES, ELEMENT_CERT_DIGEST))
        .ok_or(XadesReadError::Malformed(MALFORMED))?;
    DigestValue::read(digest, MALFORMED)
}

/// Pick the signer: the candidate the binding digest names, else the
/// first `ds:KeyInfo` certificate.
fn select_signer(
    key_info: &[Vec<u8>],
    certificate_values: &[Vec<u8>],
    binding: &SignerBinding,
) -> Result<Option<OwnedCert>, XadesReadError> {
    let der = match binding {
        SignerBinding::Digest(digest) => key_info
            .iter()
            .chain(certificate_values)
            .find(|der| digest.matches(der)),
        SignerBinding::Absent | SignerBinding::Unverifiable => Some(key_info.first().ok_or(
            XadesReadError::Malformed("no signer certificate in KeyInfo"),
        )?),
    };
    der.map(|der| {
        OwnedCert::from_der(der)
            .map_err(|_ignored| XadesReadError::Malformed("signer certificate does not parse"))
    })
    .transpose()
}

/// Read one `ds:Reference` into what it digests; `Ok(Err(feature))`
/// when it uses a feature this verifier does not implement.
fn read_reference(
    document: &XmlDocument,
    reference: ElementRef<'_>,
    signed_properties: Option<ElementRef<'_>>,
    countersigned: Option<ElementRef<'_>>,
) -> Result<Result<Reference, XadesUnsupported>, XadesReadError> {
    let Some(digest) = DigestValue::read(reference, "Reference without a readable DigestValue")?
    else {
        return Ok(Err(XadesUnsupported::DigestAlgorithm));
    };
    let uri = reference.attribute(ATTRIBUTE_URI).unwrap_or_default();
    let claims_properties = reference.attribute(ATTRIBUTE_TYPE) == Some(TYPE_SIGNED_PROPERTIES);
    let claims_countersigned =
        reference.attribute(ATTRIBUTE_TYPE) == Some(TYPE_COUNTERSIGNED_SIGNATURE);

    // At most one transform, and that one a canonicalisation: anything
    // else chains octet streams this verifier does not model.
    let transforms: Vec<ElementRef<'_>> = reference
        .child(NAMESPACE_DSIG, ELEMENT_TRANSFORMS)
        .into_iter()
        .flat_map(ElementRef::children)
        .collect();
    let canonicalization = match transforms.as_slice() {
        [] => None,
        [transform] if transform.is(NAMESPACE_DSIG, ELEMENT_TRANSFORM) => {
            match canonicalization_method(*transform) {
                Some(method) => Some(method),
                None => return Ok(Err(XadesUnsupported::TransformChain)),
            }
        }
        _ => return Ok(Err(XadesUnsupported::TransformChain)),
    };

    let target = if let Some(id) = uri.strip_prefix(FRAGMENT_MARK) {
        // A bare-name reference `#id` yields the element's subtree with
        // every comment node deleted (XML Signature 1.1 sec.4.4.3.3),
        // so a `WithComments` transform after it has no comment to
        // keep; only `#xpointer(id('id'))` retains them, and that form
        // does not resolve here. Without a transform the node set is
        // serialised by Canonical XML 1.0 (sec.4.4.3.2). The reader
        // refuses a repeated `Id`, so at most one element matches.
        match document
            .elements()
            .find(|element| element.attribute(ATTRIBUTE_ID) == Some(id))
        {
            Some(element) => {
                let algorithm =
                    canonicalization.map_or(Algorithm::Canonical10, |method| method.algorithm);
                let octets = element.canonicalize(&Canonicalization {
                    algorithm,
                    comments: Comments::Omitted,
                });
                // A typed reference counts only when it names what its
                // type claims: this signature's own properties, or the
                // value of the signature it is embedded in.
                match (claims_properties, claims_countersigned) {
                    (true, _) if signed_properties == Some(element) => {
                        Target::SignedProperties(octets)
                    }
                    (_, true) if countersigned == Some(element) => Target::Countersigned(octets),
                    (false, false) => Target::SameDocument(octets),
                    _ => Target::Unresolvable,
                }
            }
            None => Target::Unresolvable,
        }
    } else if canonicalization.is_some() {
        return Ok(Err(XadesUnsupported::TransformChain));
    } else if uri.is_empty() || claims_properties || claims_countersigned {
        // `URI=""` names the whole document, which needs the prolog and
        // epilog rules of a document node set; it is not computed.
        Target::Unresolvable
    } else {
        Target::DataFile(uri.to_owned())
    };
    Ok(Ok(Reference { target, digest }))
}

/// An `xsd:dateTime` (XML Schema Part 2 sec.3.2.7) with a time zone,
/// as UTC: `YYYY-MM-DDThh:mm:ss`, optional fractional seconds, then
/// `Z` or an offset `+hh:mm` / `-hh:mm`. Fractional seconds, one or
/// more digits, are dropped. A value without a time zone names no instant, an offset
/// beyond `14:00` or with minutes of sixty or more is malformed, and an
/// instant before 1970 is not representable; each yields `None`.
/// The instant the one `SigningTime` of `properties` names; `None`
/// without one, with more than one (`ETSI EN 319 132-1` clause 5.2.1
/// allows at most one), or with one that does not read.
fn single_signing_time(properties: ElementRef<'_>) -> Option<DateTime> {
    let mut times = properties.children_named(NAMESPACE_XADES, ELEMENT_SIGNING_TIME);
    let only = times.next()?;
    if times.next().is_some() {
        return None;
    }
    xml_date_time(&only.text())
}

pub(crate) fn xml_date_time(text: &str) -> Option<DateTime> {
    /// Separator of date and time.
    const DATE_TIME_SEPARATOR: char = 'T';
    /// Separator of the date fields.
    const DATE_SEPARATOR: char = '-';
    /// Separator of the clock fields and of the offset's.
    const CLOCK_SEPARATOR: char = ':';
    /// Start of fractional seconds.
    const FRACTION_SEPARATOR: char = '.';
    /// The UTC time zone designator.
    const UTC_DESIGNATOR: char = 'Z';
    /// Sign of an offset east of UTC.
    const EAST: char = '+';
    /// Sign of an offset west of UTC.
    const WEST: char = '-';
    /// Seconds in a minute.
    const SECONDS_PER_MINUTE: u64 = 60;
    /// Minutes in an hour.
    const MINUTES_PER_HOUR: u64 = 60;
    /// The largest offset's hours (XML Schema Part 2 sec.3.2.7.3:
    /// `14:00`).
    const MAX_OFFSET_HOURS: u64 = 14;
    /// The largest offset, in minutes.
    const MAX_OFFSET_MINUTES: u64 = MAX_OFFSET_HOURS * MINUTES_PER_HOUR;

    /// One or more ASCII digits.
    fn digits(text: &str) -> bool {
        !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
    }

    /// One field of ASCII digits.
    fn field<T: core::str::FromStr>(text: &str) -> Option<T> {
        digits(text).then(|| text.parse().ok()).flatten()
    }

    /// Exactly three digit fields separated by `separator`.
    fn three<T: core::str::FromStr>(text: &str, separator: char) -> Option<(T, T, T)> {
        let mut fields = text.split(separator);
        let first = field(fields.next()?)?;
        let second = field(fields.next()?)?;
        let third = field(fields.next()?)?;
        fields.next().is_none().then_some((first, second, third))
    }

    let text = text.trim();
    let (date, time) = text.split_once(DATE_TIME_SEPARATOR)?;
    let (year, month, day): (u16, u16, u16) = three(date, DATE_SEPARATOR)?;
    let (month, day) = (u8::try_from(month).ok()?, u8::try_from(day).ok()?);
    let (clock, east_of_utc, offset) = if let Some(clock) = time.strip_suffix(UTC_DESIGNATOR) {
        (clock, true, None)
    } else {
        let at = time.rfind([EAST, WEST])?;
        let (clock, zone) = time.split_at(at);
        let mut zone_chars = zone.chars();
        let east = zone_chars.next() == Some(EAST);
        let (hours, minutes) = zone_chars.as_str().split_once(CLOCK_SEPARATOR)?;
        let hours: u64 = field(hours)?;
        let minutes: u64 = field(minutes)?;
        if minutes >= MINUTES_PER_HOUR {
            return None;
        }
        let offset_minutes = hours.checked_mul(MINUTES_PER_HOUR)?.checked_add(minutes)?;
        if offset_minutes > MAX_OFFSET_MINUTES {
            return None;
        }
        let seconds = offset_minutes.checked_mul(SECONDS_PER_MINUTE)?;
        (clock, east, Some(core::time::Duration::from_secs(seconds)))
    };
    let whole = match clock.split_once(FRACTION_SEPARATOR) {
        None => clock,
        Some((whole, fraction)) if digits(fraction) => whole,
        Some(_) => return None,
    };
    let (hour, minute, second): (u8, u8, u8) = three(whole, CLOCK_SEPARATOR)?;
    let local = DateTime::new(year, month, day, hour, minute, second).ok()?;
    let Some(offset) = offset else {
        return Some(local);
    };
    let local = local.unix_duration();
    let utc = if east_of_utc {
        local.checked_sub(offset)?
    } else {
        local.checked_add(offset)?
    };
    DateTime::from_unix_duration(utc).ok()
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_xml_date_time_reads_as_utc() {
        /// Noon UTC.
        const UTC: &str = "2026-06-15T12:00:00Z";
        /// The same instant two hours east of UTC, with a fraction.
        const EAST: &str = "2026-06-15T14:00:00.250+02:00";
        /// The same instant three hours west of UTC.
        const WEST: &str = "2026-06-15T09:00:00-03:00";
        /// No time zone: no instant.
        const FLOATING: &str = "2026-06-15T12:00:00";
        let noon = refineid_cms::x509::DateTime::new(2026, 6, 15, 12, 0, 0).expect("noon");
        assert_eq!(super::xml_date_time(UTC), Some(noon));
        assert_eq!(super::xml_date_time(EAST), Some(noon));
        assert_eq!(super::xml_date_time(WEST), Some(noon));
        assert_eq!(super::xml_date_time(FLOATING), None);
    }

    #[test]
    fn an_unrepresentable_or_malformed_xml_date_time_is_none() {
        /// A second before the epoch.
        const BEFORE_EPOCH: &str = "1969-12-31T23:59:59Z";
        /// Half an hour after the epoch, written an hour east of UTC:
        /// half an hour before the epoch.
        const EAST_OF_EPOCH: &str = "1970-01-01T00:30:00+01:00";
        /// An offset with sixty minutes.
        const SIXTY_MINUTES: &str = "2026-06-15T12:00:00+01:60";
        /// An offset beyond fourteen hours.
        const FIFTEEN_HOURS: &str = "2026-06-15T12:00:00+15:00";
        /// A month that does not fit its field.
        const WIDE_MONTH: &str = "2026-300-15T12:00:00Z";
        /// Fractions that are not one or more digits.
        const LETTER_FRACTION: &str = "2026-06-15T12:00:00.abcZ";
        const EMPTY_FRACTION: &str = "2026-06-15T12:00:00.Z";
        const TWO_FRACTIONS: &str = "2026-06-15T12:00:00.1.2Z";
        /// An offset hidden in the fraction ahead of a `Z`.
        const OFFSET_IN_FRACTION: &str = "2026-06-15T14:00:00.000+02:00Z";
        /// A signed field.
        const SIGNED_YEAR: &str = "+2026-06-15T12:00:00Z";
        for text in [
            BEFORE_EPOCH,
            EAST_OF_EPOCH,
            SIXTY_MINUTES,
            FIFTEEN_HOURS,
            WIDE_MONTH,
            LETTER_FRACTION,
            EMPTY_FRACTION,
            TWO_FRACTIONS,
            OFFSET_IN_FRACTION,
            SIGNED_YEAR,
        ] {
            assert_eq!(super::xml_date_time(text), None, "{text}");
        }
    }

    #[test]
    fn more_than_one_signing_time_claims_none() {
        let properties = |times: &[&str]| {
            let inner: String = times
                .iter()
                .map(|time| format!("<x:SigningTime>{time}</x:SigningTime>"))
                .collect();
            format!(
                "<x:SignedSignatureProperties xmlns:x=\"{NAMESPACE_XADES}\">{inner}</x:SignedSignatureProperties>"
            )
        };
        let read = |times: &[&str]| {
            let document = XmlDocument::parse(properties(times).into_bytes()).expect("parses");
            super::single_signing_time(document.root())
        };
        /// Noon UTC, and an hour later.
        const NOON: &str = "2026-06-15T12:00:00Z";
        const ONE: &str = "2026-06-15T13:00:00Z";
        let noon = refineid_cms::x509::DateTime::new(2026, 6, 15, 12, 0, 0).expect("noon");
        assert_eq!(read(&[NOON]), Some(noon));
        assert_eq!(read(&[NOON, ONE]), None);
        assert_eq!(read(&[NOON, NOON]), None);
        assert_eq!(read(&[]), None);
    }

    use super::{
        CANONICALIZATION_EXCLUSIVE, CANONICALIZATION_EXCLUSIVE_COMMENTS, NAMESPACE_DSIG,
        NAMESPACE_XADES, NAMESPACE_XADES_141, XadesJudgement, XadesReadError, XadesSignature,
        XadesUnsupported, XadesVerdict, signatures,
    };
    use crate::asic::{DataObject, NAMESPACE_ASIC, xades_container};
    use crate::base64;
    use crate::cades::{DigestAlgorithm, SignatureAlgorithm, SignerParameters, SigningTime};
    use crate::validation::ValidationMaterial;
    use crate::verification::asic::AsicContainer;
    use crate::verification::exactly;
    use crate::verification::xml::{Canonicalization, Comments, XmlDocument, XmlError};
    use crate::xades::{SIGNATURE_METHOD_RSA_SHA256, SignaturePlan, plan};
    use refineid_cms::testkit::{self as kit, TestCurve, TestKey};
    use refineid_cms::x509::OwnedCert;

    /// A certificate to name as the signer. Only its bytes matter here:
    /// they are parsed and digested, and nothing is signed with it.
    const CERTIFICATE_DER: &[u8] =
        include_bytes!("../../test-vectors/fineid-intermediate-01-citizen-g4e.der");

    /// Stands in for the signature value; it verifies under no key.
    const UNSIGNED_VALUE: &[u8] = b"not a signature value";

    /// A synthetic claimed signing time.
    const SIGNING_TIME: SigningTime = SigningTime {
        year: 2001,
        month: 2,
        day: 3,
        hour: 4,
        minute: 5,
        second: 6,
    };

    /// The first synthetic timestamp token.
    const FIRST_TOKEN: &[u8] = b"first timestamp token";

    /// The second synthetic timestamp token.
    const SECOND_TOKEN: &[u8] = b"second timestamp token";

    /// Canonical XML 2.0 (W3C xml-c14n2 sec.1), a canonicalisation this
    /// reader does not compute.
    const CANONICALIZATION_20: &str = "http://www.w3.org/2010/xml-c14n2";

    /// The enveloped-signature transform (XML Signature 1.1
    /// sec.6.6.4), which this reader does not model.
    const TRANSFORM_ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

    /// Where the wrapped-value fixture breaks its base64 line.
    const WRAP_COLUMN: usize = 8;

    /// RSA with SHA-1 (RFC 3075), which this reader does not accept.
    const SIGNATURE_METHOD_RSA_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";

    /// The SHA-1 digest identifier, which this reader does not accept.
    const DIGEST_METHOD_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#sha1";

    fn objects() -> Vec<DataObject> {
        vec![
            DataObject {
                name: "dossier.pdf".to_owned(),
                mime_type: "application/pdf".to_owned(),
                content: b"a declaration of a means of cryptology".to_vec(),
            },
            DataObject {
                name: "annex one.txt".to_owned(),
                mime_type: "text/plain".to_owned(),
                content: b"annex, completed".to_vec(),
            },
        ]
    }

    /// The writer's plan over [`objects`], naming [`CERTIFICATE_DER`].
    fn signature_plan() -> SignaturePlan {
        let certificate = crate::test_support::parse_certificate_for_test(CERTIFICATE_DER);
        let parameters = SignerParameters {
            certificate: &certificate,
            digest_algorithm: DigestAlgorithm::Sha256,
            signature_algorithm: SignatureAlgorithm::RsaPkcs1Sha256,
            signing_time: Some(SIGNING_TIME),
        };
        plan(&objects(), &parameters).expect("plan")
    }

    /// The writer's signature file, carrying `timestamps` and
    /// `material`.
    fn document_with(timestamps: &[Vec<u8>], material: &ValidationMaterial) -> String {
        String::from_utf8(signature_plan().finish(UNSIGNED_VALUE, timestamps, material))
            .expect("utf-8")
    }

    /// The writer's signature file with no unsigned properties.
    fn document() -> String {
        document_with(&[], &ValidationMaterial::default())
    }

    /// `signature_xml` in a container holding `objects`.
    fn container(objects: &[DataObject], signature_xml: &str) -> AsicContainer {
        let archive = xades_container(objects, signature_xml.as_bytes()).expect("fits");
        AsicContainer::parse(&archive).expect("container reads")
    }

    /// The one signature of `signature_xml`, and its container.
    fn read(objects: &[DataObject], signature_xml: &str) -> (AsicContainer, XadesSignature) {
        let container = container(objects, signature_xml);
        let mut read = signatures(&container).expect("signature file reads");
        let signature = read
            .pop()
            .expect("one signature")
            .expect("the signature reads");
        assert!(read.is_empty(), "exactly one signature");
        (container, signature)
    }

    /// The judgement on `signature_xml` over `objects`.
    fn judged(objects: &[DataObject], signature_xml: &str) -> XadesJudgement {
        let (container, signature) = read(objects, signature_xml);
        supported(signature.verify(&container))
    }

    /// The judgement a supported signature's verdict carries.
    fn supported(verdict: XadesVerdict) -> XadesJudgement {
        match verdict {
            XadesVerdict::Judged(judgement) => Some(judgement),
            XadesVerdict::Unsupported(_) => None,
        }
        .expect("the signature is supported")
    }

    /// The element of `document` from `open` through `close`.
    fn element<'a>(document: &'a str, open: &str, close: &str) -> &'a str {
        let start = document.find(open).expect("element");
        let end = document.find(close).expect("end tag") + close.len();
        &document[start..end]
    }

    /// The base64 SHA-256 of `octets`, as the writer spells a digest.
    fn digest(octets: &[u8]) -> String {
        base64::encode(&DigestAlgorithm::Sha256.digest(octets))
    }

    /// Rewrite `document`'s `SignedProperties` with `properties` and its
    /// `SignedInfo` with `signed_info`, recomputing the properties
    /// digest over the canonical form of the edited properties, so only
    /// the edits differ from a document the writer produced. Nothing is
    /// re-signed.
    fn redigest(
        document: &str,
        properties: impl Fn(&str) -> String,
        signed_info: impl Fn(&str) -> String,
    ) -> String {
        let old_properties = element(
            document,
            "<xades:SignedProperties",
            "</xades:SignedProperties>",
        );
        let old_signed_info = element(document, "<ds:SignedInfo", "</ds:SignedInfo>");
        let new_properties = properties(old_properties);
        let canonical_properties = XmlDocument::parse(new_properties.clone().into_bytes())
            .expect("properties parse")
            .root()
            .canonicalize(&Canonicalization::exclusive(Comments::Omitted));
        let new_signed_info = signed_info(&old_signed_info.replace(
            &digest(old_properties.as_bytes()),
            &digest(&canonical_properties),
        ));
        document
            .replace(old_properties, &new_properties)
            .replace(old_signed_info, &new_signed_info)
    }

    #[test]
    fn the_writers_signature_reads_and_its_references_resolve() {
        let (container, signature) = read(&objects(), &document());
        assert_eq!(signature.unsupported(), None);
        assert_eq!(
            signature.signer_certificate().map(OwnedCert::as_der),
            Some(CERTIFICATE_DER)
        );
        assert_eq!(signature.embedded_certificates(), [CERTIFICATE_DER]);
        assert!(signature.embedded_material().is_empty());
        assert!(signature.signature_timestamps().is_empty());
        let judgement = supported(signature.verify(&container));
        assert!(judgement.document_intact());
        assert!(
            !judgement.signature_valid(),
            "the placeholder value verifies under no key"
        );
        assert_eq!(judgement.signature_timestamps_present(), 0);
        assert!(signature.archive_timestamps(&container).is_empty());
    }

    #[test]
    fn a_modified_data_file_breaks_the_document() {
        let mut changed = objects();
        changed[0].content = b"a different declaration".to_vec();
        assert!(!judged(&changed, &document()).document_intact());
    }

    #[test]
    fn an_unreferenced_data_file_breaks_the_document() {
        let mut extended = objects();
        extended.push(DataObject {
            name: "smuggled.txt".to_owned(),
            mime_type: "text/plain".to_owned(),
            content: b"not signed".to_vec(),
        });
        assert!(!judged(&extended, &document()).document_intact());
    }

    #[test]
    fn removed_signed_properties_break_the_document() {
        let document = document();
        let properties = element(
            &document,
            "<xades:SignedProperties",
            "</xades:SignedProperties>",
        );
        let stripped = document.replace(properties, "");
        assert!(!judged(&objects(), &stripped).document_intact());
    }

    #[test]
    fn a_signed_properties_reference_to_another_element_is_not_intact() {
        let document = document();
        let value = element(&document, "<ds:SignatureValue", "</ds:SignatureValue>");
        let canonical_value = XmlDocument::parse(value.as_bytes().to_vec())
            .expect("parses")
            .root()
            .canonicalize(&Canonicalization::exclusive(Comments::Omitted));
        let properties = element(
            &document,
            "<xades:SignedProperties",
            "</xades:SignedProperties>",
        );
        let pointed = document
            .replace("URI=\"#SIG-1-SIGNEDPROPS\"", "URI=\"#SIG-1-SIGVAL\"")
            .replace(&digest(properties.as_bytes()), &digest(&canonical_value));
        assert!(!judged(&objects(), &pointed).document_intact());
    }

    /// A bare-name reference drops comments before its transforms run
    /// (XML Signature 1.1 sec.4.4.3.3), so a `WithComments` transform
    /// over a `SignedProperties` holding a comment digests the
    /// comment-free form, and the document is intact.
    #[test]
    fn a_with_comments_transform_on_a_bare_name_reference_digests_without_comments() {
        let open = "<xades:SignedSignatureProperties>";
        let with_comment = redigest(
            &document(),
            |properties| properties.replacen(open, &format!("{open}<!-- a note -->"), 1),
            |signed_info| {
                signed_info.replace(
                    &format!("<ds:Transform Algorithm=\"{CANONICALIZATION_EXCLUSIVE}\">"),
                    &format!("<ds:Transform Algorithm=\"{CANONICALIZATION_EXCLUSIVE_COMMENTS}\">"),
                )
            },
        );
        assert!(with_comment.contains("<!-- a note -->"));
        assert!(with_comment.contains(CANONICALIZATION_EXCLUSIVE_COMMENTS));

        // The comment would change the digest if it were kept.
        let parsed = XmlDocument::parse(with_comment.clone().into_bytes()).expect("parses");
        let properties = parsed
            .elements()
            .find(|element| element.is(NAMESPACE_XADES, "SignedProperties"))
            .expect("properties");
        assert!(
            properties.canonicalize(&Canonicalization::exclusive(Comments::Retained))
                != properties.canonicalize(&Canonicalization::exclusive(Comments::Omitted))
        );
        assert!(judged(&objects(), &with_comment).document_intact());
    }

    #[test]
    fn a_transform_chain_the_reader_does_not_model_is_unsupported() {
        let transform = format!("<ds:Transform Algorithm=\"{CANONICALIZATION_EXCLUSIVE}\">");
        let enveloped = document().replace(
            &transform,
            &format!("<ds:Transform Algorithm=\"{TRANSFORM_ENVELOPED}\">"),
        );
        let doubled = document().replace(
            &format!("{transform}</ds:Transform>"),
            &format!("{transform}</ds:Transform>{transform}</ds:Transform>"),
        );
        assert!(doubled != document());
        for chained in [enveloped, doubled] {
            let (container, signature) = read(&objects(), &chained);
            assert_eq!(
                signature.verify(&container),
                XadesVerdict::Unsupported(XadesUnsupported::TransformChain)
            );
        }
    }

    #[test]
    fn an_algorithm_the_reader_does_not_accept_is_unsupported() {
        let document = document();
        let signed_info = element(&document, "<ds:SignedInfo", "</ds:SignedInfo>");
        let sha1 = document.replacen(
            signed_info,
            &signed_info.replacen(crate::xades::DIGEST_METHOD_SHA256, DIGEST_METHOD_SHA1, 1),
            1,
        );
        let (container, signature) = read(&objects(), &sha1);
        assert_eq!(
            signature.verify(&container),
            XadesVerdict::Unsupported(XadesUnsupported::DigestAlgorithm)
        );
        let rsa_sha1 = document.replacen(
            crate::xades::SIGNATURE_METHOD_RSA_SHA256,
            SIGNATURE_METHOD_RSA_SHA1,
            1,
        );
        assert!(rsa_sha1 != document);
        let (container, signature) = read(&objects(), &rsa_sha1);
        assert_eq!(
            signature.verify(&container),
            XadesVerdict::Unsupported(XadesUnsupported::SignatureAlgorithm)
        );
    }

    /// The writer's `SignedInfo`, respelled as another producer might:
    /// declarations on an ancestor, an unused declaration, attributes
    /// reordered and single-quoted, self-closed elements, whitespace
    /// inside tags. Canonicalisation lands on the writer's bytes, and
    /// the references still resolve.
    #[test]
    fn a_respelled_signed_info_canonicalises_to_the_writers_bytes() {
        let plan = signature_plan();
        let canonical = core::str::from_utf8(plan.signed_info()).expect("utf-8");
        let respelled = respell(canonical);
        assert!(respelled.contains(" />"), "self-closed elements");
        assert!(
            respelled.contains("URI='dossier.pdf'"),
            "reordered attributes"
        );
        assert!(
            !respelled.contains("xmlns:ds"),
            "declaration moved to an ancestor"
        );
        let wrapper = format!(
            "<outer xmlns:ds=\"{NAMESPACE_DSIG}\" xmlns:unused=\"urn:unused\">{respelled}</outer>"
        );
        let document = XmlDocument::parse(wrapper.into_bytes()).expect("parses");
        let signed_info = document.root().children().next().expect("SignedInfo");
        assert_eq!(
            signed_info.canonicalize(&Canonicalization::exclusive(Comments::Omitted)),
            plan.signed_info()
        );

        let file = self::document().replace(canonical, &respelled);
        assert!(judged(&objects(), &file).document_intact());
    }

    /// Respell canonical `SignedInfo` text without changing its
    /// canonical form.
    fn respell(canonical: &str) -> String {
        let declaration = format!(" xmlns:ds=\"{NAMESPACE_DSIG}\"");
        let mut text = canonical.replacen(&declaration, "", 1);
        for element in [
            "CanonicalizationMethod",
            "SignatureMethod",
            "DigestMethod",
            "Transform",
        ] {
            text = text.replace(&format!("></ds:{element}>"), " />");
        }
        text = text.replace(
            "<ds:Reference Id=\"SIG-1-REF-0\" URI=\"dossier.pdf\">",
            "<ds:Reference\n  URI='dossier.pdf'\tId = 'SIG-1-REF-0' >",
        );
        text.replace("<ds:SignedInfo>", "<ds:SignedInfo >")
    }

    /// Each `SignatureTimeStamp` token comes out with the canonical
    /// `SignatureValue` it must imprint; one naming no canonicalisation
    /// imprints it under Canonical XML 1.0; an `ArchiveTimeStamp` is
    /// counted apart.
    #[test]
    fn signature_timestamps_are_collected_with_their_imprint_input() {
        let tokens = vec![FIRST_TOKEN.to_vec(), SECOND_TOKEN.to_vec()];
        let document = document_with(&tokens, &ValidationMaterial::default());
        let unnamed = format!(
            "<xades:SignatureTimeStamp><xades:EncapsulatedTimeStamp>{}\
             </xades:EncapsulatedTimeStamp></xades:SignatureTimeStamp>\n",
            base64::encode(b"unnamed canonicalisation")
        );
        let archive = format!(
            "<xades141:ArchiveTimeStamp xmlns:xades141=\"{NAMESPACE_XADES_141}\">\
             <ds:CanonicalizationMethod Algorithm=\"{CANONICALIZATION_EXCLUSIVE}\"/>\
             <xades:EncapsulatedTimeStamp>{}</xades:EncapsulatedTimeStamp>\
             </xades141:ArchiveTimeStamp>\n</xades:UnsignedSignatureProperties>",
            base64::encode(FIRST_TOKEN)
        );
        let extended = document.replace(
            "</xades:UnsignedSignatureProperties>",
            &format!("{unnamed}{archive}"),
        );

        let (container, signature) = read(&objects(), &extended);
        let expected = SignaturePlan::signature_value_element(UNSIGNED_VALUE);
        let collected = signature.signature_timestamps();
        let [first, second, unnamed] = exactly(collected, "three signature timestamps");
        assert_eq!(first.token(), FIRST_TOKEN);
        assert_eq!(second.token(), SECOND_TOKEN);
        assert_eq!(first.imprint_input(), Some(expected.as_bytes()));
        assert_eq!(second.imprint_input(), Some(expected.as_bytes()));
        // No CanonicalizationMethod: Canonical XML 1.0, which renders
        // the namespaces in scope at the element.
        let inclusive = expected.replacen(
            "<ds:SignatureValue ",
            &format!("<ds:SignatureValue xmlns:asic=\"{NAMESPACE_ASIC}\" "),
            1,
        );
        assert_eq!(unnamed.imprint_input(), Some(inclusive.as_bytes()));
        let judgement = supported(signature.verify(&container));
        assert!(judgement.document_intact());
        assert_eq!(judgement.signature_timestamps_present(), collected.len());
        let [archive] = exactly(
            &signature.archive_timestamps(&container),
            "one archive timestamp",
        )
        .clone();
        assert_eq!(archive.token(), FIRST_TOKEN);
        assert!(matches!(
            archive.imprint_input(),
            super::ArchiveInput::Computed(_)
        ));
    }

    #[test]
    fn validation_material_is_read_from_the_unsigned_properties() {
        let material = ValidationMaterial {
            certificates: vec![b"issuer certificate".to_vec()],
            ocsp_responses: vec![b"ocsp response".to_vec()],
            crls: vec![b"crl".to_vec()],
        };
        let (_container, signature) = read(&objects(), &document_with(&[], &material));
        assert_eq!(signature.embedded_material(), &material);
        assert_eq!(
            signature.embedded_certificates(),
            [CERTIFICATE_DER, b"issuer certificate".as_slice()]
        );
    }

    #[test]
    fn another_signed_info_canonicalisation_is_unsupported() {
        let method =
            format!("<ds:CanonicalizationMethod Algorithm=\"{CANONICALIZATION_EXCLUSIVE}\">");
        let unknown = document().replacen(
            &method,
            &format!("<ds:CanonicalizationMethod Algorithm=\"{CANONICALIZATION_20}\">"),
            1,
        );
        let (container, signature) = read(&objects(), &unknown);
        assert_eq!(
            signature.verify(&container),
            XadesVerdict::Unsupported(XadesUnsupported::SignedInfoCanonicalization)
        );

        let prefix_list = document().replacen(
            &format!("{method}</ds:CanonicalizationMethod>"),
            &format!(
                "{method}<ec:InclusiveNamespaces xmlns:ec=\"{CANONICALIZATION_EXCLUSIVE}\" \
                 PrefixList=\"ds\"/></ds:CanonicalizationMethod>"
            ),
            1,
        );
        let (container, signature) = read(&objects(), &prefix_list);
        assert!(
            matches!(signature.verify(&container), XadesVerdict::Judged(_)),
            "a prefix list is read and applied"
        );

        let other_child = document().replacen(
            &format!("{method}</ds:CanonicalizationMethod>"),
            &format!("{method}<other/></ds:CanonicalizationMethod>"),
            1,
        );
        let (container, signature) = read(&objects(), &other_child);
        assert_eq!(
            signature.verify(&container),
            XadesVerdict::Unsupported(XadesUnsupported::SignedInfoCanonicalization)
        );
    }

    #[test]
    fn a_file_without_a_signature_is_refused() {
        let container = container(&objects(), "<other/>");
        assert_eq!(
            signatures(&container).err(),
            Some(XadesReadError::NoSignature)
        );
    }

    #[test]
    fn a_repeated_id_is_refused() {
        let repeated = document().replace("Id=\"SIG-1-REF-1\"", "Id=\"SIG-1-REF-0\"");
        let container = container(&objects(), &repeated);
        assert_eq!(
            signatures(&container).err(),
            Some(XadesReadError::Xml(XmlError::Malformed("duplicate Id")))
        );
    }

    #[test]
    fn a_certificate_digest_of_the_wrong_length_is_malformed() {
        let document = document();
        let certificate_digest = digest(CERTIFICATE_DER);
        let truncated = document.replace(&certificate_digest, &base64::encode(b"short"));
        assert!(truncated.as_str() != document);
        let container = container(&objects(), &truncated);
        let read = signatures(&container).expect("the file reads");
        let [only] = exactly(&read, "one signature");
        assert_eq!(
            only.as_ref().err(),
            Some(&XadesReadError::Malformed(
                "SigningCertificate without a readable CertDigest"
            ))
        );
    }

    /// One malformed signature leaves the others in the same file
    /// readable.
    #[test]
    fn a_malformed_signature_does_not_hide_its_neighbours() {
        let document = document();
        let signature = element(&document, "<ds:Signature", "</ds:Signature>");
        let neighbour = signature
            .replace("SIG-1", "SIG-2")
            .replace(&digest(CERTIFICATE_DER), &base64::encode(b"short"));
        let file = document.replacen(signature, &format!("{signature}{neighbour}"), 1);
        let container = container(&objects(), &file);
        let read = signatures(&container).expect("the file reads");
        let [first, second] = exactly(&read, "two signatures");
        assert!(first.is_ok());
        assert!(matches!(second, Err(XadesReadError::Malformed(_))));
    }

    #[test]
    fn a_signature_value_wrapped_over_lines_decodes() {
        let encoded = base64::encode(UNSIGNED_VALUE);
        let (head, tail) = encoded.split_at(WRAP_COLUMN);
        let wrapped = document().replace(&encoded, &format!("{head}\n{tail}"));
        assert!(judged(&objects(), &wrapped).document_intact());
    }

    /// A synthetic signing time, inside every kit certificate's validity.
    const KIT_SIGNING_TIME: SigningTime = SigningTime {
        year: 2026,
        month: 6,
        day: KIT_SIGNED_DAY,
        hour: KIT_HOUR,
        minute: 0,
        second: 0,
    };

    /// The day kit certificates start.
    const KIT_FIRST_DAY: u8 = 1;
    /// The day kit signatures and timestamps are made.
    const KIT_SIGNED_DAY: u8 = 10;
    /// The day kit certificates end.
    const KIT_LAST_DAY: u8 = 28;
    /// The hour of every kit instant.
    const KIT_HOUR: u8 = 12;
    /// Serial of the kit signer.
    const KIT_SIGNER_SERIAL: u8 = 1;
    /// Serial of the kit TSA.
    const KIT_TSA_SERIAL: u8 = 2;
    /// The salt of the kit RSA-PSS signature.
    // codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test RSA-PSS salt fixture.
    const KIT_PSS_SALT: &[u8; kit::PSS_SALT_LEN] = b"synthetic RSA-PSS salt, 32 bytes";

    /// A self-issued kit certificate named `common_name` for `key`.
    fn kit_certificate(key: &TestKey, common_name: &str, extensions: Vec<Vec<u8>>) -> Vec<u8> {
        kit::certificate(
            &kit::CertificateSpec {
                serial: KIT_SIGNER_SERIAL,
                subject: common_name,
                issuer: common_name,
                not_before: kit::day(KIT_FIRST_DAY),
                not_after: kit::day(KIT_LAST_DAY),
                extensions,
            },
            key,
            key,
        )
    }

    /// The writer's signature file over [`objects`], really signed by
    /// `key` under `certificate`, with `timestamps` over its value.
    fn signed_document(
        key: &TestKey,
        certificate: &[u8],
        timestamps: impl FnOnce(&[u8]) -> Vec<Vec<u8>>,
    ) -> String {
        let owned = OwnedCert::from_der(certificate).expect("kit certificate parses");
        let view = owned.view();
        let parameters = SignerParameters {
            certificate: &view,
            digest_algorithm: DigestAlgorithm::Sha256,
            signature_algorithm: crate::testkit::cades_algorithm(key),
            signing_time: Some(KIT_SIGNING_TIME),
        };
        let plan = plan(&objects(), &parameters).expect("plan");
        let value = key.sign_raw(plan.signed_info());
        let tokens = timestamps(&value);
        String::from_utf8(plan.finish(&value, &tokens, &ValidationMaterial::default()))
            .expect("utf-8")
    }

    /// `document` with its `SignatureValue` replaced by `sign` over the
    /// canonical `SignedInfo` the document now carries.
    fn resign(document: &str, sign: impl FnOnce(&[u8]) -> Vec<u8>) -> String {
        let parsed = XmlDocument::parse(document.as_bytes().to_vec()).expect("parses");
        let signed_info = parsed
            .elements()
            .find(|element| element.is(NAMESPACE_DSIG, "SignedInfo"))
            .expect("SignedInfo")
            .canonicalize(&Canonicalization::exclusive(Comments::Omitted));
        let value = element(document, "<ds:SignatureValue", "</ds:SignatureValue>");
        let open_end = value.find('>').expect("start tag ends") + 1;
        let text = &value[open_end..value.len() - "</ds:SignatureValue>".len()];
        document.replace(text, &base64::encode(&sign(&signed_info)))
    }

    /// `document` with one octet of its signature value changed.
    fn flipped(document: &str) -> String {
        let value = element(document, "<ds:SignatureValue", "</ds:SignatureValue>");
        let open_end = value.find('>').expect("start tag ends") + 1;
        let text = &value[open_end..value.len() - "</ds:SignatureValue>".len()];
        let mut octets = base64::decode_wrapped(text).expect("base64");
        let last = octets.last_mut().expect("a signature value");
        *last = last.wrapping_add(1);
        document.replace(text, &base64::encode(&octets))
    }

    /// A P-256 kit key and its certificate.
    fn ecdsa_signer() -> (TestKey, Vec<u8>) {
        let key = TestKey::derive(TestCurve::P256, b"xades signer");
        let certificate = kit_certificate(&key, "XAdES ECDSA Signer", Vec::new());
        (key, certificate)
    }

    /// The RFC 9500 RSA key and its certificate.
    fn rsa_signer() -> (TestKey, Vec<u8>) {
        let key = TestKey::rsa_2048();
        let certificate = kit_certificate(&key, "XAdES RSA Signer", Vec::new());
        (key, certificate)
    }

    #[test]
    fn our_rsa_signature_is_intact_and_valid() {
        let (key, certificate) = rsa_signer();
        let document = signed_document(&key, &certificate, |_value| Vec::new());
        let judgement = judged(&objects(), &document);
        assert!(judgement.document_intact());
        assert!(judgement.signature_valid());
    }

    #[test]
    fn a_sha_512_reference_recomputes() {
        let (key, certificate) = ecdsa_signer();
        let owned = OwnedCert::from_der(&certificate).expect("kit certificate parses");
        let view = owned.view();
        let parameters = SignerParameters {
            certificate: &view,
            digest_algorithm: DigestAlgorithm::Sha512,
            signature_algorithm: crate::testkit::cades_algorithm(&key),
            signing_time: Some(KIT_SIGNING_TIME),
        };
        let plan = plan(&objects(), &parameters).expect("plan");
        let value = key.sign_raw(plan.signed_info());
        let document = String::from_utf8(plan.finish(&value, &[], &ValidationMaterial::default()))
            .expect("utf-8");
        assert!(document.contains(super::DIGEST_METHOD_SHA512));
        let judgement = judged(&objects(), &document);
        assert!(judgement.document_intact());
        assert!(judgement.signature_valid());

        let mut changed = objects();
        changed[0].content = b"a different declaration".to_vec();
        assert!(!judged(&changed, &document).document_intact());
    }

    #[test]
    fn our_ecdsa_signature_is_intact_and_valid() {
        let (key, certificate) = ecdsa_signer();
        let document = signed_document(&key, &certificate, |_value| Vec::new());
        let (container, signature) = read(&objects(), &document);
        assert_eq!(
            signature.signer_certificate().map(OwnedCert::as_der),
            Some(certificate.as_slice())
        );
        let judgement = supported(signature.verify(&container));
        assert!(judgement.document_intact());
        assert!(judgement.signature_valid());
    }

    #[test]
    fn a_third_party_rsa_pss_signature_verifies() {
        let (key, certificate) = rsa_signer();
        let document = signed_document(&key, &certificate, |_value| Vec::new());
        let pss = document.replacen(
            SIGNATURE_METHOD_RSA_SHA256,
            super::SIGNATURE_METHOD_RSA_PSS_SHA256,
            1,
        );
        let pss = resign(&pss, |signed_info| {
            key.sign_pss_sha256(signed_info, KIT_PSS_SALT)
                .expect("an RSA key signs PSS")
        });
        let judgement = judged(&objects(), &pss);
        assert!(judgement.document_intact());
        assert!(judgement.signature_valid());

        // A PKCS#1 value under the PSS identifier does not verify.
        let mislabelled = document.replacen(
            SIGNATURE_METHOD_RSA_SHA256,
            super::SIGNATURE_METHOD_RSA_PSS_SHA256,
            1,
        );
        let mislabelled = resign(&mislabelled, |signed_info| key.sign(signed_info));
        assert!(!judged(&objects(), &mislabelled).signature_valid());
    }

    #[test]
    fn a_flipped_signature_byte_is_not_valid() {
        let (key, certificate) = ecdsa_signer();
        let document = signed_document(&key, &certificate, |_value| Vec::new());
        let judgement = judged(&objects(), &flipped(&document));
        assert!(judgement.document_intact());
        assert!(!judgement.signature_valid());
    }

    #[test]
    fn a_binding_naming_another_certificate_is_not_valid() {
        let (key, certificate) = ecdsa_signer();
        let other = kit_certificate(&key, "Another Holder", Vec::new());
        let document = signed_document(&key, &certificate, |_value| Vec::new());
        let rebound = redigest(
            &document,
            |properties| properties.replace(&digest(&certificate), &digest(&other)),
            |signed_info| signed_info.to_owned(),
        );
        let rebound = resign(&rebound, |signed_info| key.sign_raw(signed_info));
        let (container, signature) = read(&objects(), &rebound);
        assert_eq!(
            signature.signer_certificate(),
            None,
            "a binding naming no carried certificate selects no signer"
        );
        let judgement = supported(signature.verify(&container));
        assert!(judgement.document_intact());
        assert!(!judgement.signature_valid());
    }

    #[test]
    fn a_missing_signing_certificate_is_not_valid() {
        let (key, certificate) = ecdsa_signer();
        let document = signed_document(&key, &certificate, |_value| Vec::new());
        let unbound = redigest(
            &document,
            |properties| {
                let binding = element(
                    properties,
                    "<xades:SigningCertificateV2>",
                    "</xades:SigningCertificateV2>",
                );
                properties.replace(binding, "")
            },
            |signed_info| signed_info.to_owned(),
        );
        assert!(!unbound.contains("SigningCertificate"));
        let unbound = resign(&unbound, |signed_info| key.sign_raw(signed_info));
        let judgement = judged(&objects(), &unbound);
        assert!(judgement.document_intact());
        assert!(!judgement.signature_valid());
    }

    #[test]
    fn signature_timestamps_verify_and_archive_timestamps_are_counted() {
        let (key, certificate) = ecdsa_signer();
        let tsa_key = TestKey::derive(TestCurve::P256, b"xades tsa");
        let tsa = kit::certificate(
            &kit::CertificateSpec {
                serial: KIT_TSA_SERIAL,
                subject: "XAdES Time Stamping Unit",
                issuer: "XAdES Time Stamping Unit",
                not_before: kit::day(KIT_FIRST_DAY),
                not_after: kit::day(KIT_LAST_DAY),
                extensions: kit::timestamping_extensions(),
            },
            &tsa_key,
            &tsa_key,
        );
        let document = signed_document(&key, &certificate, |value| {
            vec![crate::testkit::timestamp_token(
                &tsa,
                &tsa_key,
                DigestAlgorithm::Sha256,
                &SignaturePlan::timestamp_digest(value, DigestAlgorithm::Sha256),
                kit::day(KIT_SIGNED_DAY),
            )]
        });
        let archive = format!(
            "<xades141:ArchiveTimeStamp xmlns:xades141=\"{NAMESPACE_XADES_141}\">\
             <ds:CanonicalizationMethod Algorithm=\"{CANONICALIZATION_EXCLUSIVE}\"/>\
             <xades:EncapsulatedTimeStamp>{}</xades:EncapsulatedTimeStamp>\
             </xades141:ArchiveTimeStamp>\n</xades:UnsignedSignatureProperties>",
            base64::encode(FIRST_TOKEN)
        );
        let archived = document.replace("</xades:UnsignedSignatureProperties>", &archive);
        let (container, signature) = read(&objects(), &archived);
        let [timestamp] = exactly(signature.signature_timestamps(), "one signature timestamp");
        let input = timestamp
            .imprint_input()
            .expect("exclusive canonicalisation");
        let verified =
            crate::timestamp::verify_token(timestamp.token(), |algorithm| algorithm.digest(input))
                .expect("the signature timestamp verifies");
        assert_eq!(verified.generated_at(), kit::day(KIT_SIGNED_DAY));
        let judgement = supported(signature.verify(&container));
        assert!(judgement.signature_valid());
        assert_eq!(judgement.signature_timestamps_present(), 1);
        assert_eq!(signature.archive_timestamps(&container).len(), 1);
    }

    #[test]
    fn a_modified_data_file_leaves_the_signature_valid() {
        let (key, certificate) = ecdsa_signer();
        let document = signed_document(&key, &certificate, |_value| Vec::new());
        let mut changed = objects();
        changed[0].content = b"a different declaration".to_vec();
        let judgement = judged(&changed, &document);
        assert!(!judgement.document_intact());
        assert!(judgement.signature_valid());
    }

    #[test]
    fn a_respelled_signed_info_still_verifies() {
        let (key, certificate) = ecdsa_signer();
        let document = signed_document(&key, &certificate, |_value| Vec::new());
        let canonical = element(&document, "<ds:SignedInfo", "</ds:SignedInfo>").to_owned();
        let respelled = document.replace(&canonical, &respell(&canonical));
        assert!(respelled != document);
        let judgement = judged(&objects(), &respelled);
        assert!(judgement.document_intact());
        assert!(judgement.signature_valid());
    }

    #[test]
    fn a_with_comments_reference_resigned_verifies() {
        let (key, certificate) = ecdsa_signer();
        let document = signed_document(&key, &certificate, |_value| Vec::new());
        let open = "<xades:SignedSignatureProperties>";
        let with_comment = redigest(
            &document,
            |properties| properties.replacen(open, &format!("{open}<!-- a note -->"), 1),
            |signed_info| {
                signed_info.replace(
                    &format!("<ds:Transform Algorithm=\"{CANONICALIZATION_EXCLUSIVE}\">"),
                    &format!("<ds:Transform Algorithm=\"{CANONICALIZATION_EXCLUSIVE_COMMENTS}\">"),
                )
            },
        );
        assert!(!judged(&objects(), &with_comment).signature_valid());
        let resigned = resign(&with_comment, |signed_info| key.sign_raw(signed_info));
        let judgement = judged(&objects(), &resigned);
        assert!(judgement.document_intact());
        assert!(judgement.signature_valid());
    }

    /// A `SignatureTimeStamp` naming inclusive Canonical XML 1.0 or 1.1,
    /// with or without comments, imprints the `ds:SignatureValue` with
    /// every namespace in scope rendered, and its comments only when
    /// the method keeps them.
    #[test]
    fn signature_timestamps_under_inclusive_canonicalisation_imprint_their_form() {
        let tokens = vec![FIRST_TOKEN.to_vec()];
        let base = document_with(&tokens, &ValidationMaterial::default());
        let element = SignaturePlan::signature_value_element(UNSIGNED_VALUE);
        let commented =
            element.replacen("</ds:SignatureValue>", "<!--note--></ds:SignatureValue>", 1);
        let with_comment = base.replacen(&element, &commented, 1);
        assert!(with_comment != base);
        let in_scope = format!("<ds:SignatureValue xmlns:asic=\"{NAMESPACE_ASIC}\" ");
        let omitted = element.replacen("<ds:SignatureValue ", &in_scope, 1);
        let retained = commented.replacen("<ds:SignatureValue ", &in_scope, 1);
        for (uri, expected) in [
            (super::CANONICALIZATION_INCLUSIVE_10, &omitted),
            (super::CANONICALIZATION_INCLUSIVE_10_COMMENTS, &retained),
            (super::CANONICALIZATION_INCLUSIVE_11, &omitted),
            (super::CANONICALIZATION_INCLUSIVE_11_COMMENTS, &retained),
        ] {
            let renamed = with_comment.replacen(
                &format!(
                    "<ds:CanonicalizationMethod xmlns:ds=\"{NAMESPACE_DSIG}\" Algorithm=\"{CANONICALIZATION_EXCLUSIVE}\"></ds:CanonicalizationMethod>\n<xades:EncapsulatedTimeStamp>"
                ),
                &format!(
                    "<ds:CanonicalizationMethod xmlns:ds=\"{NAMESPACE_DSIG}\" Algorithm=\"{uri}\"></ds:CanonicalizationMethod>\n<xades:EncapsulatedTimeStamp>"
                ),
                1,
            );
            assert!(renamed != with_comment, "{uri}");
            let (_container, signature) = read(&objects(), &renamed);
            let [timestamp] = exactly(signature.signature_timestamps(), "one timestamp");
            assert_eq!(
                timestamp.imprint_input(),
                Some(expected.as_bytes()),
                "{uri}"
            );
        }
    }
}
