// Copyright 2026 Petri Koistinen
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied. See the License for the specific language governing
// permissions and limitations under the License.

//! OCSP request/response codec for revocation checking (RFC 6960).
//!
//! This module owns ASN.1-level codec only:
//!
//! - [`build_request`] produces the DER bytes of an `OCSPRequest`
//!   ready to POST to the responder URL (`Content-Type:
//!   application/ocsp-request`). Needs the issuer's SHA-1 `Name`
//!   hash and `SPKI` hash and the cert's serial -- the hashes are
//!   the caller's responsibility (they live one layer up where
//!   `sha1` is wired in) so this module stays additive-dep-free.
//! - `parse_response` decodes an `OCSPResponse` body into a
//!   structured [`OcspResponse`] with the produced-at timestamp,
//!   producing responder ID hint, and the list of per-cert
//!   statuses.
//!
//! The request side also owns the nonce: [`OcspNonce`] draws the
//! RFC 8954 randomness and [`build_request_with_nonce`] encodes the
//! extension. [`VerifiedOcspResponse::verify`] authenticates and
//! authorizes the responder (RFC 6960 sec.4.2.2.2) before any status
//! can be read. Out of scope: the HTTP transport.

use crate::ber::tlv;
use crate::identity::CertSerial;
use crate::x509_ext::CertificateExt as _;
use refineid_cms::oid::{Oid, known};
use refineid_cms::x509::{
    Certificate, DateTime, Name, PathExtensionError, SignatureOctets, X509Error,
    path_extension_profile,
};
use spki::der::asn1::{AnyRef, ObjectIdentifier};
use spki::der::{Decode as _, Reader as _, SliceReader, Tag, Tagged as _};

/// `id-sha1` OID (`1.3.14.3.2.26`), the default and
/// MUST-support `CertID.hashAlgorithm` per RFC 6960 §4.3.
/// SHA-1 here is a binding identifier over the issuer Name and
/// key, not a security primitive -- a collision would not let
/// an attacker forge responses (the responder also signs over
/// `tbsResponseData`).
const OID_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");

/// What [`OcspHelpers::parse_response_data`] takes out of a
/// `ResponseData`: who signed, when the responder spoke, what it said
/// about each certificate, and the nonce it echoed back if it echoed
/// one.
type ResponseDataParts<'a> = (
    ResponderId<'a>,
    DateTime,
    Vec<SingleResponse>,
    Option<ResponseNonce>,
);

/// Octets of a SHA-1 digest (FIPS 180-4 sec.1), the width of every
/// `CertID` hash and of `ResponderID.byKey` (RFC 6960 sec.4.1.1,
/// sec.4.2.1).
const SHA1_LEN: usize = crate::digest::SHA1_LEN;

/// `id-pkix-ocsp-nonce` (RFC 8954 sec.2.1).
pub(crate) const OID_OCSP_NONCE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.2");

/// DER tags this module writes, and dispatches on when reading.
/// Reading a tag is a byte comparison rather than a `der::Tag`
/// match: the byte is what is on the wire, and it does not move when
/// the `der` crate reorganises its tag types.
const TAG_INTEGER: u8 = 0x02;

/// Universal BOOLEAN (`0x01`).
const TAG_BOOLEAN: u8 = 0x01;

/// DER BOOLEAN TRUE (X.690 sec.11.1).
const DER_TRUE: u8 = 0xFF;
/// `OCTET STRING`.
const TAG_OCTET_STRING: u8 = 0x04;
/// `NULL`, always zero-length.
const TAG_NULL: u8 = 0x05;
/// `OBJECT IDENTIFIER`.
const TAG_OID: u8 = 0x06;
/// `GeneralizedTime`, written only by the test fixtures.
#[cfg(test)]
const TAG_GENERALIZED_TIME: u8 = 0x18;
/// `SEQUENCE`, constructed.
const TAG_SEQUENCE: u8 = 0x30;
/// `[0]` primitive -- `certStatus` `good`, an IMPLICIT NULL.
const TAG_CONTEXT_0_PRIMITIVE: u8 = 0x80;
/// `[0]` constructed -- `responseBytes`, `nextUpdate`, and
/// `revocationReason` inside `RevokedInfo`.
const TAG_CONTEXT_0: u8 = 0xA0;
/// `[1]` constructed -- `certStatus` `revoked`, `responderID` byName,
/// and `responseExtensions`. Which one is meant is decided by where
/// it appears, not by the tag.
const TAG_CONTEXT_1: u8 = 0xA1;
/// `[2]` constructed -- `requestExtensions`, EXPLICIT so the inner
/// `Extensions` SEQUENCE is written whole inside it.
const TAG_CONTEXT_2: u8 = 0xA2;

// The `BasicOCSPResponse` `responseType` (`id-pkix-ocsp-basic`,
// RFC 6960 §4.2.1) is `known::BASIC_OCSP_RESPONSE`; the parser asserts
// it inside the outer `ResponseBytes` wrapper.

// ----- Request side -----

/// The `CertID.issuerNameHash` (RFC 6960 sec.4.1.1).
///
/// SHA-1 of the issuer's DER-encoded `Name`. A distinct type from
/// [`IssuerKeyHash`] so the two same-shaped digests cannot be transposed in
/// a [`build_request`] call: swapping them yields a valid-looking request
/// that silently mis-identifies the cert, and the type makes that a compile
/// error instead.
#[derive(Clone, Copy, Debug)]
pub struct IssuerNameHash([u8; 20]);

/// The `CertID.issuerKeyHash` (RFC 6960 sec.4.1.1).
///
/// SHA-1 of the issuer's `subjectPublicKey` BIT STRING value. The
/// role-distinct sibling of [`IssuerNameHash`]; see that type for why they
/// are not interchangeable.
#[derive(Clone, Copy, Debug)]
pub struct IssuerKeyHash([u8; 20]);

impl IssuerNameHash {
    /// Tag an already-computed SHA-1 digest as the issuer-name hash.
    #[must_use]
    pub const fn new(digest: [u8; 20]) -> Self {
        Self(digest)
    }

    /// The raw SHA-1 digest bytes.
    #[must_use]
    pub const fn as_bytes(self) -> [u8; 20] {
        self.0
    }

    /// Compute the issuer-name hash from its exact DER `Name` (RFC 6960
    /// sec.4.1.1).
    #[must_use]
    pub fn from_name(name: Name<'_>) -> Self {
        Self::new(crate::digest::Sha1::of(name.as_der()).into_bytes())
    }
}

impl IssuerKeyHash {
    /// Tag an already-computed SHA-1 digest as the issuer-key hash.
    #[must_use]
    pub const fn new(digest: [u8; 20]) -> Self {
        Self(digest)
    }

    /// The raw SHA-1 digest bytes.
    #[must_use]
    pub const fn as_bytes(self) -> [u8; 20] {
        self.0
    }

    /// Compute the issuer-key hash from a typed
    /// [`SubjectPublicKeyInfo`](crate::x509::SpkiDer): SHA-1 over the
    /// `subjectPublicKey` BIT STRING value (RFC 6960 sec.4.1.1). The
    /// raw key material is reached only here and never escapes as a
    /// bare `&[u8]`. Total -- a constructed `SpkiDer` already
    /// validated its envelope, so there is no failure mode.
    #[must_use]
    pub fn from_subject_public_key(spki: &crate::x509::SpkiDer<'_>) -> Self {
        use sha1::Digest as _;
        let mut digest = [0_u8; 20];
        // codeql[rust/weak-sensitive-data-hashing]: RFC 6960 s4.1.1 mandates SHA-1 over public SPKI for OCSP issuerKeyHash.
        digest.copy_from_slice(&sha1::Sha1::digest(spki.subject_public_key_bits()));
        Self::new(digest)
    }
}

/// A 128-bit OCSP request nonce (RFC 8954).
///
/// Fresh randomness the responder echoes back, so an old signed response
/// can't be replayed. Constructible only from a successful RNG draw via
/// [`OcspNonce::random`], so an all-zero or otherwise unfilled buffer can
/// never reach [`build_request_with_nonce`].
#[derive(Clone, Copy, Debug)]
pub struct OcspNonce([u8; 16]);

impl OcspNonce {
    /// Draw 16 bytes (128 bits -- RFC 8954's minimum) of OS randomness.
    ///
    /// A failed OS RNG means no cryptographic operation on this host can be
    /// trusted, so the caller must propagate the error and abort -- never
    /// drop the nonce and send a replayable request.
    ///
    /// # Errors
    /// Returns [`crate::rng::Failure`] if the OS RNG is unavailable.
    pub fn random() -> Result<Self, crate::rng::Failure> {
        Ok(Self(crate::rng::array::<16>()?))
    }

    /// The 16 nonce bytes, for matching against the responder's echoed
    /// value (RFC 8954 sec.2.1).
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// `ResponderID.byKey` (RFC 6960 sec.4.2.1): SHA-1 of the responder's
/// `subjectPublicKey` BIT STRING value, which the response names its
/// signer by.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ResponderKeyHash([u8; SHA1_LEN]);

impl ResponderKeyHash {
    /// The key hash of the responder holding `spki`.
    #[must_use]
    pub fn from_subject_public_key(spki: &crate::x509::SpkiDer<'_>) -> Self {
        Self(crate::digest::Sha1::of(spki.subject_public_key_bits()).into_bytes())
    }
}

/// The nonce a response carries in `responseExtensions` (RFC 8954
/// sec.2.1): one to thirty-two octets, as the responder wrote them.
/// What a responder echoes, not the randomness a request draws; compare
/// it with the request's [`OcspNonce`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResponseNonce(Vec<u8>);

impl ResponseNonce {
    /// Most octets RFC 8954 sec.2.1 allows a nonce.
    const MAX_LEN: usize = 32;

    /// The nonce `bytes` spell, `None` for an empty one or one longer
    /// than RFC 8954 allows.
    fn new(bytes: &[u8]) -> Option<Self> {
        (!bytes.is_empty() && bytes.len() <= Self::MAX_LEN).then(|| Self(bytes.to_vec()))
    }

    /// The nonce octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The DER bytes of an `OCSPRequest`, ready to POST.
///
/// A domain wrapper over the serialized request (`Content-Type:
/// application/ocsp-request`) so [`build_request`] returns "an OCSP
/// request", not an anonymous `Vec<u8>` a caller could pass anywhere.
#[derive(Clone, Debug)]
pub struct OcspRequest(Vec<u8>);

impl OcspRequest {
    /// The request's DER bytes, for the HTTP POST body.
    #[must_use]
    pub fn as_der(&self) -> &[u8] {
        &self.0
    }
}

/// Build the DER bytes of an `OCSPRequest` for one cert lookup,
/// using SHA-1 as the `CertID.hashAlgorithm`.
///
/// `issuer_name_sha1` is the SHA-1 hash of the **issuer's
/// DER-encoded `Name`** (the value bytes that an X.509 Name
/// SEQUENCE wraps -- equivalent to OpenSSL
/// `X509_NAME_hash_old`). `issuer_key_sha1` is the SHA-1 hash
/// of the issuer's **`subjectPublicKeyInfo.subjectPublicKey`
/// BIT STRING value** (the key bits with the leading "unused
/// bits" byte stripped, per RFC 6960 sec.4.1.1). `serial` is
/// the target cert's serial INTEGER value bytes.
///
/// Layered above this module: a thin helper that takes a
/// parsed issuer [`crate::x509::Certificate`] and a target
/// [`crate::x509::Certificate`], computes both SHA-1 hashes,
/// and calls in here. That helper lives outside lib-core to
/// keep this crate dep-light.
///
/// Infallible: the body is a fixed nesting of SEQUENCEs over a
/// fixed-size hash and a serial the parser already validated, and
/// the writer imposes no length ceiling. It returned a `Result`
/// while a typed encoder was doing the work, and the error was
/// unreachable then too.
#[inline]
#[must_use]
pub fn build_request(
    issuer_name_sha1: IssuerNameHash,
    issuer_key_sha1: IssuerKeyHash,
    serial: &CertSerial,
) -> OcspRequest {
    OcspRequest(OcspHelpers::encode_request(
        &issuer_name_sha1,
        &issuer_key_sha1,
        serial,
        None,
    ))
}

/// `build_request` plus an OCSP nonce extension (RFC 8954).
///
/// The nonce should be 16-32 bytes of fresh randomness drawn via
/// [`OcspNonce::random`] (the `crate::rng` fail-closed seam); the
/// responder echoes it back, defeating replay of an old signed
/// response.
///
/// Infallible, as [`build_request`].
#[inline]
#[must_use]
pub fn build_request_with_nonce(
    issuer_name_sha1: IssuerNameHash,
    issuer_key_sha1: IssuerKeyHash,
    serial: &CertSerial,
    nonce: &OcspNonce,
) -> OcspRequest {
    OcspRequest(OcspHelpers::encode_request(
        &issuer_name_sha1,
        &issuer_key_sha1,
        serial,
        Some(nonce),
    ))
}

/// Helpers hosted on a unit struct (typing-discipline: no
/// free fns with borrowed parameters; see
/// `doc/typing-discipline.md`).
struct OcspHelpers;

impl OcspHelpers {
    /// Encode an `OCSPRequest` for one cert lookup: SHA-1 as the
    /// `CertID.hashAlgorithm`, the optional signature omitted (RFC
    /// 6960 sec.4.1.1 -- responders accept unsigned requests).
    ///
    /// Written out rather than delegated to a typed encoder. The
    /// structure is four nested SEQUENCEs and one extension, and the
    /// serial goes out as the exact INTEGER body the certificate
    /// carried: an encoder that renormalised it would build a
    /// `CertID` the responder answers `unknown` to, which is a hard
    /// failure to diagnose from the far end.
    fn encode_request(
        issuer_name_sha1: &IssuerNameHash,
        issuer_key_sha1: &IssuerKeyHash,
        serial: &CertSerial,
        nonce: Option<&OcspNonce>,
    ) -> Vec<u8> {
        // CertID ::= SEQUENCE { hashAlgorithm AlgorithmIdentifier,
        //   issuerNameHash OCTET STRING, issuerKeyHash OCTET STRING,
        //   serialNumber CertificateSerialNumber }
        let mut algorithm = tlv(TAG_OID, OID_SHA1.as_bytes());
        // Explicit NULL parameters: a responder in the field is
        // likelier to match a CertID carrying them than one that
        // leaves the field absent.
        algorithm.extend_from_slice(&tlv(TAG_NULL, &[]));
        let mut cert_id = tlv(TAG_SEQUENCE, &algorithm);
        cert_id.extend_from_slice(&tlv(TAG_OCTET_STRING, &issuer_name_sha1.as_bytes()));
        cert_id.extend_from_slice(&tlv(TAG_OCTET_STRING, &issuer_key_sha1.as_bytes()));
        cert_id.extend_from_slice(&tlv(TAG_INTEGER, serial.as_bytes()));

        // Request ::= SEQUENCE { reqCert CertID, ... } and
        // requestList ::= SEQUENCE OF Request -- one of each here.
        let request = tlv(TAG_SEQUENCE, &tlv(TAG_SEQUENCE, &cert_id));
        let mut tbs_request = tlv(TAG_SEQUENCE, &request);

        if let Some(nonce) = nonce {
            // RFC 8954: extnValue is an OCTET STRING whose content is
            // itself the DER OCTET STRING holding the nonce.
            let mut extension = tlv(TAG_OID, OID_OCSP_NONCE.as_bytes());
            extension.extend_from_slice(&tlv(
                TAG_OCTET_STRING,
                &tlv(TAG_OCTET_STRING, nonce.as_bytes()),
            ));
            let extensions = tlv(TAG_SEQUENCE, &tlv(TAG_SEQUENCE, &extension));
            // requestExtensions [2] EXPLICIT.
            tbs_request.extend_from_slice(&tlv(TAG_CONTEXT_2, &extensions));
        }

        // OCSPRequest ::= SEQUENCE { tbsRequest TBSRequest, ... }
        tlv(TAG_SEQUENCE, &tlv(TAG_SEQUENCE, &tbs_request))
    }

    /// Decode `ResponseData` (RFC 6960 sec.4.2.1) into the four
    /// things this crate takes from it.
    ///
    /// ```text
    /// ResponseData ::= SEQUENCE {
    ///   version [0] EXPLICIT Version DEFAULT v1,
    ///   responderID ResponderID,
    ///   producedAt GeneralizedTime,
    ///   responses SEQUENCE OF SingleResponse,
    ///   responseExtensions [1] EXPLICIT Extensions OPTIONAL }
    /// ```
    ///
    /// The fields are read in their specified order: an optional v1
    /// version, the responder identity, `producedAt`, a non-empty list
    /// of responses with no `CertID` twice, then the optional
    /// extensions and nothing after them. `[1]` is told apart by
    /// position -- before `producedAt` it is the responder's name,
    /// after the responses the extensions.
    fn parse_response_data(der: &[u8]) -> Result<ResponseDataParts<'_>, X509Error> {
        let mut reader = Self::sequence_reader(der, "OCSP tbsResponseData")?;
        let mut first = reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP responderID missing"))?;
        if first.first() == Some(&TAG_CONTEXT_0) {
            Self::parse_version(first)?;
            first = reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP responderID missing"))?;
        }
        let responder_id = Self::parse_responder_id(first)?;
        let produced_at = Self::generalized_time(
            reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP producedAt missing"))?,
        )?;
        let responses_der = reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP responses missing"))?;
        let mut list = Self::sequence_reader(responses_der, "OCSP responses")?;
        let mut responses: Vec<SingleResponse> = Vec::new();
        let mut seen_cert_ids: std::collections::HashSet<&[u8]> = std::collections::HashSet::new();
        while !list.is_finished() {
            let entry = list
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP SingleResponse"))?;
            let response = Self::parse_single_response(entry)?;
            // A response reports what was known when it was produced
            // (RFC 6960 sec.2.2): no revocation after `producedAt`.
            if let CertStatus::Revoked { revoked_at, .. } = response.status
                && revoked_at > produced_at
            {
                return Err(X509Error::UnexpectedStructure(
                    "OCSP revocationTime after producedAt",
                ));
            }
            // The CertID is the first element of the entry; DER makes
            // equal CertIDs equal octets.
            let cert_id_der = Self::sequence_reader(entry, "OCSP SingleResponse")?
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP CertID"))?;
            if !seen_cert_ids.insert(cert_id_der) {
                return Err(X509Error::UnexpectedStructure(
                    "duplicate OCSP SingleResponse CertID",
                ));
            }
            responses.push(response);
        }
        if responses.is_empty() {
            return Err(X509Error::UnexpectedStructure("OCSP responses empty"));
        }

        let nonce = if reader.is_finished() {
            None
        } else {
            let extensions = reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP responseExtensions"))?;
            if extensions.first() != Some(&TAG_CONTEXT_1) {
                return Err(X509Error::UnexpectedStructure(
                    "OCSP unexpected ResponseData tail",
                ));
            }
            Self::nonce_from_extensions(Self::value_of(extensions, "OCSP extensions")?)?
        };
        if !reader.is_finished() {
            return Err(X509Error::UnexpectedStructure(
                "OCSP trailing ResponseData fields",
            ));
        }

        Ok((responder_id, produced_at, responses, nonce))
    }

    /// Decode the optional `ResponseData` version, accepting only v1.
    fn parse_version(der: &[u8]) -> Result<(), X509Error> {
        /// `Version` v1, encoded as INTEGER 0 (RFC 6960 sec.4.2.1).
        const OCSP_VERSION_1: u8 = 0;
        let inner = Self::value_of(der, "OCSP version")?;
        let version = AnyRef::from_der(inner)
            .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP version"))?;
        if version.tag() != Tag::Integer || version.value() != [OCSP_VERSION_1] {
            return Err(X509Error::UnexpectedStructure("unsupported OCSP version"));
        }
        Ok(())
    }

    /// Decode the signer identity from its required CHOICE (RFC 6960
    /// sec.4.2.1): `byName [1] Name` or `byKey [2] KeyHash`, the
    /// latter a SHA-1 OCTET STRING.
    fn parse_responder_id(der: &[u8]) -> Result<ResponderId<'_>, X509Error> {
        match der.first() {
            Some(&TAG_CONTEXT_1) => {
                let name_der = Self::value_of(der, "OCSP responderID byName")?;
                Ok(ResponderId::ByName(Name::try_from(name_der)?))
            }
            Some(&TAG_CONTEXT_2) => {
                let wrapped = Self::value_of(der, "OCSP responderID byKey")?;
                let key_hash = AnyRef::from_der(wrapped)
                    .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP responder keyHash"))?;
                if key_hash.tag() != Tag::OctetString {
                    return Err(X509Error::UnexpectedStructure("OCSP responder keyHash"));
                }
                let digest: [u8; SHA1_LEN] = key_hash
                    .value()
                    .try_into()
                    .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP responder keyHash"))?;
                Ok(ResponderId::ByKey(ResponderKeyHash(digest)))
            }
            _ => Err(X509Error::UnexpectedStructure("OCSP responderID")),
        }
    }

    /// Decode one `SingleResponse` (RFC 6960 sec.4.2.1).
    fn parse_single_response(der: &[u8]) -> Result<SingleResponse, X509Error> {
        let mut reader = Self::sequence_reader(der, "OCSP SingleResponse")?;
        let cert_id = Self::parse_cert_id(
            reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP certID"))?,
        )?;
        let status = Self::parse_cert_status(
            reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP certStatus"))?,
        )?;
        let this_update = Self::generalized_time(
            reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP thisUpdate"))?,
        )?;

        // nextUpdate [0] EXPLICIT, then singleExtensions [1] EXPLICIT.
        let mut next_update = None;
        while !reader.is_finished() {
            let field = reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP SingleResponse tail"))?;
            if field.first() == Some(&TAG_CONTEXT_0) {
                next_update = Some(Self::generalized_time(Self::value_of(
                    field,
                    "OCSP nextUpdate",
                )?)?);
            }
        }

        Ok(SingleResponse {
            cert_id,
            status,
            this_update,
            next_update,
        })
    }

    /// Decode a `CertID` (RFC 6960 sec.4.1.1).
    fn parse_cert_id(der: &[u8]) -> Result<CertId, X509Error> {
        let mut reader = Self::sequence_reader(der, "OCSP CertID")?;
        // hashAlgorithm AlgorithmIdentifier -- the OID only; the
        // parameters are not consulted.
        let algorithm = reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("CertID hashAlgorithm"))?;
        let mut algorithm_reader = Self::sequence_reader(algorithm, "CertID hashAlgorithm")?;
        let oid_tlv = algorithm_reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("CertID hashAlgorithm OID"))?;
        if oid_tlv.first() != Some(&TAG_OID) {
            return Err(X509Error::UnexpectedStructure("CertID hashAlgorithm OID"));
        }
        let hash_algorithm_oid = Self::value_of(oid_tlv, "CertID hashAlgorithm OID")?.to_vec();
        let issuer_name_hash = Self::octet_string(&mut reader, "CertID issuerNameHash")?;
        let issuer_key_hash = Self::octet_string(&mut reader, "CertID issuerKeyHash")?;
        let serial_tlv = reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("CertID serialNumber"))?;
        if serial_tlv.first() != Some(&TAG_INTEGER) {
            return Err(X509Error::UnexpectedStructure("CertID serialNumber"));
        }
        let serial =
            CertSerial::from_bytes(Self::value_of(serial_tlv, "CertID serialNumber")?.to_vec());

        Ok(CertId {
            hash_algorithm_oid,
            issuer_name_hash,
            issuer_key_hash,
            serial,
        })
    }

    /// Decode the `certStatus` CHOICE (RFC 6960 sec.4.2.1).
    ///
    /// ```text
    /// CertStatus ::= CHOICE {
    ///   good    [0] IMPLICIT NULL,
    ///   revoked [1] IMPLICIT RevokedInfo,
    ///   unknown [2] IMPLICIT UnknownInfo }
    /// RevokedInfo ::= SEQUENCE {
    ///   revocationTime GeneralizedTime,
    ///   revocationReason [0] EXPLICIT CRLReason OPTIONAL }
    /// ```
    ///
    /// An alternative this crate does not know reads as `Unknown`
    /// rather than as an error, which is the safe direction: the
    /// reading of a status nobody here understands is that the
    /// responder vouched for nothing.
    fn parse_cert_status(der: &[u8]) -> Result<CertStatus, X509Error> {
        match der.first() {
            Some(&TAG_CONTEXT_0_PRIMITIVE) => Ok(CertStatus::Good),
            Some(&TAG_CONTEXT_1) => {
                let mut reader = SliceReader::new(Self::value_of(der, "OCSP RevokedInfo")?)
                    .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP RevokedInfo body"))?;
                let revoked_at = Self::generalized_time(
                    reader
                        .tlv_bytes()
                        .map_err(|_ignored| X509Error::UnexpectedStructure("revocationTime"))?,
                )?;
                let mut reason = None;
                while !reader.is_finished() {
                    let field = reader.tlv_bytes().map_err(|_ignored| {
                        X509Error::UnexpectedStructure("OCSP RevokedInfo tail")
                    })?;
                    if field.first() == Some(&TAG_CONTEXT_0) {
                        let enumerated = Self::value_of(field, "revocationReason")?;
                        reason = Self::value_of(enumerated, "CRLReason")?
                            .first()
                            .and_then(|code| crate::crl::CrlReason::from_code(*code));
                    }
                }
                Ok(CertStatus::Revoked { revoked_at, reason })
            }
            _ => Ok(CertStatus::Unknown),
        }
    }

    /// Read `responseExtensions` (RFC 6960 sec.4.2.1): every
    /// `Extension` whole (RFC 5280 sec.4.1: OID, `critical` written only
    /// when TRUE, `extnValue`), the nonce (RFC 8954 sec.2.1) when one
    /// is present, and a refusal for a critical extension other than the
    /// nonce, which this reader does not process.
    fn nonce_from_extensions(extensions: &[u8]) -> Result<Option<ResponseNonce>, X509Error> {
        const MALFORMED: X509Error = X509Error::UnexpectedStructure("OCSP Extension");
        let mut reader = Self::sequence_reader(extensions, "OCSP Extensions")?;
        let mut nonce = None;
        while !reader.is_finished() {
            let extension = reader.tlv_bytes().map_err(|_ignored| MALFORMED)?;
            let mut fields = Self::sequence_reader(extension, "OCSP Extension body")?;
            let oid_tlv = fields.tlv_bytes().map_err(|_ignored| MALFORMED)?;
            if oid_tlv.first() != Some(&TAG_OID) {
                return Err(MALFORMED);
            }
            let is_nonce =
                Self::value_of(oid_tlv, "OCSP Extension OID")? == OID_OCSP_NONCE.as_bytes();
            let mut value = fields.tlv_bytes().map_err(|_ignored| MALFORMED)?;
            let mut critical = false;
            if value.first() == Some(&TAG_BOOLEAN) {
                if Self::value_of(value, "OCSP Extension critical")? != [DER_TRUE] {
                    return Err(MALFORMED);
                }
                critical = true;
                value = fields.tlv_bytes().map_err(|_ignored| MALFORMED)?;
            }
            if value.first() != Some(&TAG_OCTET_STRING) || !fields.is_finished() {
                return Err(MALFORMED);
            }
            if !is_nonce {
                if critical {
                    return Err(X509Error::UnexpectedStructure(
                        "unsupported critical OCSP response extension",
                    ));
                }
                continue;
            }
            if nonce.is_some() {
                return Err(X509Error::UnexpectedStructure("duplicate OCSP nonce"));
            }
            let inner = Self::value_of(value, "OCSP extnValue")?;
            // A responder that omits RFC 8954's inner wrapper is read as
            // having sent the bytes bare, rather than as having sent
            // nothing.
            let bytes = if inner.first() == Some(&TAG_OCTET_STRING) {
                Self::value_of(inner, "OCSP nonce")?
            } else {
                inner
            };
            nonce = Some(
                ResponseNonce::new(bytes)
                    .ok_or(X509Error::UnexpectedStructure("OCSP nonce length"))?,
            );
        }
        Ok(nonce)
    }

    /// A reader over the body of a TLV that must be a SEQUENCE.
    fn sequence_reader<'d>(
        der: &'d [u8],
        what: &'static str,
    ) -> Result<SliceReader<'d>, X509Error> {
        if der.first() != Some(&TAG_SEQUENCE) {
            return Err(X509Error::UnexpectedStructure(what));
        }
        SliceReader::new(Self::value_of(der, what)?)
            .map_err(|_ignored| X509Error::UnexpectedStructure(what))
    }

    /// The value bytes of one TLV.
    fn value_of<'d>(der: &'d [u8], what: &'static str) -> Result<&'d [u8], X509Error> {
        Ok(AnyRef::from_der(der)
            .map_err(|_ignored| X509Error::UnexpectedStructure(what))?
            .value())
    }

    /// The next TLV, which must be an OCTET STRING, as its contents.
    fn octet_string(
        reader: &mut SliceReader<'_>,
        what: &'static str,
    ) -> Result<Vec<u8>, X509Error> {
        let tlv_bytes = reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
        if tlv_bytes.first() != Some(&TAG_OCTET_STRING) {
            return Err(X509Error::UnexpectedStructure(what));
        }
        Ok(Self::value_of(tlv_bytes, what)?.to_vec())
    }

    /// A `GeneralizedTime` TLV as a [`DateTime`].
    fn generalized_time(der: &[u8]) -> Result<DateTime, X509Error> {
        Ok(spki::der::asn1::GeneralizedTime::from_der(der)
            .map_err(|_ignored| X509Error::InvalidTime)?
            .to_date_time())
    }
}

// ----- Response side -----

/// Identity of the certificate that signed an OCSP response.
///
/// RFC 6960 sec.4.2.2.3 requires the response signature to verify
/// under a certificate selected by this field. Verifying under any
/// embedded certificate without this match permits signer
/// substitution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponderId<'a> {
    /// `byName [1] Name` -- exact encoded subject name of the signer.
    ByName(Name<'a>),
    /// `byKey [2] KeyHash` -- SHA-1 of the signer's subject-public-key
    /// BIT STRING contents, twenty octets.
    ByKey(ResponderKeyHash),
}

impl ResponderId<'_> {
    /// Whether `certificate` is the signer selected by this identity.
    #[must_use]
    pub fn matches_certificate(self, certificate: Certificate<'_>) -> bool {
        match self {
            Self::ByName(name) => name == certificate.subject,
            Self::ByKey(expected) => {
                ResponderKeyHash::from_subject_public_key(&certificate.spki) == expected
            }
        }
    }
}

/// Why an OCSP response signer could not be authenticated and
/// authorized for the certificate issuer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcspVerifyError {
    /// `ResponderID` did not select the certificate offered as the
    /// signer.
    ResponderIdMismatch,
    /// The `BasicOCSPResponse` signature failed under the selected key.
    Signature(crate::x509::VerifyError),
    /// A delegated responder did not satisfy its issuer, validity,
    /// CA, Name Constraints, EKU, or Key Usage profile.
    UnauthorizedResponder(&'static str),
    /// A delegated responder omitted `id-pkix-ocsp-nocheck`; accepting
    /// it would require separate current revocation evidence for the
    /// responder certificate.
    ResponderRevocationRequired,
    /// The `id-pkix-ocsp-nocheck` extension was duplicated, critical,
    /// or did not contain exactly DER NULL.
    MalformedNoCheck,
}

impl core::fmt::Display for OcspVerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ResponderIdMismatch => {
                f.write_str("ResponderID does not match the response signer")
            }
            Self::Signature(why) => write!(f, "response signature: {why}"),
            Self::UnauthorizedResponder(why) => write!(f, "unauthorized responder: {why}"),
            Self::ResponderRevocationRequired => {
                f.write_str("delegated responder requires separate revocation evidence")
            }
            Self::MalformedNoCheck => f.write_str("malformed id-pkix-ocsp-nocheck extension"),
        }
    }
}

impl core::error::Error for OcspVerifyError {}

/// Top-level `OCSPResponseStatus` (RFC 6960 sec.4.2.1).
///
/// The ENUMERATED values 0..6 are defined; 4 is reserved.
/// Anything else surfaces as [`OcspResponseStatus::Other`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcspResponseStatus {
    /// Wire value 0: response generation succeeded (the only
    /// status that carries a `BasicOcspResponse` payload).
    Successful,
    /// Wire value 1: request couldn't be parsed.
    MalformedRequest,
    /// Wire value 2: internal responder error.
    InternalError,
    /// Wire value 3: try again later.
    TryLater,
    /// Wire value 5: request must be signed.
    SigRequired,
    /// Wire value 6: request unauthorized.
    Unauthorized,
    /// Any other ENUMERATED byte the responder returned (4 is
    /// reserved per RFC 6960; unknown values too). Tier 0 `u8`
    /// -- the spec ENUMERATED is open to extension.
    Other(u8),
}

impl OcspResponseStatus {
    /// Decode the raw ENUMERATED byte into the typed enum.
    /// Trust boundary for the OCSP `responseStatus` field.
    #[inline]
    #[must_use]
    pub const fn from_byte(b: u8) -> Self {
        match b {
            0 => Self::Successful,
            1 => Self::MalformedRequest,
            2 => Self::InternalError,
            3 => Self::TryLater,
            5 => Self::SigRequired,
            6 => Self::Unauthorized,
            other => Self::Other(other),
        }
    }
}

/// Parsed `OCSPResponse`.
///
/// The optional `basic` field carries the [`BasicOcspResponse`]
/// when `responseStatus = successful` and the embedded
/// `responseBytes` use `id-pkix-ocsp-basic` (the only response
/// type RFC 6960 defines).
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct OcspResponse<'a> {
    /// Top-level `responseStatus` decoded from the ENUMERATED.
    pub status: OcspResponseStatus,
    /// Embedded `BasicOcspResponse` when `status == Successful`
    /// and the wrapped `responseBytes` use the
    /// `id-pkix-ocsp-basic` type; `None` otherwise.
    pub basic: Option<BasicOcspResponse<'a>>,
}

/// Parsed `BasicOCSPResponse.tbsResponseData` plus the outer
/// signature material.
#[non_exhaustive]
#[derive(Debug, Clone)]
#[expect(
    clippy::partial_pub_fields,
    reason = "the parsed-once typed values (produced_at, tbs_response_data_der, signature_alg_oid, ...) are intentionally pub for read; responses is intentionally private behind the single_responses() accessor so callers read the typed per-entry SingleResponse values, not the raw Vec."
)]
pub struct BasicOcspResponse<'a> {
    /// Certificate identity selected by the signed `ResponseData`.
    pub responder_id: ResponderId<'a>,
    /// `producedAt` from `tbsResponseData` per RFC 6960 §4.2.1
    /// -- the time the responder signed this reply.
    pub produced_at: DateTime,
    /// The decoded `tbsResponseData.responses`. Read via
    /// [`BasicOcspResponse::single_responses`].
    responses: Vec<SingleResponse>,
    /// `tbsResponseData` bytes (tag+length+value) -- exactly the
    /// bytes covered by the response signature.
    pub tbs_response_data_der: &'a [u8],
    /// `signatureAlgorithm.algorithm` OID body (the value of the
    /// `06 LL` TLV).
    pub signature_alg_oid: Oid<'a>,
    /// Outer `signature` BIT STRING value with the unused-bits
    /// leading byte stripped.
    pub signature_bits: SignatureOctets<'a>,
    /// DER bytes of each optional cert in the `[0] EXPLICIT
    /// certs SEQUENCE OF Certificate` field. Empty when the
    /// responder didn't embed any chain certs (it expects the
    /// caller to know the responder by some out-of-band means).
    pub embedded_cert_ders: Vec<&'a [u8]>,
    /// The OCSP nonce (RFC 8954) echoed in `responseExtensions`,
    /// when present -- match it against the request nonce.
    pub nonce: Option<ResponseNonce>,
}

impl BasicOcspResponse<'_> {
    /// Verify the response signature against the issuer's SPKI.
    ///
    /// # Errors
    /// As for `x509::verify_tbs_signature`.
    #[inline]
    pub(crate) fn verify_signature(
        &self,
        signer_spki: &crate::x509::SpkiDer<'_>,
    ) -> Result<(), crate::x509::VerifyError> {
        crate::x509::verify_tbs_signature(crate::x509::TbsSignature {
            tbs_der: self.tbs_response_data_der,
            signature_alg_oid: self.signature_alg_oid,
            signature_bits: self.signature_bits,
            issuer_spki: *signer_spki,
        })
    }

    /// The per-cert `SingleResponse` entries of `tbsResponseData`.
    #[inline]
    #[must_use]
    pub(crate) fn single_responses(&self) -> &[SingleResponse] {
        &self.responses
    }

    /// Whether any entry names `certificate` under `issuer`: the cheap,
    /// unverified relevance screening the trust judgement applies before
    /// it spends a signature verification on this response. It decides
    /// where verification effort goes, so the budget is spent on
    /// answers that could count: a status is read only from a
    /// [`VerifiedOcspResponse`].
    #[must_use]
    pub(crate) fn carries_status_for(
        &self,
        certificate: Certificate<'_>,
        issuer: Certificate<'_>,
    ) -> bool {
        let hashes = IssuerHashes::of(issuer);
        self.single_responses()
            .iter()
            .any(|response| hashes.matches(&response.cert_id, certificate))
    }

    /// Test-only convenience: find the `SingleResponse` whose
    /// `CertID` matches `serial`. Production reads status only via
    /// [`VerifiedOcspResponse::single_responses`] (trust by
    /// construction), so this exists just to keep the parser KATs
    /// terse; `#[cfg(test)]`-gated to stay off the production
    /// surface.
    #[cfg(test)]
    #[inline]
    #[must_use]
    pub(crate) fn find_serial(&self, serial: &CertSerial) -> Option<&SingleResponse> {
        self.single_responses()
            .iter()
            .find(|r| &r.cert_id.serial == serial)
    }
}

/// A [`BasicOcspResponse`] whose signer has been authenticated and
/// authorized for one certificate issuer.
///
/// Trust by construction: the only production constructor is
/// [`VerifiedOcspResponse::verify`], so holding this type is proof the
/// response signature checked under the certificate `ResponderID`
/// selects, and that this certificate may answer for the issuer.
/// Per-certificate status is read through
/// [`VerifiedOcspResponse::response_for`] by exact `CertID` under that
/// issuer -- a status cannot be read off an unverified reply, by type.
#[derive(Debug, Clone)]
pub struct VerifiedOcspResponse<'a> {
    /// The verified inner response.
    basic: BasicOcspResponse<'a>,
    /// The issuer's name and key hashes, under every `CertID` hash
    /// algorithm this crate matches.
    issuer: IssuerHashes,
}

/// An issuer's `CertID` hashes (RFC 6960 sec.4.1.1) under SHA-1 and
/// SHA-256.
#[derive(Debug, Clone, PartialEq, Eq)]
struct IssuerHashes {
    /// SHA-1 of the issuer's `Name` DER.
    sha1_name: Vec<u8>,
    /// SHA-1 of the issuer's `subjectPublicKey` value.
    sha1_key: Vec<u8>,
    /// SHA-256 of the issuer's `Name` DER.
    sha256_name: Vec<u8>,
    /// SHA-256 of the issuer's `subjectPublicKey` value.
    sha256_key: Vec<u8>,
}

/// A `CertID.hashAlgorithm` this crate matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CertIdHash {
    /// SHA-1, the algorithm RFC 6960 requests carry.
    Sha1,
    /// SHA-256.
    Sha256,
}

impl CertIdHash {
    /// The algorithm the `CertID.hashAlgorithm` OID body names.
    fn from_oid(oid: &[u8]) -> Option<Self> {
        if oid == OID_SHA1.as_bytes() {
            Some(Self::Sha1)
        } else if oid == known::SHA256.as_bytes() {
            Some(Self::Sha256)
        } else {
            None
        }
    }

    /// The digest of `input` under this algorithm.
    fn digest(self, input: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => crate::digest::Sha1::of(input).into_bytes().to_vec(),
            Self::Sha256 => crate::digest::Sha256::of(input).as_bytes().to_vec(),
        }
    }
}

impl IssuerHashes {
    /// The hashes of `issuer`.
    fn of(issuer: Certificate<'_>) -> Self {
        let name = issuer.subject.as_der();
        let key = issuer.spki.subject_public_key_bits();
        Self {
            sha1_name: CertIdHash::Sha1.digest(name),
            sha1_key: CertIdHash::Sha1.digest(key),
            sha256_name: CertIdHash::Sha256.digest(name),
            sha256_key: CertIdHash::Sha256.digest(key),
        }
    }

    /// The name and key hashes under `algorithm`.
    fn under(&self, algorithm: CertIdHash) -> (&[u8], &[u8]) {
        match algorithm {
            CertIdHash::Sha1 => (&self.sha1_name, &self.sha1_key),
            CertIdHash::Sha256 => (&self.sha256_name, &self.sha256_key),
        }
    }

    /// Whether `cert_id` names `certificate` under the issuer these are
    /// the hashes of: the hash algorithm is one matched, the name and
    /// key hashes equal the issuer's, the certificate's own issuer
    /// hashes to the same name, and the serials match.
    fn matches(&self, cert_id: &CertId, certificate: Certificate<'_>) -> bool {
        let Some(algorithm) = CertIdHash::from_oid(&cert_id.hash_algorithm_oid) else {
            return false;
        };
        let (name, key) = self.under(algorithm);
        algorithm.digest(certificate.issuer.as_der()) == name
            && cert_id.issuer_name_hash == name
            && cert_id.issuer_key_hash == key
            && cert_id.serial == certificate.serial()
    }
}

impl<'a> VerifiedOcspResponse<'a> {
    /// Authenticate and authorize the certificate that signed `basic`
    /// to answer for certificates `issuer` issued.
    ///
    /// The signer must match `ResponderID`, its key must verify the
    /// response signature, and it must be either `issuer` itself or a
    /// delegated responder (RFC 6960 sec.4.2.2.2): directly issued and
    /// signed by `issuer`, valid at `producedAt`, carrying the
    /// `id-kp-OCSPSigning` EKU, not a CA, without Name Constraints,
    /// with a Key Usage that permits signing when it has one, and with
    /// a valid `id-pkix-ocsp-nocheck` extension (sec.4.2.2.2.1). A
    /// delegated responder without no-check would need separate
    /// revocation evidence and is refused.
    ///
    /// # Errors
    /// [`OcspVerifyError`] when signer identity, signature, delegated
    /// authorization, or no-check semantics fail.
    pub fn verify(
        basic: &BasicOcspResponse<'a>,
        signer: Certificate<'_>,
        issuer: Certificate<'_>,
    ) -> Result<Self, OcspVerifyError> {
        if !basic.responder_id.matches_certificate(signer) {
            return Err(OcspVerifyError::ResponderIdMismatch);
        }
        basic
            .verify_signature(&signer.spki)
            .map_err(OcspVerifyError::Signature)?;
        Self::authorize_signer(signer, issuer, basic.produced_at)?;
        Ok(Self {
            basic: basic.clone(),
            issuer: IssuerHashes::of(issuer),
        })
    }

    /// Apply RFC 6960 sec.4.2.2.2 delegated-responder semantics.
    fn authorize_signer(
        signer: Certificate<'_>,
        issuer: Certificate<'_>,
        produced_at: DateTime,
    ) -> Result<(), OcspVerifyError> {
        // The issuer answering itself, or a delegate, must hold a
        // certificate valid when it produced the response.
        if produced_at < signer.not_before || produced_at > signer.not_after {
            return Err(OcspVerifyError::UnauthorizedResponder(
                "certificate was not valid at producedAt",
            ));
        }
        if signer.raw_der == issuer.raw_der {
            return Ok(());
        }
        if signer.issuer != issuer.subject {
            return Err(OcspVerifyError::UnauthorizedResponder(
                "certificate was not issued by the target issuer",
            ));
        }
        signer
            .verify_signed_by(issuer)
            .map_err(|_why| OcspVerifyError::UnauthorizedResponder("certificate signature"))?;
        let Some(extensions) = signer.extensions else {
            return Err(OcspVerifyError::UnauthorizedResponder(
                "certificate has no OCSP-signing EKU",
            ));
        };
        Self::authorize_responder_extensions(extensions)
    }

    /// Strictly parse and authorize all delegated-responder extensions
    /// once.
    fn authorize_responder_extensions(extensions: &[u8]) -> Result<(), OcspVerifyError> {
        let profile = path_extension_profile(extensions).map_err(|why| match why {
            PathExtensionError::InvalidOcspNoCheck => OcspVerifyError::MalformedNoCheck,
            PathExtensionError::Malformed(_)
            | PathExtensionError::Duplicate
            | PathExtensionError::UnsupportedCritical => OcspVerifyError::UnauthorizedResponder(
                "malformed or unsupported certificate extensions",
            ),
        })?;
        if profile.basic_constraints.ca {
            return Err(OcspVerifyError::UnauthorizedResponder(
                "delegated responder is a CA",
            ));
        }
        if profile.name_constraints_present {
            return Err(OcspVerifyError::UnauthorizedResponder(
                "delegated responder carries CA-only Name Constraints",
            ));
        }
        if !profile.extended_key_usage_present || !profile.ocsp_signing_extended_key_usage {
            return Err(OcspVerifyError::UnauthorizedResponder(
                "certificate has no OCSP-signing EKU",
            ));
        }
        if profile
            .key_usage
            .is_some_and(|usage| !usage.key_usage.digital_signature)
        {
            return Err(OcspVerifyError::UnauthorizedResponder(
                "certificate Key Usage forbids response signing",
            ));
        }
        if !profile.ocsp_no_check_present {
            return Err(OcspVerifyError::ResponderRevocationRequired);
        }
        Ok(())
    }

    /// The verified response.
    #[must_use]
    pub const fn basic(&self) -> &BasicOcspResponse<'a> {
        &self.basic
    }

    /// The per-cert `SingleResponse` entries of this *verified*
    /// response. Reachable only on a verified response, so any status
    /// read is proof of a checked signature.
    #[inline]
    #[must_use]
    pub fn single_responses(&self) -> &[SingleResponse] {
        self.basic.single_responses()
    }

    /// The entry whose `CertID`, under SHA-1 or SHA-256, names
    /// `certificate` under the issuer this response was authenticated
    /// for, if the response carries one. `certificate` must name that
    /// issuer too, so a certificate from another issuer with the same
    /// serial never matches.
    #[must_use]
    pub fn response_for(&self, certificate: Certificate<'_>) -> Option<&SingleResponse> {
        self.single_responses()
            .iter()
            .find(|response| self.issuer.matches(&response.cert_id, certificate))
    }

    /// Test-only: wrap a basic response *without* verifying its
    /// signature, to exercise status-translation logic in isolation.
    /// `#[cfg(test)]`-gated, so the production "only door is
    /// `verify`" guarantee is unaffected.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn from_unverified_basic_for_test(
        basic: BasicOcspResponse<'a>,
        issuer_name: &[u8],
        issuer_sha1_key: Vec<u8>,
    ) -> Self {
        Self {
            basic,
            issuer: IssuerHashes {
                sha1_name: CertIdHash::Sha1.digest(issuer_name),
                sha1_key: issuer_sha1_key,
                sha256_name: CertIdHash::Sha256.digest(issuer_name),
                sha256_key: Vec::new(),
            },
        }
    }
}

/// One entry in a `BasicOCSPResponse.responses`.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct SingleResponse {
    /// `CertID` identifying which certificate this entry is about.
    pub cert_id: CertId,
    /// `certStatus` CHOICE -- Good / Revoked{at, reason} /
    /// Unknown per RFC 6960 §4.2.1.
    pub status: CertStatus,
    /// `thisUpdate` -- timestamp at which the responder asserts
    /// this status was current.
    pub this_update: DateTime,
    /// `nextUpdate` when the responder commits to a refresh
    /// horizon; `None` for responders that don't.
    pub next_update: Option<DateTime>,
}

/// `CertID` -- which certificate a [`SingleResponse`] is about.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertId {
    /// `hashAlgorithm.algorithm` OID body.
    pub hash_algorithm_oid: Vec<u8>,
    /// `issuerNameHash`.
    pub issuer_name_hash: Vec<u8>,
    /// `issuerKeyHash`.
    pub issuer_key_hash: Vec<u8>,
    /// `serialNumber` of the certificate this entry is about.
    pub serial: CertSerial,
}

/// `CertStatus` CHOICE.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertStatus {
    /// Cert is not revoked (`good` per RFC 6960 §4.2.1).
    Good,
    /// Cert is revoked; carries the revocation timestamp and
    /// optional reason code.
    Revoked {
        /// `revocationTime` per RFC 6960 §4.2.2.2.
        revoked_at: DateTime,
        /// `CRLReason` (RFC 5280 sec.5.3.1) when the responder
        /// includes it. `None` means no reason was supplied.
        reason: Option<crate::crl::CrlReason>,
    },
    /// Responder has no information about this cert (out of its
    /// authority, or unknown serial).
    Unknown,
}

/// Owning wrapper around a parsed OCSP response.
///
/// Same pattern as [`crate::x509::OwnedCert`] /
/// [`crate::crl::OwnedCrl`]: holds the OCSP response DER plus a
/// re-parseable view. Public entry point under typing-discipline
/// rule D; free `parse_response` is `pub(crate)` because it
/// returns a borrowed view tied to the input.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct OwnedOcspResponse {
    /// DER bytes of the outer `OCSPResponse` SEQUENCE (RFC 6960
    /// §4.2.1). Validated at construction via [`parse_response`];
    /// the [`Self::view`] re-parse cannot fail because the
    /// buffer is owned and immutable.
    der: Vec<u8>,
}

impl OwnedOcspResponse {
    /// Parse `der` as an OCSP response, allocating an owned copy
    /// so the wrapper is independent of the input borrow.
    ///
    /// # Errors
    /// [`X509Error`] from the OCSP parser.
    #[inline]
    pub fn from_der(der: &[u8]) -> Result<Self, X509Error> {
        let bytes = der.to_vec();
        // Validate the DER at construction; the parsed view borrows
        // `bytes` and is dropped immediately. `drop()` makes the
        // discard explicit (the parsed value owns a `Vec` of
        // borrowed cert DER slices, so the `let _` shape elides a
        // destructor).
        drop(OcspResponse::parse(&bytes)?);
        Ok(Self { der: bytes })
    }

    /// Re-parse the owned DER and hand back the borrowed view.
    ///
    /// # Performance
    /// Parses the DER on **every call** (O(n) in the DER length). For
    /// repeated field access bind the view once (`let resp = owned.view();`)
    /// and reuse it, rather than calling `view()` per field.
    ///
    /// # Panics
    /// Never -- [`from_der`] validated at construction.
    ///
    /// [`from_der`]: Self::from_der
    #[must_use]
    #[expect(
        clippy::expect_used,
        reason = "Invariant: `from_der` parsed the same bytes and returned `Ok` before constructing `Self`; the bytes are owned and immutable, so re-parse cannot fail."
    )]
    #[inline]
    pub fn view(&self) -> OcspResponse<'_> {
        OcspResponse::parse(&self.der)
            .expect("OwnedOcspResponse: from_der validated DER at construction")
    }

    /// Raw DER bytes.
    #[inline]
    #[must_use]
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }
}

impl<'a> OcspResponse<'a> {
    /// Parse an `OCSPResponse` DER blob.
    ///
    /// # Errors
    /// Any der decode failure, or a top-level shape that doesn't match
    /// `OCSPResponse ::= SEQUENCE { responseStatus ENUMERATED,
    /// responseBytes [0] EXPLICIT ResponseBytes OPTIONAL }`.
    #[inline]
    pub(crate) fn parse(der: &'a [u8]) -> Result<Self, X509Error> {
        let outer = AnyRef::from_der(der)
            .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP not a TLV"))?;
        if outer.tag() != Tag::Sequence {
            return Err(X509Error::UnexpectedStructure("OCSP not SEQUENCE"));
        }
        let mut reader = SliceReader::new(outer.value())
            .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP body"))?;

        // responseStatus ENUMERATED.
        let status_any = AnyRef::from_der(
            reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("missing responseStatus"))?,
        )
        .map_err(|_ignored| X509Error::UnexpectedStructure("missing responseStatus"))?;
        if status_any.tag() != Tag::Enumerated {
            return Err(X509Error::UnexpectedStructure("malformed responseStatus"));
        }
        let &[status_byte] = status_any.value() else {
            return Err(X509Error::UnexpectedStructure("malformed responseStatus"));
        };
        let status = OcspResponseStatus::from_byte(status_byte);

        // responseBytes [0] EXPLICIT { responseType OID, response OCTET STRING }.
        let mut basic: Option<BasicOcspResponse<'_>> = None;
        if status == OcspResponseStatus::Successful && !reader.is_finished() {
            let rb_explicit_der = reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP responseBytes"))?;
            let rb_explicit = AnyRef::from_der(rb_explicit_der)
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP responseBytes"))?;
            if rb_explicit_der.first() == Some(&TAG_CONTEXT_0) {
                let rb_seq = AnyRef::from_der(rb_explicit.value()).map_err(|_ignored| {
                    X509Error::UnexpectedStructure("OCSP responseBytes not SEQUENCE")
                })?;
                let mut rb_reader = SliceReader::new(rb_seq.value()).map_err(|_ignored| {
                    X509Error::UnexpectedStructure("OCSP responseBytes body")
                })?;
                let rtype =
                    AnyRef::from_der(rb_reader.tlv_bytes().map_err(|_ignored| {
                        X509Error::UnexpectedStructure("missing responseType")
                    })?)
                    .map_err(|_ignored| X509Error::UnexpectedStructure("missing responseType"))?;
                // RFC 6960 defines only the basic-OCSP response type; any
                // other leaves `basic = None` and the caller falls back on
                // the top-level status.
                if rtype.tag() == Tag::ObjectIdentifier
                    && rtype.value() == known::BASIC_OCSP_RESPONSE.as_bytes()
                {
                    let resp_octet =
                        AnyRef::from_der(rb_reader.tlv_bytes().map_err(|_ignored| {
                            X509Error::UnexpectedStructure("missing response octet")
                        })?)
                        .map_err(|_ignored| {
                            X509Error::UnexpectedStructure("missing response octet")
                        })?;
                    if resp_octet.tag() != Tag::OctetString {
                        return Err(X509Error::UnexpectedStructure(
                            "response field not OCTET STRING",
                        ));
                    }
                    basic = Some(BasicOcspResponse::parse(resp_octet.value())?);
                }
            }
        }

        Ok(OcspResponse { status, basic })
    }
}

impl<'a> BasicOcspResponse<'a> {
    /// Decode the `BasicOCSPResponse` SEQUENCE (RFC 6960 §4.2.1).
    ///
    /// The outer fields are walked with der's `SliceReader` so the
    /// signature-covered `tbsResponseData` (and the embedded cert
    /// DERs) stay byte-exact zero-copy views; the structured
    /// `tbsResponseData` contents are decoded with x509-ocsp's typed
    /// `ResponseData`.
    fn parse(der: &'a [u8]) -> Result<Self, X509Error> {
        // BasicOCSPResponse ::= SEQUENCE {
        //   tbsResponseData ResponseData, signatureAlgorithm,
        //   signature BIT STRING, certs [0] EXPLICIT ... OPTIONAL }
        let outer = AnyRef::from_der(der)
            .map_err(|_ignored| X509Error::UnexpectedStructure("BasicOCSPResponse not a TLV"))?;
        if outer.tag() != Tag::Sequence {
            return Err(X509Error::UnexpectedStructure(
                "BasicOCSPResponse not SEQUENCE",
            ));
        }
        let mut reader = SliceReader::new(outer.value())
            .map_err(|_ignored| X509Error::UnexpectedStructure("BasicOCSPResponse body"))?;

        // tbsResponseData -- exact bytes (the signature covers these).
        let tbs_response_data_der = reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("tbsResponseData"))?;

        // signatureAlgorithm AlgorithmIdentifier -- OID body.
        let sig_alg = AnyRef::from_der(
            reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP signatureAlgorithm"))?,
        )
        .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP signatureAlgorithm"))?;
        let mut alg_reader = SliceReader::new(sig_alg.value())
            .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP signatureAlgorithm body"))?;
        let alg_oid =
            AnyRef::from_der(alg_reader.tlv_bytes().map_err(|_ignored| {
                X509Error::UnexpectedStructure("OCSP signatureAlgorithm OID")
            })?)
            .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP signatureAlgorithm OID"))?;
        if alg_oid.tag() != Tag::ObjectIdentifier {
            return Err(X509Error::UnexpectedStructure(
                "OCSP signatureAlgorithm OID",
            ));
        }
        let signature_alg_oid = Oid::new(alg_oid.value()).or(Err(
            X509Error::UnexpectedStructure("OCSP signatureAlgorithm OID malformed"),
        ))?;

        // signature BIT STRING -- whole octets behind a zero
        // unused-bits byte.
        let sig_bits = AnyRef::from_der(
            reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP signature"))?,
        )
        .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP signature"))?;
        if sig_bits.tag() != Tag::BitString {
            return Err(X509Error::UnexpectedStructure(
                "OCSP signature not BIT STRING",
            ));
        }
        let signature_bits = SignatureOctets::parse(sig_bits.value(), "OCSP signature BIT STRING")?;

        // Optional [0] EXPLICIT certs SEQUENCE OF Certificate.
        let mut embedded_cert_ders: Vec<&[u8]> = Vec::new();
        if !reader.is_finished() {
            let certs_explicit_der = reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP certs field"))?;
            let certs_explicit = AnyRef::from_der(certs_explicit_der)
                .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP certs field"))?;
            if certs_explicit_der.first() == Some(&TAG_CONTEXT_0) {
                let certs_seq = AnyRef::from_der(certs_explicit.value()).map_err(|_ignored| {
                    X509Error::UnexpectedStructure("OCSP certs not SEQUENCE")
                })?;
                let mut certs_reader = SliceReader::new(certs_seq.value())
                    .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP certs body"))?;
                while !certs_reader.is_finished() {
                    let cert_der = certs_reader
                        .tlv_bytes()
                        .map_err(|_ignored| X509Error::UnexpectedStructure("OCSP embedded cert"))?;
                    embedded_cert_ders.push(cert_der);
                }
            }
        }

        let (responder_id, produced_at, responses, nonce) =
            OcspHelpers::parse_response_data(tbs_response_data_der)?;

        Ok(BasicOcspResponse {
            responder_id,
            produced_at,
            responses,
            tbs_response_data_der,
            signature_alg_oid,
            signature_bits,
            embedded_cert_ders,
            nonce,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CertStatus, IssuerKeyHash, IssuerNameHash, OID_OCSP_NONCE, OID_SHA1, ObjectIdentifier,
        OcspHelpers, OcspNonce, OcspResponseStatus, TAG_CONTEXT_0, TAG_CONTEXT_0_PRIMITIVE,
        TAG_CONTEXT_1, TAG_CONTEXT_2, TAG_GENERALIZED_TIME, TAG_INTEGER, TAG_NULL,
        TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE, build_request, build_request_with_nonce,
    };

    /// `BIT STRING` -- only the fixtures write one.
    const TAG_BIT_STRING: u8 = 0x03;
    /// `ENUMERATED` -- `responseStatus` and `CRLReason`, likewise.
    const TAG_ENUMERATED: u8 = 0x0A;
    /// `[2]` primitive -- `certStatus` `unknown`. The parser reaches
    /// `Unknown` through its fallback arm rather than by naming this,
    /// so only a fixture writes it.
    const TAG_CONTEXT_2_PRIMITIVE: u8 = 0x82;
    use crate::ber::tlv;
    use crate::identity::CertSerial;
    use refineid_cms::x509::SIGNATURE_BIT_STRING_UNUSED_BITS;
    use spki::der::{DateTime, Reader as _};

    /// Arbitrary distinct issuer hashes -- the values are irrelevant
    /// here; only name-vs-key distinctness matters.
    const FILL_NAME_HASH: [u8; 20] = [0xAA; 20];
    const FILL_KEY_HASH: [u8; 20] = [0xBB; 20];
    /// Serial the round-trip tests follow through the encoding.
    const ROUNDTRIP_SERIAL: [u8; 3] = [0x12, 0x34, 0x56];
    /// `id-pkix-ocsp-basic`, the only responseType this crate reads.
    const OID_BASIC: &str = "1.3.6.1.5.5.7.48.1.1";

    /// A distinct cert serial for fixtures. The value is arbitrary
    /// -- only uniqueness matters; OCSP matching keys on serial
    /// equality.
    fn fixture_serial(n: u8) -> CertSerial {
        CertSerial::from_bytes(vec![n])
    }

    /// A `GeneralizedTime` TLV for a civil time, `YYYYMMDDHHMMSSZ`.
    fn gtime(year: u16, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> Vec<u8> {
        let text = format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        tlv(TAG_GENERALIZED_TIME, text.as_bytes())
    }

    /// A `CertID` about `serial`.
    fn cert_id_der(serial: &CertSerial) -> Vec<u8> {
        let mut algorithm = tlv(TAG_OID, OID_SHA1.as_bytes());
        algorithm.extend_from_slice(&tlv(TAG_NULL, &[]));
        let mut body = tlv(TAG_SEQUENCE, &algorithm);
        body.extend_from_slice(&tlv(TAG_OCTET_STRING, &FILL_NAME_HASH));
        body.extend_from_slice(&tlv(TAG_OCTET_STRING, &FILL_KEY_HASH));
        body.extend_from_slice(&tlv(TAG_INTEGER, serial.as_bytes()));
        tlv(TAG_SEQUENCE, &body)
    }

    /// One `SingleResponse`; `status` is the `certStatus` alternative.
    fn single_response_der(serial: &CertSerial, status: &[u8]) -> Vec<u8> {
        let mut body = cert_id_der(serial);
        body.extend_from_slice(status);
        body.extend_from_slice(&gtime(2026, 5, 20, 12, 0, 0));
        tlv(TAG_SEQUENCE, &body)
    }

    /// A successful `OCSPResponse` around one `ResponseData` body.
    ///
    /// The signature is never checked here -- `parse` reads bytes and
    /// `verify` is a separate door -- so it is three filler octets.
    fn wrap_response(response_data: Vec<u8>) -> Vec<u8> {
        wrap_response_with_unused_bits(response_data, SIGNATURE_BIT_STRING_UNUSED_BITS)
    }

    /// [`wrap_response`] with the signature BIT STRING declaring
    /// `unused_bits` unused bits.
    fn wrap_response_with_unused_bits(response_data: Vec<u8>, unused_bits: u8) -> Vec<u8> {
        let mut basic = tlv(TAG_SEQUENCE, &response_data);
        basic.extend_from_slice(&tlv(TAG_SEQUENCE, &tlv(TAG_OID, OID_SHA1.as_bytes())));
        basic.extend_from_slice(&tlv(TAG_BIT_STRING, &[unused_bits, b's', b'i', b'g']));
        let basic = tlv(TAG_SEQUENCE, &basic);

        let mut response_bytes = tlv(TAG_OID, ObjectIdentifier::new_unwrap(OID_BASIC).as_bytes());
        response_bytes.extend_from_slice(&tlv(TAG_OCTET_STRING, &basic));
        let mut outer = tlv(TAG_ENUMERATED, &[0x00]);
        outer.extend_from_slice(&tlv(TAG_CONTEXT_0, &tlv(TAG_SEQUENCE, &response_bytes)));
        tlv(TAG_SEQUENCE, &outer)
    }

    /// `ResponseData` carrying `singles`, plus optional extensions.
    fn response_data(singles: &[u8], extensions: Option<Vec<u8>>) -> Vec<u8> {
        // responderID byName [1], empty Name -- never read.
        let mut body = tlv(TAG_CONTEXT_1, &tlv(TAG_SEQUENCE, &[]));
        body.extend_from_slice(&gtime(2026, 5, 20, 12, 0, 0));
        body.extend_from_slice(&tlv(TAG_SEQUENCE, singles));
        if let Some(extensions) = extensions {
            body.extend_from_slice(&tlv(TAG_CONTEXT_1, &extensions));
        }
        body
    }

    /// A successful response carrying exactly one `SingleResponse`,
    /// built by hand so the parser is checked against an encoder that
    /// is not the one under test.
    fn build_response(single: &[u8]) -> Vec<u8> {
        wrap_response(response_data(single, None))
    }

    /// A bare `OCSPResponse` SEQUENCE { responseStatus }.
    fn status_only_response(status_byte: u8) -> Vec<u8> {
        tlv(TAG_SEQUENCE, &tlv(TAG_ENUMERATED, &[status_byte]))
    }

    /// The `CertID` bytes out of a built request.
    ///
    /// `OCSPRequest > tbsRequest > requestList > Request > CertID`,
    /// every layer a SEQUENCE taking the first element.
    fn cert_id_of(request_der: &[u8]) -> Vec<u8> {
        let mut current = request_der.to_vec();
        for _ in 0_u8..4 {
            let mut reader =
                OcspHelpers::sequence_reader(&current, "test").expect("each layer is a SEQUENCE");
            current = reader.tlv_bytes().expect("a first element").to_vec();
        }
        current
    }

    #[test]
    fn a_built_request_parses_back_to_what_went_in() {
        // Deconstruct what the encoder constructed. The two are
        // separate code, so their agreement is evidence about both.
        let serial = CertSerial::from_bytes(ROUNDTRIP_SERIAL.to_vec());
        let request = build_request(
            IssuerNameHash::new(FILL_NAME_HASH),
            IssuerKeyHash::new(FILL_KEY_HASH),
            &serial,
        );
        let parsed = OcspHelpers::parse_cert_id(&cert_id_of(request.as_der()))
            .expect("the encoder's CertID parses");
        assert_eq!(parsed.hash_algorithm_oid, OID_SHA1.as_bytes());
        assert_eq!(parsed.issuer_name_hash, FILL_NAME_HASH);
        assert_eq!(parsed.issuer_key_hash, FILL_KEY_HASH);
        assert_eq!(parsed.serial.as_bytes(), ROUNDTRIP_SERIAL);
    }

    #[test]
    fn a_parsed_cert_id_re_encodes_to_the_same_bytes() {
        // ...and reconstruct it. Byte equality after the round trip
        // catches what field-by-field equality cannot: a field read
        // into the right place from the wrong offset.
        let serial = CertSerial::from_bytes(ROUNDTRIP_SERIAL.to_vec());
        let original = cert_id_der(&serial);
        let parsed = OcspHelpers::parse_cert_id(&original).expect("parses");
        let mut algorithm = tlv(TAG_OID, &parsed.hash_algorithm_oid);
        algorithm.extend_from_slice(&tlv(TAG_NULL, &[]));
        let mut body = tlv(TAG_SEQUENCE, &algorithm);
        body.extend_from_slice(&tlv(TAG_OCTET_STRING, &parsed.issuer_name_hash));
        body.extend_from_slice(&tlv(TAG_OCTET_STRING, &parsed.issuer_key_hash));
        body.extend_from_slice(&tlv(TAG_INTEGER, parsed.serial.as_bytes()));
        assert_eq!(
            tlv(TAG_SEQUENCE, &body),
            original,
            "CertID did not survive a decode-then-encode round trip"
        );
    }

    #[test]
    fn a_requested_nonce_comes_back_out_of_the_request() {
        let nonce = OcspNonce::random().expect("the test host has randomness");
        let request = build_request_with_nonce(
            IssuerNameHash::new(FILL_NAME_HASH),
            IssuerKeyHash::new(FILL_KEY_HASH),
            &CertSerial::from_bytes(ROUNDTRIP_SERIAL.to_vec()),
            &nonce,
        );
        let mut outer = OcspHelpers::sequence_reader(request.as_der(), "OCSPRequest")
            .expect("OCSPRequest is a SEQUENCE");
        let tbs = outer.tlv_bytes().expect("tbsRequest");
        let mut fields =
            OcspHelpers::sequence_reader(tbs, "tbsRequest").expect("tbsRequest is a SEQUENCE");
        let mut found = None;
        while !fields.is_finished() {
            let field = fields.tlv_bytes().expect("a field");
            if field.first() == Some(&TAG_CONTEXT_2) {
                let extensions =
                    OcspHelpers::value_of(field, "extensions").expect("[2] has a value");
                found = OcspHelpers::nonce_from_extensions(extensions).expect("parses");
            }
        }
        assert_eq!(
            found.as_ref().map(super::ResponseNonce::as_bytes),
            Some(nonce.as_bytes()),
            "the nonce did not survive encode then decode"
        );
    }

    #[test]
    fn a_request_without_a_nonce_names_no_nonce_extension() {
        let request = build_request(
            IssuerNameHash::new(FILL_NAME_HASH),
            IssuerKeyHash::new(FILL_KEY_HASH),
            &CertSerial::from_bytes(ROUNDTRIP_SERIAL.to_vec()),
        );
        let needle = OID_OCSP_NONCE.as_bytes();
        assert!(
            !request.as_der().windows(needle.len()).any(|w| w == needle),
            "a request built without a nonce named the nonce extension"
        );
    }

    #[test]
    fn nonzero_unused_bits_is_refused() {
        let single = single_response_der(&fixture_serial(1), &tlv(TAG_CONTEXT_0_PRIMITIVE, &[]));
        let whole = wrap_response(response_data(&single, None));
        super::OcspResponse::parse(&whole).expect("whole octets parse");
        let partial = wrap_response_with_unused_bits(
            response_data(&single, None),
            SIGNATURE_BIT_STRING_UNUSED_BITS + 1,
        );
        assert!(matches!(
            super::OcspResponse::parse(&partial),
            Err(super::X509Error::UnexpectedStructure(_))
        ));
    }

    #[test]
    fn parse_response_decodes_good_status() {
        let serial = fixture_serial(1);
        let der = build_response(&single_response_der(
            &serial,
            &tlv(TAG_CONTEXT_0_PRIMITIVE, &[]),
        ));
        let resp = super::OcspResponse::parse(&der).expect("parses");
        assert_eq!(resp.status, OcspResponseStatus::Successful);
        let basic = resp.basic.expect("basic present");
        assert_eq!(
            basic.produced_at,
            DateTime::new(2026, 5, 20, 12, 0, 0).expect("valid")
        );
        let single = basic.find_serial(&serial).expect("serial found");
        assert!(matches!(single.status, CertStatus::Good));
        let absent = fixture_serial(9);
        assert!(basic.find_serial(&absent).is_none());
    }

    #[test]
    fn parse_response_decodes_revoked_status_with_reason() {
        // RevokedInfo ::= SEQUENCE { revocationTime GeneralizedTime,
        //   revocationReason [0] EXPLICIT CRLReason OPTIONAL }
        let mut revoked_info = gtime(2026, 5, 1, 8, 0, 0);
        revoked_info.extend_from_slice(&tlv(TAG_CONTEXT_0, &tlv(TAG_ENUMERATED, &[0x01])));
        let serial = fixture_serial(2);
        let der = build_response(&single_response_der(
            &serial,
            &tlv(TAG_CONTEXT_1, &revoked_info),
        ));
        let resp = super::OcspResponse::parse(&der).expect("parses");
        let basic = resp.basic.expect("basic present");
        let sr = basic.find_serial(&serial).expect("serial found");
        #[expect(
            clippy::wildcard_enum_match_arm,
            reason = "CertStatus is #[non_exhaustive]; the test asserts the Revoked-with-reason path and panics on every non-Revoked variant (Good, Unknown) or future addition with a Debug rendering for diagnosis."
        )]
        match sr.status {
            CertStatus::Revoked { revoked_at, reason } => {
                assert_eq!(revoked_at.year(), 2026);
                assert_eq!(reason, Some(crate::crl::CrlReason::KeyCompromise));
            }
            _ => panic!("expected Revoked, got {:?}", sr.status),
        }
    }

    #[test]
    fn parse_response_decodes_unknown_status() {
        let serial = fixture_serial(3);
        let der = build_response(&single_response_der(
            &serial,
            &tlv(TAG_CONTEXT_2_PRIMITIVE, &[]),
        ));
        let resp = super::OcspResponse::parse(&der).expect("parses");
        let basic = resp.basic.expect("basic present");
        let sr = basic.find_serial(&serial).expect("serial found");
        assert!(matches!(sr.status, CertStatus::Unknown));
    }

    #[test]
    fn parse_response_handles_try_later() {
        let der = status_only_response(3);
        let resp = super::OcspResponse::parse(&der).expect("parses");
        assert_eq!(resp.status, OcspResponseStatus::TryLater);
        assert!(resp.basic.is_none());
    }

    #[test]
    fn a_next_update_is_read_when_the_responder_gives_one() {
        let serial = fixture_serial(4);
        let mut body = cert_id_der(&serial);
        body.extend_from_slice(&tlv(TAG_CONTEXT_0_PRIMITIVE, &[]));
        body.extend_from_slice(&gtime(2026, 5, 20, 12, 0, 0));
        body.extend_from_slice(&tlv(TAG_CONTEXT_0, &gtime(2026, 6, 20, 12, 0, 0)));
        let der = build_response(&tlv(TAG_SEQUENCE, &body));
        let resp = super::OcspResponse::parse(&der).expect("parses");
        let basic = resp.basic.expect("basic present");
        let sr = basic.find_serial(&serial).expect("serial found");
        assert_eq!(
            sr.next_update,
            Some(DateTime::new(2026, 6, 20, 12, 0, 0).expect("valid"))
        );
    }

    #[test]
    fn a_responder_nonce_is_read_back_from_the_response() {
        let serial = fixture_serial(5);
        let single = single_response_der(&serial, &tlv(TAG_CONTEXT_0_PRIMITIVE, &[]));
        let mut extension = tlv(TAG_OID, OID_OCSP_NONCE.as_bytes());
        extension.extend_from_slice(&tlv(
            TAG_OCTET_STRING,
            &tlv(TAG_OCTET_STRING, &[0xDE, 0xAD, 0xBE, 0xEF]),
        ));
        let extensions = tlv(TAG_SEQUENCE, &tlv(TAG_SEQUENCE, &extension));
        let der = wrap_response(response_data(&single, Some(extensions)));
        let resp = super::OcspResponse::parse(&der).expect("parses");
        let basic = resp.basic.expect("basic present");
        assert_eq!(
            basic.nonce.as_ref().map(super::ResponseNonce::as_bytes),
            Some(&[0xDE, 0xAD, 0xBE, 0xEF][..])
        );
    }

    #[test]
    fn a_responder_id_before_produced_at_is_not_read_as_extensions() {
        // Both are [1]; only position separates them. A parser that
        // matched on the tag alone would read the responder's name as
        // an extension list and lose the nonce.
        let serial = fixture_serial(6);
        let single = single_response_der(&serial, &tlv(TAG_CONTEXT_0_PRIMITIVE, &[]));
        let mut extension = tlv(TAG_OID, OID_OCSP_NONCE.as_bytes());
        extension.extend_from_slice(&tlv(
            TAG_OCTET_STRING,
            &tlv(TAG_OCTET_STRING, &[0x01, 0x02]),
        ));
        let extensions = tlv(TAG_SEQUENCE, &tlv(TAG_SEQUENCE, &extension));
        let der = wrap_response(response_data(&single, Some(extensions)));
        let basic = super::OcspResponse::parse(&der)
            .expect("parses")
            .basic
            .expect("basic present");
        assert_eq!(
            basic.nonce.as_ref().map(super::ResponseNonce::as_bytes),
            Some(&[0x01, 0x02][..])
        );
    }
}

#[cfg(test)]
mod authorization_tests {
    use super::{CertStatus, OcspResponse, OcspVerifyError, VerifiedOcspResponse};
    use crate::testkit::{self, CertificateSpec, OcspSpec, ResponderName, TestCurve, TestKey};
    use refineid_cms::x509::OwnedCert;

    /// Name of the issuing CA.
    const CA: &str = "Test Issuing CA";
    /// Name of a CA that did not issue the subject.
    const FOREIGN_CA: &str = "Test Foreign CA";
    /// Name of the delegated responder.
    const RESPONDER: &str = "Test OCSP Responder";
    /// Serial of the CA certificate.
    const CA_SERIAL: u8 = 1;
    /// Serial of the certificate asked about.
    const SUBJECT_SERIAL: u8 = 5;
    /// Serial of the responder certificate.
    const RESPONDER_SERIAL: u8 = 6;
    /// First validity day of every certificate.
    const VALID_FROM: u8 = 1;
    /// Day the response is produced.
    const PRODUCED: u8 = 10;
    /// Day after `PRODUCED` the response expects to be replaced.
    const NEXT_UPDATE: u8 = 11;
    /// Last validity day of every certificate.
    const VALID_TO: u8 = 28;
    /// `Version` v1, INTEGER 0 (RFC 6960 sec.4.2.1).
    const OCSP_V1: u8 = 0;
    /// Twenty ASCII octets standing for a SHA-1 key hash.
    const KEY_HASH_FILLER: &[u8] = b"twenty-octet keyhash";
    /// Last validity day of a responder that expires before
    /// `PRODUCED`.
    const EXPIRED_BEFORE_PRODUCED: u8 = 5;

    /// The issuing CA, the certificate asked about, and the keys.
    struct Pki {
        /// CA key.
        ca_key: TestKey,
        /// CA certificate.
        ca: OwnedCert,
        /// The certificate asked about.
        subject: OwnedCert,
    }

    fn spec<'a>(
        serial: u8,
        subject: &'a str,
        issuer: &'a str,
        extensions: Vec<Vec<u8>>,
    ) -> CertificateSpec<'a> {
        CertificateSpec {
            serial,
            subject,
            issuer,
            not_before: testkit::day(VALID_FROM),
            not_after: testkit::day(VALID_TO),
            extensions,
        }
    }

    fn pki() -> Pki {
        let ca_key = TestKey::derive(TestCurve::P384, b"ocsp issuing ca");
        let subject_key = TestKey::derive(TestCurve::P256, b"ocsp subject");
        let ca = OwnedCert::from_der(&testkit::certificate(
            &spec(CA_SERIAL, CA, CA, testkit::ca_extensions()),
            &ca_key,
            &ca_key,
        ))
        .expect("CA certificate parses");
        let subject = OwnedCert::from_der(&testkit::certificate(
            &spec(SUBJECT_SERIAL, "Test Subject", CA, Vec::new()),
            &subject_key,
            &ca_key,
        ))
        .expect("subject certificate parses");
        Pki {
            ca_key,
            ca,
            subject,
        }
    }

    /// A good response about the subject, signed by `key` naming
    /// `responder`.
    fn response(pki: &Pki, key: &TestKey, responder: ResponderName<'_>) -> Vec<u8> {
        testkit::ocsp_response(&OcspSpec {
            responder_key: key,
            responder,
            issuer: &pki.ca,
            serial: SUBJECT_SERIAL,
            revoked: None,
            produced_at: testkit::day(PRODUCED),
            this_update: testkit::day(PRODUCED),
            next_update: Some(testkit::day(NEXT_UPDATE)),
            embedded: Vec::new(),
            cert_id: crate::testkit::CertIdAlgorithm::Sha1,
            revocation_reason: None,
            response_extensions: Vec::new(),
        })
    }

    /// Verify `der` with `signer` for the CA of `pki`.
    fn verify(pki: &Pki, der: &[u8], signer: &OwnedCert) -> Result<CertStatus, OcspVerifyError> {
        let parsed = OcspResponse::parse(der).expect("kit response parses");
        let basic = parsed.basic.expect("successful response");
        let verified = VerifiedOcspResponse::verify(&basic, signer.view(), pki.ca.view())?;
        Ok(verified
            .response_for(pki.subject.view())
            .expect("the response is about the subject")
            .status)
    }

    /// A responder certificate issued by `issuer_key` under the name
    /// `issuer`, with `extensions`.
    fn responder(
        key: &TestKey,
        issuer: &str,
        issuer_key: &TestKey,
        extensions: Vec<Vec<u8>>,
    ) -> OwnedCert {
        OwnedCert::from_der(&testkit::certificate(
            &spec(RESPONDER_SERIAL, RESPONDER, issuer, extensions),
            key,
            issuer_key,
        ))
        .expect("responder certificate parses")
    }

    #[test]
    fn the_issuer_may_sign_its_own_responses() {
        let pki = pki();
        let der = response(&pki, &pki.ca_key, ResponderName::ByName(CA));
        assert_eq!(verify(&pki, &der, &pki.ca), Ok(CertStatus::Good));
        let by_key = response(&pki, &pki.ca_key, ResponderName::ByKey(&pki.ca_key));
        assert_eq!(verify(&pki, &by_key, &pki.ca), Ok(CertStatus::Good));
    }

    #[test]
    fn a_delegated_responder_with_no_check_is_authorized() {
        let pki = pki();
        let key = TestKey::derive(TestCurve::P256, b"ocsp responder");
        let certificate = responder(
            &key,
            CA,
            &pki.ca_key,
            testkit::ocsp_responder_extensions(true),
        );
        let der = response(&pki, &key, ResponderName::ByName(RESPONDER));
        assert_eq!(verify(&pki, &der, &certificate), Ok(CertStatus::Good));
        let by_key = response(&pki, &key, ResponderName::ByKey(&key));
        assert_eq!(verify(&pki, &by_key, &certificate), Ok(CertStatus::Good));
    }

    #[test]
    fn a_delegated_responder_without_no_check_is_refused() {
        let pki = pki();
        let key = TestKey::derive(TestCurve::P256, b"ocsp responder");
        let certificate = responder(
            &key,
            CA,
            &pki.ca_key,
            testkit::ocsp_responder_extensions(false),
        );
        let der = response(&pki, &key, ResponderName::ByName(RESPONDER));
        assert_eq!(
            verify(&pki, &der, &certificate),
            Err(OcspVerifyError::ResponderRevocationRequired)
        );
    }

    #[test]
    fn a_responder_another_ca_issued_is_refused() {
        let pki = pki();
        let foreign_key = TestKey::derive(TestCurve::P256, b"ocsp foreign ca");
        let key = TestKey::derive(TestCurve::P256, b"ocsp responder");
        let certificate = responder(
            &key,
            FOREIGN_CA,
            &foreign_key,
            testkit::ocsp_responder_extensions(true),
        );
        let der = response(&pki, &key, ResponderName::ByName(RESPONDER));
        assert_eq!(
            verify(&pki, &der, &certificate),
            Err(OcspVerifyError::UnauthorizedResponder(
                "certificate was not issued by the target issuer"
            ))
        );
        let forged = responder(
            &key,
            CA,
            &foreign_key,
            testkit::ocsp_responder_extensions(true),
        );
        assert_eq!(
            verify(&pki, &der, &forged),
            Err(OcspVerifyError::UnauthorizedResponder(
                "certificate signature"
            ))
        );
    }

    #[test]
    fn a_ca_responder_is_refused() {
        let pki = pki();
        let key = TestKey::derive(TestCurve::P256, b"ocsp responder");
        let mut extensions = testkit::ocsp_responder_extensions(true);
        extensions.push(testkit::ca_basic_constraints());
        let certificate = responder(&key, CA, &pki.ca_key, extensions);
        let der = response(&pki, &key, ResponderName::ByName(RESPONDER));
        assert_eq!(
            verify(&pki, &der, &certificate),
            Err(OcspVerifyError::UnauthorizedResponder(
                "delegated responder is a CA"
            ))
        );
    }

    #[test]
    fn the_signer_must_be_the_one_responder_id_names() {
        let pki = pki();
        let key = TestKey::derive(TestCurve::P256, b"ocsp responder");
        let certificate = responder(
            &key,
            CA,
            &pki.ca_key,
            testkit::ocsp_responder_extensions(true),
        );
        let der = response(&pki, &key, ResponderName::ByName(RESPONDER));
        assert_eq!(
            verify(&pki, &der, &pki.ca),
            Err(OcspVerifyError::ResponderIdMismatch)
        );
        let impostor = response(&pki, &pki.ca_key, ResponderName::ByName(RESPONDER));
        assert!(matches!(
            verify(&pki, &impostor, &certificate),
            Err(OcspVerifyError::Signature(_))
        ));
    }

    /// A responder certificate valid from `from` to `to`.
    fn responder_valid(
        key: &TestKey,
        issuer_key: &TestKey,
        extensions: Vec<Vec<u8>>,
        from: u8,
        to: u8,
    ) -> OwnedCert {
        OwnedCert::from_der(&testkit::certificate(
            &CertificateSpec {
                serial: RESPONDER_SERIAL,
                subject: RESPONDER,
                issuer: CA,
                not_before: testkit::day(from),
                not_after: testkit::day(to),
                extensions,
            },
            key,
            issuer_key,
        ))
        .expect("responder certificate parses")
    }

    #[test]
    fn a_responder_without_the_ocsp_signing_purpose_is_refused() {
        let pki = pki();
        let key = TestKey::derive(TestCurve::P256, b"ocsp responder");
        let no_check = testkit::extension(
            crate::oids::OCSP_NO_CHECK,
            false,
            &testkit::tlv(testkit::NULL, []),
        );
        let certificate = responder(&key, CA, &pki.ca_key, vec![no_check]);
        let der = response(&pki, &key, ResponderName::ByName(RESPONDER));
        assert_eq!(
            verify(&pki, &der, &certificate),
            Err(OcspVerifyError::UnauthorizedResponder(
                "certificate has no OCSP-signing EKU"
            ))
        );
    }

    #[test]
    fn a_responder_whose_key_usage_forbids_signing_is_refused() {
        let pki = pki();
        let key = TestKey::derive(TestCurve::P256, b"ocsp responder");
        let mut extensions = testkit::ocsp_responder_extensions(true);
        extensions.push(testkit::key_usage(
            testkit::KEY_USAGE_CERT_SIGN_UNUSED,
            testkit::KEY_USAGE_CERT_SIGN,
        ));
        let certificate = responder(&key, CA, &pki.ca_key, extensions);
        let der = response(&pki, &key, ResponderName::ByName(RESPONDER));
        assert_eq!(
            verify(&pki, &der, &certificate),
            Err(OcspVerifyError::UnauthorizedResponder(
                "certificate Key Usage forbids response signing"
            ))
        );
    }

    #[test]
    fn a_responder_expired_at_produced_at_is_refused() {
        let pki = pki();
        let key = TestKey::derive(TestCurve::P256, b"ocsp responder");
        let certificate = responder_valid(
            &key,
            &pki.ca_key,
            testkit::ocsp_responder_extensions(true),
            VALID_FROM,
            EXPIRED_BEFORE_PRODUCED,
        );
        let der = response(&pki, &key, ResponderName::ByName(RESPONDER));
        assert_eq!(
            verify(&pki, &der, &certificate),
            Err(OcspVerifyError::UnauthorizedResponder(
                "certificate was not valid at producedAt"
            ))
        );
    }

    #[test]
    fn a_key_hash_naming_another_key_is_refused() {
        let pki = pki();
        let other = TestKey::derive(TestCurve::P256, b"ocsp other key");
        let der = response(&pki, &pki.ca_key, ResponderName::ByKey(&other));
        assert_eq!(
            verify(&pki, &der, &pki.ca),
            Err(OcspVerifyError::ResponderIdMismatch)
        );
    }

    #[test]
    fn a_response_without_single_responses_is_refused() {
        let pki = pki();
        let mut data = testkit::tlv(testkit::CONTEXT_1, testkit::name(CA));
        data.extend_from_slice(&testkit::generalized_time(testkit::day(PRODUCED)));
        data.extend_from_slice(&testkit::tlv(testkit::SEQUENCE, []));
        let basic = testkit::signed(&testkit::tlv(testkit::SEQUENCE, data), &pki.ca_key);
        let mut bytes = testkit::tlv(
            testkit::OBJECT_IDENTIFIER,
            refineid_cms::oid::known::BASIC_OCSP_RESPONSE.as_bytes(),
        );
        bytes.extend_from_slice(&testkit::tlv(testkit::OCTET_STRING, basic));
        let mut outer = testkit::tlv(testkit::ENUMERATED, [testkit::OCSP_SUCCESSFUL]);
        outer.extend_from_slice(&testkit::tlv(
            testkit::CONTEXT_0,
            testkit::tlv(testkit::SEQUENCE, bytes),
        ));
        let der = testkit::tlv(testkit::SEQUENCE, outer);
        assert!(OcspResponse::parse(&der).is_err());
    }

    #[test]
    fn a_revocation_after_produced_at_is_refused() {
        let pki = pki();
        let der = testkit::ocsp_response(&OcspSpec {
            responder_key: &pki.ca_key,
            responder: ResponderName::ByName(CA),
            issuer: &pki.ca,
            serial: SUBJECT_SERIAL,
            revoked: Some(testkit::day(NEXT_UPDATE)),
            produced_at: testkit::day(PRODUCED),
            this_update: testkit::day(PRODUCED),
            next_update: Some(testkit::day(NEXT_UPDATE)),
            embedded: Vec::new(),
            cert_id: crate::testkit::CertIdAlgorithm::Sha1,
            revocation_reason: None,
            response_extensions: Vec::new(),
        });
        assert!(OcspResponse::parse(&der).is_err());
        let reported = testkit::ocsp_response(&OcspSpec {
            responder_key: &pki.ca_key,
            responder: ResponderName::ByName(CA),
            issuer: &pki.ca,
            serial: SUBJECT_SERIAL,
            revoked: Some(testkit::day(PRODUCED)),
            produced_at: testkit::day(PRODUCED),
            this_update: testkit::day(PRODUCED),
            next_update: Some(testkit::day(NEXT_UPDATE)),
            embedded: Vec::new(),
            cert_id: crate::testkit::CertIdAlgorithm::Sha1,
            revocation_reason: None,
            response_extensions: Vec::new(),
        });
        assert!(matches!(
            verify(&pki, &reported, &pki.ca),
            Ok(CertStatus::Revoked { .. })
        ));
    }

    #[test]
    fn a_certificate_of_another_issuer_with_the_same_serial_does_not_match() {
        let pki = pki();
        let der = response(&pki, &pki.ca_key, ResponderName::ByName(CA));
        let foreign_key = TestKey::derive(TestCurve::P256, b"ocsp foreign ca");
        let namesake = OwnedCert::from_der(&testkit::certificate(
            &spec(SUBJECT_SERIAL, "Test Subject", FOREIGN_CA, Vec::new()),
            &TestKey::derive(TestCurve::P256, b"ocsp namesake"),
            &foreign_key,
        ))
        .expect("namesake parses");
        let parsed = OcspResponse::parse(&der).expect("kit response parses");
        let basic = parsed.basic.expect("successful response");
        let verified =
            VerifiedOcspResponse::verify(&basic, pki.ca.view(), pki.ca.view()).expect("verifies");
        assert!(verified.response_for(pki.subject.view()).is_some());
        assert!(verified.response_for(namesake.view()).is_none());
    }

    #[test]
    fn a_sha_256_cert_id_matches() {
        let pki = pki();
        let der = testkit::ocsp_response(&OcspSpec {
            responder_key: &pki.ca_key,
            responder: ResponderName::ByName(CA),
            issuer: &pki.ca,
            serial: SUBJECT_SERIAL,
            revoked: None,
            produced_at: testkit::day(PRODUCED),
            this_update: testkit::day(PRODUCED),
            next_update: Some(testkit::day(NEXT_UPDATE)),
            embedded: Vec::new(),
            cert_id: testkit::CertIdAlgorithm::Sha256,
            revocation_reason: None,
            response_extensions: Vec::new(),
        });
        assert_eq!(verify(&pki, &der, &pki.ca), Ok(CertStatus::Good));
    }

    #[test]
    fn an_issuer_answering_itself_must_be_valid_at_produced_at() {
        let pki = pki();
        let short_lived = OwnedCert::from_der(&testkit::certificate(
            &CertificateSpec {
                serial: CA_SERIAL,
                subject: CA,
                issuer: CA,
                not_before: testkit::day(VALID_FROM),
                not_after: testkit::day(EXPIRED_BEFORE_PRODUCED),
                extensions: testkit::ca_extensions(),
            },
            &pki.ca_key,
            &pki.ca_key,
        ))
        .expect("CA certificate parses");
        let der = response(&pki, &pki.ca_key, ResponderName::ByName(CA));
        let parsed = OcspResponse::parse(&der).expect("kit response parses");
        let basic = parsed.basic.expect("successful response");
        assert_eq!(
            VerifiedOcspResponse::verify(&basic, short_lived.view(), short_lived.view())
                .map(|_verified| ()),
            Err(OcspVerifyError::UnauthorizedResponder(
                "certificate was not valid at producedAt"
            ))
        );
    }

    #[test]
    fn an_unknown_critical_response_extension_is_refused() {
        let pki = pki();
        let with = |critical: bool| {
            testkit::ocsp_response(&OcspSpec {
                responder_key: &pki.ca_key,
                responder: ResponderName::ByName(CA),
                issuer: &pki.ca,
                serial: SUBJECT_SERIAL,
                revoked: None,
                produced_at: testkit::day(PRODUCED),
                this_update: testkit::day(PRODUCED),
                next_update: Some(testkit::day(NEXT_UPDATE)),
                embedded: Vec::new(),
                cert_id: testkit::CertIdAlgorithm::Sha1,
                revocation_reason: None,
                response_extensions: vec![testkit::extension(
                    crate::oids::CERTIFICATE_POLICIES,
                    critical,
                    &testkit::tlv(testkit::SEQUENCE, []),
                )],
            })
        };
        assert!(OcspResponse::parse(&with(false)).is_ok());
        assert!(OcspResponse::parse(&with(true)).is_err());
    }

    #[test]
    fn responder_id_and_version_are_consumed_whole() {
        let name = testkit::name(CA);
        let by_name = testkit::tlv(testkit::CONTEXT_1, &name);
        assert!(super::OcspHelpers::parse_responder_id(&by_name).is_ok());
        let mut trailing_name = name.clone();
        trailing_name.extend_from_slice(&testkit::tlv(testkit::NULL, []));
        assert!(
            super::OcspHelpers::parse_responder_id(&testkit::tlv(
                testkit::CONTEXT_1,
                trailing_name
            ))
            .is_err()
        );
        let mut trailing_key = testkit::tlv(testkit::OCTET_STRING, KEY_HASH_FILLER);
        trailing_key.extend_from_slice(&testkit::tlv(testkit::NULL, []));
        assert!(
            super::OcspHelpers::parse_responder_id(&testkit::tlv(testkit::CONTEXT_2, trailing_key))
                .is_err()
        );
        let v1 = testkit::tlv(
            testkit::CONTEXT_0,
            testkit::tlv(testkit::INTEGER, [OCSP_V1]),
        );
        assert!(super::OcspHelpers::parse_version(&v1).is_ok());
        let mut trailing = testkit::tlv(testkit::INTEGER, [OCSP_V1]);
        trailing.extend_from_slice(&testkit::tlv(testkit::NULL, []));
        assert!(
            super::OcspHelpers::parse_version(&testkit::tlv(testkit::CONTEXT_0, trailing)).is_err()
        );
    }
}
