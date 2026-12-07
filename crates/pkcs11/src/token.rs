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

//! Slot / token / object model over PC/SC.
//!
//! A FINEID or Estonian eID token exposes one profile object
//! ([`ObjectKind::Profile`],
//! handle [`OBJ_PROFILE`]) declaring that its certificates are readable
//! without a login, the authentication certificate
//! ([`ObjectKind::Certificate`], handle [`OBJ_CERTIFICATE`]), its
//! public key ([`ObjectKind::PublicKey`], handle [`OBJ_PUBLIC_KEY`],
//! for consumers such as p11tool / libp11 that enumerate public
//! keys), its auth private key ([`ObjectKind::PrivateKey`], handle
//! [`OBJ_PRIVATE_KEY`]), dynamic CA certificates read from card silicon
//! and persisted cache ([`ObjectKind::Ca`], handles starting at [`OBJ_CA_BASE`]),
//! and for each CA certificate an NSS trust record ([`ObjectKind::Trust`],
//! the handle range after the CA certificates) that marks it a trust
//! anchor for client authentication and email only, for exactly as
//! long as the CA certificate object itself exists. The profile object
//! is what lets NSS search the certificates and trust records as soon
//! as the card is present rather than after a login.
//! All authentication objects carry the same [`crate::ck::CKA_ID`] so NSS
//! pairs them.
//!
//! The card is opened only for the moment it takes to read the
//! certificate or run a signature, then dropped -- this module never
//! holds a PC/SC handle across PKCS#11 calls, so the desktop CLI
//! shares the reader.

use alloc::collections::BTreeMap;
use std::io::Write as _;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use refineid_apdu::{Aid, CardTransport, StatusWord};
#[cfg(feature = "pin-change")]
use refineid_auth::PinManageOps as _;
use refineid_auth::{
    AuthError, CardPinParameters, CredentialRole, FlooredCredential, PasswordLengthRange,
    PinOps as _, PinReferenceScheme, PinSlot, PinStatus, RetryFloorRefusal, VerifyOutcome,
    check_retry_floor_with_scheme, pin1_status_permits_reusable_cache,
};
use refineid_cms::container::{EcdsaP384, RsaPkcs1Sha256, Signature};
use refineid_cms::x509::{
    Certificate, EcCurve, Name, OwnedCert, PublicKeyAlgorithm, SpkiDer, extract_rsa_public_key,
};
use refineid_digest::{
    Md5, SHA256_LEN, SHA384_LEN, SHA512_LEN, Sha1, Sha224, Sha256, Sha384, Sha512,
};
use refineid_pcsc::{PcscBackend, ReaderAccessCap, ReaderBackend as _, ReaderId};
use refineid_pkcs15::{
    ApplicationLabel, CertSlot, ESTONIAN_EID_APPLICATION_LABEL, KeyReference, ObjectIdentifier,
    Pkcs15Error, Pkcs15Ops as _, Pkcs15Path, TokenInfo, TokenSerial, derive_printed_serial,
    render_token_serial,
};

use refineid_remote::{
    DisplayText, RemoteKeyProfile, RemoteOperationError, RemoteSignatureAlgorithm, SignatureRequest,
};

use crate::pin::PinBytes;
use crate::pin_cache::PinSafetyCache;
use crate::remote::{REMOTE_SIGN_DEADLINE, RemoteSignError, RemoteTokenSource, SessionCertificate};
use crate::slot_kind::{RemoteSlotId, SlotKind};

use crate::ck::CKR_PIN_LEN_RANGE;
use crate::ck::{
    CK_CERTIFICATE_CATEGORY_AUTHORITY, CK_CERTIFICATE_CATEGORY_TOKEN_USER, CK_FALSE, CK_TRUE,
    CKA_ALWAYS_AUTHENTICATE, CKA_ALWAYS_SENSITIVE, CKA_CERTIFICATE_CATEGORY, CKA_CERTIFICATE_TYPE,
    CKA_CLASS, CKA_DECRYPT, CKA_DERIVE, CKA_EC_PARAMS, CKA_EC_POINT, CKA_ENCRYPT, CKA_EXTRACTABLE,
    CKA_ID, CKA_ISSUER, CKA_KEY_TYPE, CKA_LABEL, CKA_LOCAL, CKA_MODIFIABLE, CKA_MODULUS,
    CKA_MODULUS_BITS, CKA_NEVER_EXTRACTABLE, CKA_NSS_CERT_MD5_HASH, CKA_NSS_CERT_SHA1_HASH,
    CKA_NSS_TRUST_CLIENT_AUTH, CKA_NSS_TRUST_CODE_SIGNING, CKA_NSS_TRUST_EMAIL_PROTECTION,
    CKA_NSS_TRUST_SERVER_AUTH, CKA_NSS_TRUST_STEP_UP_APPROVED, CKA_PRIVATE, CKA_PROFILE_ID,
    CKA_PUBLIC_EXPONENT, CKA_SENSITIVE, CKA_SERIAL_NUMBER, CKA_SIGN, CKA_SIGN_RECOVER, CKA_SUBJECT,
    CKA_TOKEN, CKA_TRUSTED, CKA_UNWRAP, CKA_VALUE, CKA_VERIFY, CKA_VERIFY_RECOVER, CKA_WRAP,
    CKC_X_509, CKK_EC, CKK_RSA, CKO_CERTIFICATE, CKO_NSS_TRUST, CKO_PRIVATE_KEY, CKO_PROFILE,
    CKO_PUBLIC_KEY, CKP_PUBLIC_CERTIFICATES_TOKEN, CKR_DATA_INVALID, CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR, CKR_MECHANISM_INVALID, CKR_OK, CKR_PIN_EXPIRED, CKR_PIN_INCORRECT,
    CKR_PIN_LOCKED, CKR_SIGNATURE_INVALID, CKR_SIGNATURE_LEN_RANGE, CKR_USER_NOT_LOGGED_IN,
    CKT_NSS_MUST_VERIFY_TRUST, CKT_NSS_TRUSTED_DELEGATOR, CkAttributeType, CkBbool, CkObjectHandle,
    CkRv, CkTrust, CkUlong,
};
use crate::sign::{
    CardSignInput, DigestInfoHash, ECDSA_P384_SIGNATURE_BYTES, Mechanism, RSA3072_MODULUS_BITS,
    RSA3072_SIGNATURE_BYTES, parse_digest_info, reject_degenerate_digest, sign_with_card,
};

/// Object handle for the authentication certificate. Fixed for the
/// process; the session's slot disambiguates which card it belongs
/// to. Non-zero (0 is [`crate::ck::CK_INVALID_HANDLE`]).
pub const OBJ_CERTIFICATE: CkObjectHandle = 1;
/// Object handle for the authentication private key. Fixed for the
/// process; shares [`CKA_ID`] with the certificate so NSS pairs them.
pub const OBJ_PRIVATE_KEY: CkObjectHandle = 2;
/// Object handle for the authentication public key, derived from the
/// certificate SPKI. Shares [`CKA_ID`] with the other two objects.
pub const OBJ_PUBLIC_KEY: CkObjectHandle = 3;
/// Object handle for the token's one profile object
/// ([`ObjectKind::Profile`]). Fixed for the process; the object is a
/// constant of the module, not of the card.
pub const OBJ_PROFILE: CkObjectHandle = 4;
/// Base object handle for on-card and persisted CA certificates.
/// Subsequent CA certificates receive sequential handles: `OBJ_CA_BASE + index`.
/// The range is [`MAX_CA_OBJECTS`] wide; the NSS trust record of the CA
/// certificate at `index` follows it at
/// `OBJ_CA_BASE + MAX_CA_OBJECTS + index`, so a trust record's handle
/// names its certificate by the same index.
pub const OBJ_CA_BASE: CkObjectHandle = 5;
/// The CA certificate slots this module reads from the card, in the
/// order they are read: the issuing CA (EF.4336), then the root
/// (EF.4334).
const ON_CARD_CA_SLOTS: &[CertSlot] = &[CertSlot::IssuingCaEcc, CertSlot::RootCa];
/// The most CA certificate objects one token carries: the persisted
/// cache's bound plus the slots read from the card.
/// [`RefinedTrustStore`] holds no more, which keeps every
/// [`ObjectKind::Ca`] handle inside its range and every
/// [`ObjectKind::Trust`] handle inside the range that follows.
const MAX_CA_OBJECTS: usize = MAX_CA_CERTS + ON_CARD_CA_SLOTS.len();
/// One past the last handle offset, from [`OBJ_CA_BASE`], of a trust
/// record: the CA certificate range and the trust range together.
const CA_AND_TRUST_HANDLE_OFFSETS: usize = MAX_CA_OBJECTS * 2;
/// The handle range one raised token occupies. Each token the module
/// raises takes the next range, so a handle of a withdrawn token
/// names no object of the token that replaced it.
const TOKEN_HANDLE_SPACE: CkObjectHandle = 1 << 16;

/// Fixed human-readable token / object label used when the card's
/// certificate carries no usable common name. NSS shows it in the
/// certificate-selection UI.
const DEFAULT_LABEL: &str = "FINEID";

/// ASN.1 DER tag for `INTEGER` (X.690 s8.3; universal 2). Used to
/// rebuild the [`CKA_SERIAL_NUMBER`] TLV from the parsed value bytes.
const DER_TAG_INTEGER: u8 = 0x02;
/// ASN.1 DER tag for `OCTET STRING` (X.690 s8.7; universal 4). Wraps
/// the SEC1 point for [`CKA_EC_POINT`].
const DER_TAG_OCTET_STRING: u8 = 0x04;
/// X.690 s8.1.3.5 long-form length marker: a length octet with bit 8
/// set introduces long-form length. Values below it are short-form
/// (the length is the octet itself).
const DER_SHORT_FORM_LIMIT: usize = 0x80;
/// X.690 s8.1.3.5 long-form prefix for a length encoded in one
/// subsequent octet (`0x80 | 1`).
const DER_LONG_FORM_ONE_OCTET: u8 = 0x81;
/// X.690 s8.1.3.5 long-form prefix for a length encoded in two
/// subsequent octets (`0x80 | 2`).
const DER_LONG_FORM_TWO_OCTETS: u8 = 0x82;

/// ASN.1 `DigestInfo` prefix for SHA-256 (RFC 8017 s9.2 note 1):
/// `SEQUENCE { SEQUENCE { OID 2.16.840.1.101.3.4.2.1, NULL },
/// OCTET STRING (32) }` minus the hash bytes. `CKM_RSA_PKCS`
/// callers pass `DigestInfo || hash` -- the same input shape the
/// sign path takes to the card.
const DIGEST_INFO_SHA256_PREFIX: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

/// DER encoding of the ANSI X9.62 named-curve OID for secp384r1 /
/// NIST P-384 (`1.3.132.0.34`): `OBJECT IDENTIFIER` TLV. This is the
/// value NSS expects for [`CKA_EC_PARAMS`] on the ECC FINEID card
/// (RFC 5480 s2.1.1; SEC2 v2 s2.6.1).
const EC_PARAMS_SECP384R1: [u8; 7] = [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22];

/// Which of the token's objects an attribute query refers to.
///
/// HARD LIMIT: the token claims exactly one profile,
/// [`CKP_PUBLIC_CERTIFICATES_TOKEN`], through [`Self::Profile`]. Never
/// add a second `CKO_PROFILE` object, and never one answering
/// `CKA_PROFILE_ID` = `CKP_AUTHENTICATION_TOKEN`: that profile invites
/// a client to log in proactively, and a PIN prompt must appear only
/// when a TLS handshake actually needs the key, never at browser
/// startup. The public-certificates profile asserts nothing about the
/// key or the login; it only says the certificates are readable
/// without one, which they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    /// The X.509 authentication certificate ([`CKO_CERTIFICATE`]).
    Certificate,
    /// The authentication public key ([`CKO_PUBLIC_KEY`]), from the
    /// certificate SPKI.
    PublicKey,
    /// The authentication private key ([`CKO_PRIVATE_KEY`]).
    PrivateKey,
    /// The profile object ([`CKO_PROFILE`]) claiming
    /// [`CKP_PUBLIC_CERTIFICATES_TOKEN`]: the token's certificates
    /// are readable without a login. Built from specification
    /// constants alone, so it exists on every token the module raises,
    /// local or phone-served, whatever the card carries.
    Profile,
    /// Dynamic CA certificate object at index `usize`.
    Ca(usize),
    /// The NSS trust record ([`CKO_NSS_TRUST`]) of the CA certificate
    /// at index `usize`; exists exactly when that [`Self::Ca`] does.
    Trust(usize),
}

/// A handle offset for a CA certificate or trust index; an index no
/// handle can carry saturates to a handle that names nothing.
fn handle_offset(index: usize) -> CkObjectHandle {
    CkObjectHandle::try_from(index).unwrap_or(CkObjectHandle::MAX)
}

impl ObjectKind {
    /// Resolve an object handle to its kind, or `None` when the
    /// handle names no valid object range this token exposes.
    #[must_use]
    pub(crate) fn from_handle(handle: CkObjectHandle) -> Option<Self> {
        match handle {
            OBJ_CERTIFICATE => Some(Self::Certificate),
            OBJ_PRIVATE_KEY => Some(Self::PrivateKey),
            OBJ_PUBLIC_KEY => Some(Self::PublicKey),
            OBJ_PROFILE => Some(Self::Profile),
            h if h >= OBJ_CA_BASE => {
                let offset = usize::try_from(h - OBJ_CA_BASE).ok()?;
                match offset {
                    o if o < MAX_CA_OBJECTS => Some(Self::Ca(o)),
                    o if o < CA_AND_TRUST_HANDLE_OFFSETS => Some(Self::Trust(o - MAX_CA_OBJECTS)),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// The object handle for this kind.
    #[must_use]
    pub(crate) fn handle(self) -> CkObjectHandle {
        match self {
            Self::Certificate => OBJ_CERTIFICATE,
            Self::PrivateKey => OBJ_PRIVATE_KEY,
            Self::PublicKey => OBJ_PUBLIC_KEY,
            Self::Profile => OBJ_PROFILE,
            Self::Ca(idx) => OBJ_CA_BASE.saturating_add(handle_offset(idx)),
            Self::Trust(idx) => {
                OBJ_CA_BASE.saturating_add(handle_offset(idx.saturating_add(MAX_CA_OBJECTS)))
            }
        }
    }
}

/// Result of an attribute lookup: either a borrowed slice from certificate
/// or token metadata, an inlined scalar byte buffer, or a marker that the
/// attribute exists but is sensitive (the private key's [`CKA_VALUE`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttrValue<'a> {
    /// Borrowed slice from certificate / key DER or token metadata.
    Borrowed(&'a [u8]),
    /// Inlined scalar bytes (for [`CkUlong`], [`CkBbool`]) with zero heap allocations.
    Inline([u8; 8], usize),
    /// The attribute exists but its value is sensitive and withheld.
    Sensitive,
}

impl AttrValue<'_> {
    /// Borrow the underlying attribute bytes if available.
    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Borrowed(slice) => Some(slice),
            Self::Inline(buf, len) => Some(&buf[..*len]),
            Self::Sensitive => None,
        }
    }
}

/// Length of the Estonian isikukood: eleven ASCII digits.
const ISIKUKOOD_CHARS: usize = 11;
/// Length of the Finnish SATU/PEUIN: eight digits and a check character.
const PEUIN_CHARS: usize = 9;
/// Digits the Finnish SATU/PEUIN carries before its check character.
const PEUIN_DIGITS: usize = 8;
/// Prefix ETSI EN 319 412-1 section 5.1.3 gives a natural person's
/// `serialNumber`: `PNO` (personal number), the ISO 3166-1 country code
/// `EE`, and a hyphen (NAT-5.1.3-02, NAT-5.1.3-03).
const SERIAL_NUMBER_PREFIX_ESTONIA: &str = "PNOEE-";

/// The holder's personal code, as the certificate subject states it.
///
/// A value exists only as the result of
/// [`PersonalCode::from_serial_number`] or
/// [`PersonalCode::from_subject_common_name`], so the predicate is
/// checked once at the certificate border.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PersonalCode(String);

impl PersonalCode {
    /// Take the code from the subject `serialNumber` attribute, the
    /// authoritative carrier: Estonian certificates write `PNOEE-` and
    /// the eleven-digit isikukood, Finnish certificates write the
    /// nine-character SATU/PEUIN directly. A `PNOEE-` prefix admits
    /// only an eleven-digit isikukood; returns `None` for any other
    /// shape, so the common name remains the fallback.
    fn from_serial_number(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        if let Some(code) = trimmed.strip_prefix(SERIAL_NUMBER_PREFIX_ESTONIA) {
            Self::is_isikukood(code).then(|| Self(code.to_owned()))
        } else {
            Self::from_code(trimmed)
        }
    }

    /// Take the last identifier of the subject common name, for a
    /// certificate whose `serialNumber` carries no holder code.
    ///
    /// The Estonian form separates surname, given names and code with
    /// commas (`SN,GN,CODE`, GED24035 section 9); the FINEID form uses
    /// spaces (`SN GN CODE`, DVV S1 v4.0). Its code is the SATU/PEUIN,
    /// not the eleven-character HETU (PIC).
    fn from_subject_common_name(common_name: &str) -> Option<Self> {
        let trimmed = common_name.trim_end_matches([',', ' ']);
        Self::from_code(trimmed.rsplit([',', ' ']).next()?)
    }

    /// Eleven ASCII digits (Estonian isikukood).
    fn is_isikukood(code: &str) -> bool {
        let bytes = code.as_bytes();
        bytes.len() == ISIKUKOOD_CHARS && bytes.iter().all(u8::is_ascii_digit)
    }

    /// Eight ASCII digits followed by one ASCII alphanumeric check
    /// character (Finnish SATU/PEUIN).
    fn is_peuin(code: &str) -> bool {
        let bytes = code.as_bytes();
        match bytes.split_last() {
            Some((check, digits)) => {
                bytes.len() == PEUIN_CHARS
                    && digits.len() == PEUIN_DIGITS
                    && digits.iter().all(u8::is_ascii_digit)
                    && check.is_ascii_alphanumeric()
            }
            None => false,
        }
    }

    /// The two printed forms: eleven ASCII digits (Estonian isikukood)
    /// or eight digits and an ASCII alphanumeric check character
    /// (Finnish SATU/PEUIN).
    fn from_code(code: &str) -> Option<Self> {
        (Self::is_isikukood(code) || Self::is_peuin(code)).then(|| Self(code.to_owned()))
    }

    /// The code as the subject writes it.
    fn into_string(self) -> String {
        self.0
    }
}

/// A parsed and verified CA certificate object on the token, with the
/// digests of its DER that its NSS trust record carries.
#[derive(Debug, Clone)]
pub struct CaObject {
    cert: OwnedCert,
    /// [`CKA_ID`]: SHA-1 of the SPKI DER.
    id: Sha1,
    label: String,
    serial_der: Vec<u8>,
    /// [`CKA_NSS_CERT_SHA1_HASH`]: SHA-1 of the whole certificate DER.
    der_sha1: Sha1,
    /// [`CKA_NSS_CERT_MD5_HASH`]: MD5 of the whole certificate DER, a
    /// lookup key NSS carries on every trust record and nothing more.
    der_md5: Md5,
}

/// `commonName` OID (X.520, 2.5.4.3).
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// `serialNumber` OID (X.520, 2.5.4.5).
const OID_SERIAL_NUMBER: &[u8] = &[0x55, 0x04, 0x05];

fn extract_dn_attribute(name: &Name<'_>, wanted_oid: &[u8]) -> Option<String> {
    use spki::der::asn1::AnyRef;
    use spki::der::{Decode as _, Reader as _, SliceReader, Tag, Tagged as _};

    let name = AnyRef::from_der(name.as_der()).ok()?;
    if name.tag() != Tag::Sequence {
        return None;
    }
    let mut rdns = SliceReader::new(name.value()).ok()?;
    while !rdns.is_finished() {
        let rdn = AnyRef::from_der(rdns.tlv_bytes().ok()?).ok()?;
        if rdn.tag() != Tag::Set {
            continue;
        }
        let mut atvs = SliceReader::new(rdn.value()).ok()?;
        while !atvs.is_finished() {
            let atv = AnyRef::from_der(atvs.tlv_bytes().ok()?).ok()?;
            if atv.tag() != Tag::Sequence {
                continue;
            }
            let mut fields = SliceReader::new(atv.value()).ok()?;
            let oid = AnyRef::from_der(fields.tlv_bytes().ok()?).ok()?;
            let val = AnyRef::from_der(fields.tlv_bytes().ok()?).ok()?;
            if oid.tag() == Tag::ObjectIdentifier && oid.value() == wanted_oid {
                match val.tag() {
                    Tag::Utf8String => {
                        return core::str::from_utf8(val.value()).ok().map(String::from);
                    }
                    Tag::PrintableString | Tag::Ia5String | Tag::TeletexString => {
                        return val
                            .value()
                            .iter()
                            .all(u8::is_ascii)
                            .then(|| String::from_utf8_lossy(val.value()).into_owned());
                    }
                    _ => {}
                }
            }
        }
    }
    None
}

fn extract_common_name(name: &Name<'_>) -> Option<String> {
    extract_dn_attribute(name, OID_COMMON_NAME)
}

impl CaObject {
    pub(crate) fn new(cert: OwnedCert) -> Self {
        let view = cert.view();
        let label =
            extract_common_name(&view.subject).unwrap_or_else(|| "CA Certificate".to_owned());
        let id = Sha1::of(view.spki.as_der());
        let serial_der = der_integer(view.serial_der.as_bytes());
        let der_sha1 = Sha1::of(cert.as_der());
        let der_md5 = Md5::of(cert.as_der());
        Self {
            cert,
            id,
            label,
            serial_der,
            der_sha1,
            der_md5,
        }
    }

    #[must_use]
    pub(crate) fn id_bytes(&self) -> &[u8] {
        self.id.as_bytes()
    }

    #[must_use]
    pub(crate) fn label_bytes(&self) -> &[u8] {
        self.label.as_bytes()
    }

    #[must_use]
    pub(crate) fn serial_der(&self) -> &[u8] {
        &self.serial_der
    }

    #[must_use]
    pub(crate) fn der_sha1_bytes(&self) -> &[u8] {
        self.der_sha1.as_bytes()
    }

    #[must_use]
    pub(crate) fn der_md5_bytes(&self) -> &[u8] {
        self.der_md5.as_bytes()
    }
}

/// An invariant-preserving trust store that guarantees:
/// 1. Zero duplicate certificates (enforced at insertion by DER comparison).
/// 2. Stable discovery order and sequential handle indexing (`OBJ_CA_BASE + index`).
/// 3. Total operations — no indexing panics, no out-of-bounds states.
/// 4. At most [`MAX_CA_OBJECTS`] certificates, so every index has a
///    certificate handle and a trust handle in their ranges; a
///    certificate offered to a full store is not admitted. The two
///    sources are each bounded below that: the persisted cache by
///    [`MAX_CA_CERTS`], the card by [`ON_CARD_CA_SLOTS`].
#[derive(Debug, Default, Clone)]
pub struct RefinedTrustStore {
    distinct_anchors: Vec<CaObject>,
}

impl RefinedTrustStore {
    /// Construct a store from an initial set of distinct CA objects.
    #[expect(
        dead_code,
        reason = "constructor for distinct CA sets used in tests and custom initialization"
    )]
    #[must_use]
    pub fn new(initial: impl IntoIterator<Item = CaObject>) -> Self {
        let mut store = Self {
            distinct_anchors: Vec::new(),
        };
        for obj in initial {
            store.push_anchor(obj);
        }
        store
    }

    /// Total, infallible prepending that preserves uniqueness by construction.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "prepends anchors for tests and dynamic updates")
    )]
    pub fn prepend_anchor(&mut self, anchor: CaObject) {
        if self.contains(&anchor.cert) || self.is_full() {
            return;
        }
        let mut updated = Vec::with_capacity(self.distinct_anchors.len().saturating_add(1));
        updated.push(anchor);
        updated.extend(core::mem::take(&mut self.distinct_anchors));
        self.distinct_anchors = updated;
    }

    /// Append an anchor if not already present and the store has room.
    pub fn push_anchor(&mut self, anchor: CaObject) {
        if self.contains(&anchor.cert) || self.is_full() {
            return;
        }
        self.distinct_anchors.push(anchor);
    }

    /// Whether the store holds [`MAX_CA_OBJECTS`] certificates.
    #[must_use]
    fn is_full(&self) -> bool {
        self.distinct_anchors.len() >= MAX_CA_OBJECTS
    }

    /// Check if a certificate is present in the store.
    #[must_use]
    pub fn contains(&self, cert: &OwnedCert) -> bool {
        self.distinct_anchors
            .iter()
            .any(|existing| existing.cert.as_der() == cert.as_der())
    }

    /// Number of distinct CA certificates in the store.
    #[cfg_attr(not(test), allow(dead_code))]
    #[must_use]
    pub fn len(&self) -> usize {
        self.distinct_anchors.len()
    }

    /// Whether the store is empty.
    #[cfg_attr(not(test), allow(dead_code))]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.distinct_anchors.is_empty()
    }

    /// Safe, total lookup by index.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&CaObject> {
        self.distinct_anchors.get(index)
    }

    /// Iterate over distinct CA certificates.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn iter(&self) -> core::slice::Iter<'_, CaObject> {
        self.distinct_anchors.iter()
    }
}

/// Strongly typed key material parsed from the card profile certificate SPKI.
#[derive(Debug, Clone)]
pub enum TokenKeyMaterial {
    Rsa {
        modulus: Vec<u8>,
        modulus_bits: CkUlong,
        public_exponent: Vec<u8>,
    },
    Ec {
        params: &'static [u8],
        point: Vec<u8>,
    },
}

impl TokenKeyMaterial {
    fn extract(spki: &SpkiDer<'_>) -> Result<Self, CkRv> {
        match spki.algorithm() {
            PublicKeyAlgorithm::Rsa { modulus_bits } => {
                let public = extract_rsa_public_key(spki.as_der()).ok_or(CKR_DEVICE_ERROR)?;
                let bits = CkUlong::try_from(modulus_bits).map_err(|_| CKR_DEVICE_ERROR)?;
                Ok(Self::Rsa {
                    modulus: public.modulus.as_bytes().to_vec(),
                    modulus_bits: bits,
                    public_exponent: public.exponent.as_bytes().to_vec(),
                })
            }
            PublicKeyAlgorithm::Ec(EcCurve::Secp384r1) => {
                let point = spki.ec_public_key_point().ok_or(CKR_DEVICE_ERROR)?;
                Ok(Self::Ec {
                    params: &EC_PARAMS_SECP384R1,
                    point: der_octet_string(point.as_bytes()),
                })
            }
            PublicKeyAlgorithm::Ec(_) | PublicKeyAlgorithm::Other => Err(CKR_DEVICE_ERROR),
        }
    }

    #[must_use]
    pub(crate) const fn key_type(&self) -> CkUlong {
        match self {
            Self::Rsa { .. } => CKK_RSA,
            Self::Ec { .. } => CKK_EC,
        }
    }

    #[must_use]
    pub(crate) const fn mechanism(&self) -> Mechanism {
        match self {
            Self::Rsa { .. } => Mechanism::RsaPkcs,
            Self::Ec { .. } => Mechanism::Ecdsa,
        }
    }
}

/// An NSS trust level this token asserts for one purpose; the two of
/// NSS's levels this module ever answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NssTrustLevel {
    /// [`CKT_NSS_TRUSTED_DELEGATOR`]: an anchor; certificates the CA
    /// issued are trusted for the purpose.
    TrustedDelegator,
    /// [`CKT_NSS_MUST_VERIFY_TRUST`]: nothing asserted; a chain must
    /// reach some other anchor. Not a distrust (that would be
    /// [`crate::ck::CKT_NSS_NOT_TRUSTED`]).
    MustVerifyTrust,
}

impl NssTrustLevel {
    /// The `CK_TRUST` value NSS reads.
    const fn ck_trust(self) -> CkTrust {
        match self {
            Self::TrustedDelegator => CKT_NSS_TRUSTED_DELEGATOR,
            Self::MustVerifyTrust => CKT_NSS_MUST_VERIFY_TRUST,
        }
    }
}

/// What a token asserts about a CA certificate, per NSS purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NssTrustRecord {
    /// [`CKA_NSS_TRUST_SERVER_AUTH`].
    server_auth: NssTrustLevel,
    /// [`CKA_NSS_TRUST_CLIENT_AUTH`].
    client_auth: NssTrustLevel,
    /// [`CKA_NSS_TRUST_CODE_SIGNING`].
    code_signing: NssTrustLevel,
    /// [`CKA_NSS_TRUST_EMAIL_PROTECTION`].
    email_protection: NssTrustLevel,
}

/// The trust every CA certificate on this token carries: an anchor for
/// the holder's own uses of the card, TLS client authentication and
/// email, and no assertion for the purposes the card has nothing to
/// do with, TLS server authentication and code signing. The DVV roots
/// are in no Mozilla-derived root store, and this token does not add
/// them to one: a web site chaining to the DVV root stays unverified.
///
/// In NSS's own flags (`lib/pki/certificate.c`,
/// `nssTrust_ToCERTCertTrust`) the record reads as trusted client CA
/// for TLS and trusted CA for email, which `certutil -L` prints as the
/// trust string `T,C,`.
const CARD_CA_TRUST: NssTrustRecord = NssTrustRecord {
    server_auth: NssTrustLevel::MustVerifyTrust,
    client_auth: NssTrustLevel::TrustedDelegator,
    code_signing: NssTrustLevel::MustVerifyTrust,
    email_protection: NssTrustLevel::TrustedDelegator,
};

/// What authenticates the holder before the authentication key signs.
///
/// The token reports the answer twice, and both reports follow from
/// this one value: as [`crate::ck::CKF_LOGIN_REQUIRED`] in its token
/// information ("there are some cryptographic functions that a user
/// MUST be logged in to perform", PKCS#11 v3.1 section 3.2 table 6)
/// and as the private key's [`CKA_PRIVATE`] ("a user may not access
/// the object until the user has been authenticated to the token",
/// section 4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyGate {
    /// `C_Login` on this computer: the card verifies the PIN1 the
    /// login carried, and each signature presents it again. The key
    /// is a private object.
    Login,
    /// The paired phone holding the card: it verifies PIN 1 itself
    /// and asks the holder on its own screen for each signature, so
    /// no login on this computer gates the key. The key is a public
    /// object, and the token requires no login.
    Device,
}

/// Card-published ISO/IEC 7816-15 directory parameters for an
/// authentication credential discovered from EF.DIR -> EF.ODF ->
/// EF.CDF + EF.PrKDF + EF.AOD.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DirectoryAuthProfile {
    application_aid: Aid,
    auth_key_reference: KeyReference,
    aod_path: Pkcs15Path,
    pin1_auth_id: ObjectIdentifier,
    pin1: CardPinParameters,
}

impl DirectoryAuthProfile {
    pub(crate) const fn new(
        application_aid: Aid,
        auth_key_reference: KeyReference,
        aod_path: Pkcs15Path,
        pin1_auth_id: ObjectIdentifier,
        pin1: CardPinParameters,
    ) -> Self {
        Self {
            application_aid,
            auth_key_reference,
            aod_path,
            pin1_auth_id,
            pin1,
        }
    }

    /// Card-published application identifier selected for PIN and signing
    /// commands.
    pub(crate) const fn application_aid(&self) -> &Aid {
        &self.application_aid
    }

    /// Authentication private-key reference from EF.PrKDF for MSE:Set.
    pub(crate) const fn auth_key_reference(&self) -> KeyReference {
        self.auth_key_reference
    }

    /// EF.AOD path from EF.ODF, re-read live before credential APDUs.
    pub(crate) const fn aod_path(&self) -> &Pkcs15Path {
        &self.aod_path
    }

    /// Authentication-object identifier (`authId`) linking the
    /// authentication private key to its PIN1 record in EF.AOD.
    pub(crate) const fn pin1_auth_id(&self) -> &ObjectIdentifier {
        &self.pin1_auth_id
    }

    /// Exact EF.AOD PIN1 parameters (`pwdReference`, length range,
    /// `storedLength`, `padChar`) discovered from the card.
    pub(crate) const fn pin1(&self) -> CardPinParameters {
        self.pin1
    }
}

/// How a local card session selects its application, resolves PIN1
/// parameters, and addresses its authentication private key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CardSessionProfile {
    /// FINEID citizen or organizational card: standard PKCS#15 AID,
    /// counter-safe scheme probe, and FINEID key reference.
    Fineid,
    /// ISO/IEC 7816-15 directory-discovered card (such as Estonian eID):
    /// card-published AID, EF.AOD path and PIN1 parameters re-confirmed
    /// live before every credential APDU, and EF.PrKDF key reference.
    Directory(DirectoryAuthProfile),
}

impl CardSessionProfile {
    /// Fixed credential numbering when directory discovery identified one.
    pub(crate) const fn pin_scheme(&self) -> Option<PinReferenceScheme> {
        match self {
            Self::Fineid => None,
            Self::Directory(profile) => Some(profile.pin1().scheme()),
        }
    }

    /// Card-published PIN1 digit-length bounds when directory discovery
    /// read EF.AOD.
    pub(crate) const fn pin1_length_range(&self) -> Option<PasswordLengthRange> {
        match self {
            Self::Fineid => None,
            Self::Directory(profile) => Some(profile.pin1().lengths()),
        }
    }
}

/// The token objects, parsed from the card's authentication
/// certificate and cached per slot while the same card stays present.
#[derive(Debug, Clone)]
pub struct TokenObjects {
    /// The parsed leaf authentication certificate.
    auth_cert: OwnedCert,
    /// [`CKA_ID`]: SHA-1 of the SPKI DER, shared by cert and key.
    auth_cert_id: Sha1,
    /// Human-readable label for [`CKA_LABEL`]: the holder's personal
    /// code from the common name, else the common name, else
    /// [`DEFAULT_LABEL`].
    auth_cert_label: String,
    /// Pre-encoded serial number DER INTEGER for the authentication certificate.
    auth_cert_serial_der: Vec<u8>,
    /// The identifier printed on the card body, reported in
    /// `CK_TOKEN_INFO.serialNumber`: the Estonian document number
    /// from EF.5007 / EF.D003, or the plastic-printed serial
    /// [`derive_printed_serial`] extracts from EF.TokenInfo (the
    /// form a citizen can check against the card body), falling back
    /// to the full rendered serial [`render_token_serial`] returns;
    /// empty when the card reports none.
    token_serial: String,
    /// Key-type specific material extracted and validated from the SPKI.
    key_material: TokenKeyMaterial,
    /// Intermediate and root CA certificate store.
    ca_store: RefinedTrustStore,
    /// What authenticates the holder before the key signs.
    key_gate: KeyGate,
    /// Card session profile (FINEID or ISO/IEC 7816-15 directory-discovered).
    session_profile: CardSessionProfile,
    /// Which raised token these objects belong to; its handles are
    /// offset by this many [`TOKEN_HANDLE_SPACE`]s.
    generation: CkObjectHandle,
}

/// Encode a [`CkUlong`] attribute value into an inline zero-allocation buffer.
#[expect(
    clippy::host_endian_bytes,
    reason = "PKCS#11 CK_ULONG attribute values live in caller memory as a native-endian machine word; NSS reads them back as CK_ULONG, so the on-wire bytes must match the host byte order, not a fixed endianness"
)]
fn ulong_attr(value: CkUlong) -> AttrValue<'static> {
    let bytes = value.to_ne_bytes();
    let mut buf = [0u8; 8];
    buf[..bytes.len()].copy_from_slice(&bytes);
    AttrValue::Inline(buf, bytes.len())
}

/// Encode a [`CkBbool`] attribute value into an inline zero-allocation buffer.
fn bool_attr(value: CkBbool) -> AttrValue<'static> {
    let mut buf = [0u8; 8];
    buf[0] = value;
    AttrValue::Inline(buf, 1)
}

/// Number of bits per byte used for length shifts.
const BITS_PER_BYTE: u32 = 8;
/// Mask to extract a single low byte from an integer.
const BYTE_MASK: usize = 0xFF;

/// Append a DER length for `len` to `out` (X.690 s8.1.3). Handles the
/// short form and one/two-octet long forms; every value this module
/// encodes is far below 65536 bytes.
fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < DER_SHORT_FORM_LIMIT {
        if let Ok(short) = u8::try_from(len) {
            out.push(short);
        }
    } else if let Ok(one) = u8::try_from(len) {
        out.push(DER_LONG_FORM_ONE_OCTET);
        out.push(one);
    } else {
        let high =
            u8::try_from((len.checked_shr(BITS_PER_BYTE).unwrap_or(0)) & BYTE_MASK).unwrap_or(0);
        let low = u8::try_from(len & BYTE_MASK).unwrap_or(0);
        out.push(DER_LONG_FORM_TWO_OCTETS);
        out.push(high);
        out.push(low);
    }
}

/// Rebuild a DER `INTEGER` TLV from the certificate's serial value
/// bytes (`Certificate::serial_der` yields the INTEGER contents only,
/// no tag/length). NSS matches [`CKA_SERIAL_NUMBER`] against the full
/// TLV.
fn der_integer(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len().saturating_add(2));
    out.push(DER_TAG_INTEGER);
    push_der_len(&mut out, value.len());
    out.extend_from_slice(value);
    out
}

/// Wrap a SEC1 EC point in a DER `OCTET STRING` TLV for [`CKA_EC_POINT`]
/// per PKCS#11 v2.40 s2.3.4.
fn der_octet_string(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len().saturating_add(2));
    out.push(DER_TAG_OCTET_STRING);
    push_der_len(&mut out, value.len());
    out.extend_from_slice(value);
    out
}

/// Reject empty byte slices by mapping them to `None`.
fn non_empty(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.is_empty() { None } else { Some(bytes) }
}

/// Attribute lookup for the profile object ([`ObjectKind::Profile`]):
/// a public, unmodifiable token object of class [`CKO_PROFILE`] whose
/// [`CKA_PROFILE_ID`] is [`CKP_PUBLIC_CERTIFICATES_TOKEN`] (PKCS#11
/// v3.0 base specification s4.14). It reads nothing from the card, so
/// every token answers it the same way.
///
/// NSS searches the profile objects of a token as soon as it is
/// present, before any login, with a template of [`CKA_TOKEN`] true and
/// [`CKA_CLASS`] `CKO_PROFILE`, and reads each one's `CKA_PROFILE_ID`
/// (`lib/pk11wrap/pk11slot.c`, `PK11_InitToken` and
/// `pk11_ReadProfileList`); finding this profile makes the token
/// friendly (`PK11_IsFriendly`), so its certificate and trust objects
/// are searched without waiting for a login (`lib/dev/devutil.c`,
/// `search_for_objects`).
fn profile_attribute(attr: CkAttributeType) -> Option<AttrValue<'static>> {
    match attr {
        CKA_CLASS => Some(ulong_attr(CKO_PROFILE)),
        CKA_PROFILE_ID => Some(ulong_attr(CKP_PUBLIC_CERTIFICATES_TOKEN)),
        CKA_TOKEN => Some(bool_attr(CK_TRUE)),
        CKA_PRIVATE | CKA_MODIFIABLE => Some(bool_attr(CK_FALSE)),
        _ => None,
    }
}

impl TokenObjects {
    /// Build token objects from the card's leaf authentication certificate
    /// DER bytes, gated by `key_gate`. Initializes an empty trust store
    /// populated dynamically from persisted cache and on-card CA slots.
    ///
    /// # Errors
    /// [`CKR_DEVICE_ERROR`] if the DER does not parse or the key
    /// algorithm is neither RSA nor secp384r1 EC (the only two FINEID
    /// auth profiles).
    pub(crate) fn from_cert_der(cert_der: Vec<u8>, key_gate: KeyGate) -> Result<Self, CkRv> {
        let auth_cert = OwnedCert::from_der(&cert_der).map_err(|_parse_err| CKR_DEVICE_ERROR)?;
        let view = auth_cert.view();
        let key_material = TokenKeyMaterial::extract(&view.spki)?;
        let auth_cert_id = Sha1::of(view.spki.as_der());
        let serial_number = extract_dn_attribute(&view.subject, OID_SERIAL_NUMBER);
        let common_name = extract_common_name(&view.subject);
        let personal_code = serial_number
            .as_deref()
            .and_then(PersonalCode::from_serial_number)
            .or_else(|| {
                common_name
                    .as_deref()
                    .and_then(PersonalCode::from_subject_common_name)
            });
        let auth_cert_label = personal_code.map_or_else(
            || common_name.unwrap_or_else(|| DEFAULT_LABEL.to_owned()),
            PersonalCode::into_string,
        );
        let auth_cert_serial_der = der_integer(view.serial_der.as_bytes());
        let ca_store = RefinedTrustStore::default();
        Ok(Self {
            auth_cert,
            auth_cert_id,
            auth_cert_label,
            auth_cert_serial_der,
            token_serial: String::new(),
            key_material,
            ca_store,
            key_gate,
            session_profile: CardSessionProfile::Fineid,
            generation: 0,
        })
    }

    /// Place the objects in the handle range of the token being
    /// raised.
    pub(crate) const fn set_generation(&mut self, generation: CkObjectHandle) {
        self.generation = generation;
    }

    /// The handle of one of this token's objects.
    #[must_use]
    pub(crate) fn handle(&self, kind: ObjectKind) -> CkObjectHandle {
        self.generation
            .saturating_mul(TOKEN_HANDLE_SPACE)
            .saturating_add(kind.handle())
    }

    /// The object a handle names on this token, or `None` for a
    /// handle of another token or of no object.
    #[must_use]
    pub(crate) fn kind_of(&self, handle: CkObjectHandle) -> Option<ObjectKind> {
        if handle / TOKEN_HANDLE_SPACE != self.generation {
            return None;
        }
        let kind = ObjectKind::from_handle(handle % TOKEN_HANDLE_SPACE)?;
        self.object_exists(kind).then_some(kind)
    }

    /// The sign mechanism for this card profile.
    #[must_use]
    pub(crate) const fn mechanism(&self) -> Mechanism {
        self.key_material.mechanism()
    }

    /// What authenticates the holder before the key signs.
    #[must_use]
    pub(crate) const fn key_gate(&self) -> KeyGate {
        self.key_gate
    }

    /// How this token drives card sessions (FINEID or directory-discovered).
    #[must_use]
    pub(crate) const fn session_profile(&self) -> &CardSessionProfile {
        &self.session_profile
    }

    /// The credential numbering fixed by directory discovery, when present.
    #[cfg_attr(not(test), allow(dead_code))]
    #[must_use]
    pub(crate) const fn pin_scheme(&self) -> Option<PinReferenceScheme> {
        self.session_profile.pin_scheme()
    }

    /// Card-published PIN1 digit-length bounds, when directory discovery
    /// read them from EF.AOD.
    #[cfg_attr(not(test), allow(dead_code))]
    #[must_use]
    pub(crate) const fn pin1_length_range(&self) -> Option<PasswordLengthRange> {
        self.session_profile.pin1_length_range()
    }

    /// Attach the card-published ISO/IEC 7816-15 directory profile.
    pub(crate) fn set_directory_profile(&mut self, profile: DirectoryAuthProfile) {
        self.session_profile = CardSessionProfile::Directory(profile);
    }

    /// The rendered chip serial from EF.TokenInfo; empty when the
    /// card did not report one.
    #[must_use]
    pub(crate) fn token_serial(&self) -> &str {
        &self.token_serial
    }

    /// Name the token by the pairing it is served through.
    pub(crate) fn set_token_serial(&mut self, serial: String) {
        self.token_serial = serial;
    }

    /// The authentication certificate's DER, as the token carries it.
    #[must_use]
    pub(crate) fn auth_cert_der(&self) -> &[u8] {
        self.auth_cert.as_der()
    }

    /// The key a phone-served token signs with, decided from the
    /// certificate's public key.
    ///
    /// # Errors
    /// [`CKR_DEVICE_ERROR`] when the key is neither RSA-3072 nor
    /// P-384, the two profiles a FINEID authentication key has.
    pub(crate) fn remote_key(&self) -> Result<RemoteKey, CkRv> {
        match &self.key_material {
            TokenKeyMaterial::Rsa { modulus_bits, .. } if *modulus_bits == RSA3072_MODULUS_BITS => {
                Ok(RemoteKey::Rsa3072)
            }
            TokenKeyMaterial::Ec { params, .. } if *params == EC_PARAMS_SECP384R1 => {
                Ok(RemoteKey::EcdsaP384)
            }
            TokenKeyMaterial::Rsa { .. } | TokenKeyMaterial::Ec { .. } => Err(CKR_DEVICE_ERROR),
        }
    }

    /// Look up one attribute of one object.
    ///
    /// Returns `None` when the attribute type does not apply to the
    /// object (the caller maps that to
    /// [`crate::ck::CKR_ATTRIBUTE_TYPE_INVALID`]); returns
    /// [`AttrValue::Sensitive`] for the private key's [`CKA_VALUE`].
    #[must_use]
    pub(crate) fn attribute(
        &self,
        kind: ObjectKind,
        attr: CkAttributeType,
    ) -> Option<AttrValue<'_>> {
        match kind {
            ObjectKind::Certificate => self.certificate_attribute(attr),
            ObjectKind::PublicKey => self.public_key_attribute(attr),
            ObjectKind::PrivateKey => self.private_key_attribute(attr),
            ObjectKind::Profile => profile_attribute(attr),
            ObjectKind::Ca(_) => self.ca_attribute(kind, attr),
            ObjectKind::Trust(_) => self.trust_attribute(kind, attr),
        }
    }

    /// Look up the CA certificate object matching `kind` by dynamic
    /// index: the certificate object itself, or the one a trust
    /// record belongs to.
    pub(crate) fn ca_object_for_kind(&self, kind: ObjectKind) -> Option<&CaObject> {
        match kind {
            ObjectKind::Ca(idx) | ObjectKind::Trust(idx) => self.ca_store.get(idx),
            ObjectKind::Certificate
            | ObjectKind::PrivateKey
            | ObjectKind::PublicKey
            | ObjectKind::Profile => None,
        }
    }

    /// Attribute lookup for the NSS trust record of the CA certificate
    /// `kind` names.
    ///
    /// NSS finds the record by [`CKA_CLASS`], [`CKA_ISSUER`] and
    /// [`CKA_SERIAL_NUMBER`] (`lib/dev/devtoken.c`,
    /// `nssToken_FindTrustForCertificate`), the same issuer and serial
    /// the certificate object answers, then reads the label, the two
    /// certificate digests, the subject and the four purpose levels
    /// (`lib/dev/devutil.c`, `create_trust`). The MD5 digest is a
    /// lookup key NSS carries on every record it reads or writes; no
    /// decision rests on it.
    fn trust_attribute(&self, kind: ObjectKind, attr: CkAttributeType) -> Option<AttrValue<'_>> {
        let ca = self.ca_object_for_kind(kind)?;
        let view = ca.cert.view();
        match attr {
            CKA_CLASS => Some(ulong_attr(CKO_NSS_TRUST)),
            CKA_TOKEN => Some(bool_attr(CK_TRUE)),
            CKA_PRIVATE | CKA_MODIFIABLE | CKA_NSS_TRUST_STEP_UP_APPROVED => {
                Some(bool_attr(CK_FALSE))
            }
            CKA_LABEL => Some(AttrValue::Borrowed(ca.label_bytes())),
            CKA_ISSUER => non_empty(view.issuer.as_der()).map(AttrValue::Borrowed),
            CKA_SUBJECT => non_empty(view.subject.as_der()).map(AttrValue::Borrowed),
            CKA_SERIAL_NUMBER => non_empty(ca.serial_der()).map(AttrValue::Borrowed),
            CKA_NSS_CERT_SHA1_HASH => Some(AttrValue::Borrowed(ca.der_sha1_bytes())),
            CKA_NSS_CERT_MD5_HASH => Some(AttrValue::Borrowed(ca.der_md5_bytes())),
            CKA_NSS_TRUST_SERVER_AUTH => Some(ulong_attr(CARD_CA_TRUST.server_auth.ck_trust())),
            CKA_NSS_TRUST_CLIENT_AUTH => Some(ulong_attr(CARD_CA_TRUST.client_auth.ck_trust())),
            CKA_NSS_TRUST_CODE_SIGNING => Some(ulong_attr(CARD_CA_TRUST.code_signing.ck_trust())),
            CKA_NSS_TRUST_EMAIL_PROTECTION => {
                Some(ulong_attr(CARD_CA_TRUST.email_protection.ck_trust()))
            }
            _ => None,
        }
    }

    /// Attribute lookup for an on-card CA certificate object matching `kind`.
    fn ca_attribute(&self, kind: ObjectKind, attr: CkAttributeType) -> Option<AttrValue<'_>> {
        let ca = self.ca_object_for_kind(kind)?;
        let view = ca.cert.view();
        match attr {
            CKA_CLASS => Some(ulong_attr(CKO_CERTIFICATE)),
            CKA_CERTIFICATE_TYPE => Some(ulong_attr(CKC_X_509)),
            CKA_CERTIFICATE_CATEGORY => Some(ulong_attr(CK_CERTIFICATE_CATEGORY_AUTHORITY)),
            CKA_TOKEN => Some(bool_attr(CK_TRUE)),
            // The PKCS#11 trust bit stays false: the certificate's trust,
            // per purpose, is the companion trust record's to state
            // (PKCS#11 v2.40 s4.4: CKA_TRUSTED; NSS lib/pk11wrap/pk11cert.c
            // imports token certificates without requiring CKA_TRUSTED).
            CKA_PRIVATE | CKA_TRUSTED => Some(bool_attr(CK_FALSE)),
            CKA_LABEL => Some(AttrValue::Borrowed(ca.label_bytes())),
            CKA_ID => Some(AttrValue::Borrowed(ca.id_bytes())),
            CKA_VALUE => Some(AttrValue::Borrowed(ca.cert.as_der())),
            CKA_ISSUER => non_empty(view.issuer.as_der()).map(AttrValue::Borrowed),
            CKA_SUBJECT => non_empty(view.subject.as_der()).map(AttrValue::Borrowed),
            CKA_SERIAL_NUMBER => non_empty(ca.serial_der()).map(AttrValue::Borrowed),
            _ => None,
        }
    }

    /// Attribute lookup for the certificate object.
    ///
    /// [`CKA_TRUSTED`] and [`CKA_LOCAL`] are answered `CK_FALSE`
    /// rather than left absent: both are honest (an end-entity
    /// credential is not a trust anchor; the certificate was
    /// personalised by DVV, not generated through this module) and a
    /// concrete answer keeps `pkcs11-tool --list-objects` free of
    /// attribute-read failure noise.
    fn certificate_attribute(&self, attr: CkAttributeType) -> Option<AttrValue<'_>> {
        let view = self.auth_cert.view();
        match attr {
            CKA_CLASS => Some(ulong_attr(CKO_CERTIFICATE)),
            CKA_CERTIFICATE_TYPE => Some(ulong_attr(CKC_X_509)),
            CKA_CERTIFICATE_CATEGORY => Some(ulong_attr(CK_CERTIFICATE_CATEGORY_TOKEN_USER)),
            CKA_KEY_TYPE => Some(ulong_attr(self.key_material.key_type())),
            CKA_TOKEN => Some(bool_attr(CK_TRUE)),
            CKA_PRIVATE | CKA_TRUSTED | CKA_LOCAL => Some(bool_attr(CK_FALSE)),
            CKA_LABEL => Some(AttrValue::Borrowed(self.auth_cert_label.as_bytes())),
            CKA_ID => Some(AttrValue::Borrowed(self.auth_cert_id.as_bytes())),
            CKA_VALUE => Some(AttrValue::Borrowed(self.auth_cert.as_der())),
            CKA_ISSUER => non_empty(view.issuer.as_der()).map(AttrValue::Borrowed),
            CKA_SUBJECT => non_empty(view.subject.as_der()).map(AttrValue::Borrowed),
            CKA_SERIAL_NUMBER => non_empty(&self.auth_cert_serial_der).map(AttrValue::Borrowed),
            _ => None,
        }
    }

    /// Attribute lookup for the public key object, served from the
    /// certificate SPKI. [`CKA_VERIFY`] is `CK_TRUE` (the key's
    /// purpose per the certificate); the other usage flags are
    /// `CK_FALSE` because this token performs none of those
    /// operations.
    fn public_key_attribute(&self, attr: CkAttributeType) -> Option<AttrValue<'_>> {
        match attr {
            CKA_CLASS => Some(ulong_attr(CKO_PUBLIC_KEY)),
            CKA_KEY_TYPE => Some(ulong_attr(self.key_material.key_type())),
            CKA_TOKEN | CKA_VERIFY | CKA_LOCAL => Some(bool_attr(CK_TRUE)),
            CKA_PRIVATE | CKA_ENCRYPT | CKA_WRAP | CKA_DERIVE | CKA_VERIFY_RECOVER => {
                Some(bool_attr(CK_FALSE))
            }
            CKA_LABEL => Some(AttrValue::Borrowed(self.auth_cert_label.as_bytes())),
            CKA_ID => Some(AttrValue::Borrowed(self.auth_cert_id.as_bytes())),
            CKA_SUBJECT => {
                non_empty(self.auth_cert.view().subject.as_der()).map(AttrValue::Borrowed)
            }
            CKA_MODULUS => match &self.key_material {
                TokenKeyMaterial::Rsa { modulus, .. } => Some(AttrValue::Borrowed(modulus)),
                TokenKeyMaterial::Ec { .. } => None,
            },
            CKA_MODULUS_BITS => match &self.key_material {
                TokenKeyMaterial::Rsa { modulus_bits, .. } => Some(ulong_attr(*modulus_bits)),
                TokenKeyMaterial::Ec { .. } => None,
            },
            CKA_PUBLIC_EXPONENT => match &self.key_material {
                TokenKeyMaterial::Rsa {
                    public_exponent, ..
                } => Some(AttrValue::Borrowed(public_exponent)),
                TokenKeyMaterial::Ec { .. } => None,
            },
            CKA_EC_PARAMS => match &self.key_material {
                TokenKeyMaterial::Ec { params, .. } => Some(AttrValue::Borrowed(params)),
                TokenKeyMaterial::Rsa { .. } => None,
            },
            CKA_EC_POINT => match &self.key_material {
                TokenKeyMaterial::Ec { point, .. } => Some(AttrValue::Borrowed(point)),
                TokenKeyMaterial::Rsa { .. } => None,
            },
            _ => None,
        }
    }

    /// Attribute lookup for the private key object.
    ///
    /// The extractability triple ([`CKA_EXTRACTABLE`] false,
    /// [`CKA_NEVER_EXTRACTABLE`] / [`CKA_ALWAYS_SENSITIVE`] true)
    /// states the FINEID guarantee that the private key never leaves
    /// the card -- it is what a security review greps for, and an
    /// absent attribute never matches a find template asking for
    /// `CKA_EXTRACTABLE = FALSE`.
    ///
    /// [`CKA_PRIVATE`] follows the [`KeyGate`]: true when `C_Login`
    /// gates the key, false when the phone authenticates each
    /// signature.
    fn private_key_attribute(&self, attr: CkAttributeType) -> Option<AttrValue<'_>> {
        match attr {
            CKA_CLASS => Some(ulong_attr(CKO_PRIVATE_KEY)),
            CKA_KEY_TYPE => Some(ulong_attr(self.key_material.key_type())),
            CKA_PRIVATE => Some(bool_attr(match self.key_gate {
                KeyGate::Login => CK_TRUE,
                KeyGate::Device => CK_FALSE,
            })),
            CKA_TOKEN
            | CKA_SIGN
            | CKA_SENSITIVE
            | CKA_NEVER_EXTRACTABLE
            | CKA_ALWAYS_SENSITIVE
            | CKA_LOCAL => Some(bool_attr(CK_TRUE)),
            CKA_ALWAYS_AUTHENTICATE
            | CKA_DECRYPT
            | CKA_EXTRACTABLE
            | CKA_SIGN_RECOVER
            | CKA_UNWRAP
            | CKA_DERIVE => Some(bool_attr(CK_FALSE)),
            CKA_LABEL => Some(AttrValue::Borrowed(self.auth_cert_label.as_bytes())),
            CKA_ID => Some(AttrValue::Borrowed(self.auth_cert_id.as_bytes())),
            CKA_SUBJECT => {
                non_empty(self.auth_cert.view().subject.as_der()).map(AttrValue::Borrowed)
            }
            CKA_VALUE => Some(AttrValue::Sensitive),
            CKA_MODULUS => match &self.key_material {
                TokenKeyMaterial::Rsa { modulus, .. } => Some(AttrValue::Borrowed(modulus)),
                TokenKeyMaterial::Ec { .. } => None,
            },
            CKA_MODULUS_BITS => match &self.key_material {
                TokenKeyMaterial::Rsa { modulus_bits, .. } => Some(ulong_attr(*modulus_bits)),
                TokenKeyMaterial::Ec { .. } => None,
            },
            CKA_PUBLIC_EXPONENT => match &self.key_material {
                TokenKeyMaterial::Rsa {
                    public_exponent, ..
                } => Some(AttrValue::Borrowed(public_exponent)),
                TokenKeyMaterial::Ec { .. } => None,
            },
            CKA_EC_PARAMS => match &self.key_material {
                TokenKeyMaterial::Ec { params, .. } => Some(AttrValue::Borrowed(params)),
                TokenKeyMaterial::Rsa { .. } => None,
            },
            CKA_EC_POINT => match &self.key_material {
                TokenKeyMaterial::Ec { point, .. } => Some(AttrValue::Borrowed(point)),
                TokenKeyMaterial::Rsa { .. } => None,
            },
            _ => None,
        }
    }

    /// Add an on-card CA certificate to the end of the token cache.
    pub(crate) fn push_ca_cert(&mut self, cert: OwnedCert) {
        self.ca_store.push_anchor(CaObject::new(cert));
    }

    /// Software signature verification against the cached
    /// certificate public key -- pure host-side computation, no
    /// card IO, no PIN. Serves `C_Verify` so `pkcs11-tool
    /// --verify` and libp11-style consumers work without the
    /// caller re-extracting the public key.
    ///
    /// Input shapes mirror the sign path exactly:
    /// `CKM_RSA_PKCS` takes `DigestInfo || SHA-256 hash`;
    /// `CKM_ECDSA` takes a raw digest (SHA-1/224/256/384/512
    /// lengths accepted) with raw `r || s` signatures.
    pub(crate) fn verify_signature(
        &self,
        mechanism: Mechanism,
        data: &[u8],
        signature: &[u8],
    ) -> CkRv {
        if signature.len() != mechanism.signature_len() {
            return CKR_SIGNATURE_LEN_RANGE;
        }
        match mechanism {
            Mechanism::RsaPkcs => self.verify_rsa_pkcs(data, signature),
            Mechanism::Ecdsa => self.verify_ecdsa(data, signature),
        }
    }

    /// `CKM_RSA_PKCS` software verify: strict `DigestInfo`
    /// (SHA-256) input, PKCS#1 v1.5 padding check in lib-core.
    fn verify_rsa_pkcs(&self, data: &[u8], signature: &[u8]) -> CkRv {
        let Some(hash) = data.strip_prefix(&DIGEST_INFO_SHA256_PREFIX) else {
            return CKR_DATA_INVALID;
        };
        let Ok(digest) = <[u8; 32]>::try_from(hash) else {
            return CKR_DATA_INVALID;
        };
        let Some(key) = extract_rsa_public_key(self.auth_cert.view().spki.as_der()) else {
            return CKR_DEVICE_ERROR;
        };
        let sig = Signature::<RsaPkcs1Sha256>::new(signature.to_vec());
        match key.verify_pkcs1v15_sha256_digest(&digest, &sig) {
            Ok(()) => CKR_OK,
            Err(_mismatch) => CKR_SIGNATURE_INVALID,
        }
    }

    /// `CKM_ECDSA` software verify: the digest length selects the
    /// hash family (PKCS#11 attaches no hash to `CKM_ECDSA`; the
    /// caller already hashed), the signature is card-native raw
    /// `r || s`.
    fn verify_ecdsa(&self, data: &[u8], signature: &[u8]) -> CkRv {
        let Some(point) = self.auth_cert.view().spki.ec_public_key_point() else {
            return CKR_DEVICE_ERROR;
        };
        let sig = Signature::<EcdsaP384>::new(signature.to_vec());
        let outcome = if let Ok(digest) = <[u8; 20]>::try_from(data) {
            point.verify_p384_sha1_raw(sig, Sha1::from_bytes(digest))
        } else if let Ok(digest) = <[u8; 28]>::try_from(data) {
            point.verify_p384_sha224_raw(sig, Sha224::from_bytes(digest))
        } else if let Ok(digest) = <[u8; 32]>::try_from(data) {
            point.verify_p384_sha256_raw(sig, Sha256::from_bytes(digest))
        } else if let Ok(digest) = <[u8; 48]>::try_from(data) {
            point.verify_p384_sha384_raw(sig, Sha384::from_bytes(digest))
        } else if let Ok(digest) = <[u8; 64]>::try_from(data) {
            point.verify_p384_sha512_raw(sig, Sha512::from_bytes(digest))
        } else {
            return CKR_DATA_LEN_RANGE;
        };
        match outcome {
            Ok(()) => CKR_OK,
            Err(_mismatch) => CKR_SIGNATURE_INVALID,
        }
    }

    /// Check whether this object exists in the token.
    #[must_use]
    pub(crate) fn object_exists(&self, kind: ObjectKind) -> bool {
        match kind {
            ObjectKind::Certificate
            | ObjectKind::PublicKey
            | ObjectKind::PrivateKey
            | ObjectKind::Profile => true,
            ObjectKind::Ca(idx) | ObjectKind::Trust(idx) => self.ca_store.get(idx).is_some(),
        }
    }

    /// Return all active object kinds present on this token: the
    /// three authentication objects, the profile object, then each CA
    /// certificate, then each CA certificate's trust record.
    #[must_use]
    pub(crate) fn all_object_kinds(&self) -> Vec<ObjectKind> {
        let mut kinds = vec![
            ObjectKind::Certificate,
            ObjectKind::PublicKey,
            ObjectKind::PrivateKey,
            ObjectKind::Profile,
        ];
        for idx in 0..self.ca_store.len() {
            kinds.push(ObjectKind::Ca(idx));
        }
        for idx in 0..self.ca_store.len() {
            kinds.push(ObjectKind::Trust(idx));
        }
        kinds
    }

    /// Test whether an object matches every `(type, value)` pair in a
    /// `C_FindObjects` template. A template entry matches only when
    /// the attribute is present, concrete, and byte-equal; a
    /// sensitive or absent attribute never matches.
    #[must_use]
    pub(crate) fn matches(
        &self,
        kind: ObjectKind,
        template: &[(CkAttributeType, Vec<u8>)],
    ) -> bool {
        if !self.object_exists(kind) {
            return false;
        }
        template.iter().all(|(attr, wanted)| {
            self.attribute(kind, *attr)
                .is_some_and(|val| val.as_bytes() == Some(wanted.as_slice()))
        })
    }
}

/// Resolve the filesystem directory used for caching on-card CA certificates.
///
/// The directory comes from the environment: `REFINEID_CA_CACHE_DIR`, else the
/// platform's per-user cache location (`LOCALAPPDATA` or `APPDATA` on Windows,
/// `HOME` on macOS, `XDG_CACHE_HOME` or `HOME` on other Unix systems).
///
/// On Unix a privileged process has no persistent cache: when the effective
/// user id is root, or the effective user or group id differs from the real one
/// (set-user-id, set-group-id), this returns `None` and the CA certificates are
/// read from the card each time. Such a process, for example a PAM stack under
/// `sudo` or a display manager, may have inherited its environment from an
/// unprivileged caller, and must not create, write or delete files in a
/// location that caller chose.
///
/// On Unix the writer creates missing cache directories with mode 0700
/// (`CA_CACHE_DIR_MODE`) and cache files with mode 0600 (`CA_CACHE_FILE_MODE`),
/// both narrowed further by the umask; it leaves the mode of an existing
/// directory as it is. Cache-directory integrity otherwise relies on the user
/// profile's access control to keep other users from modifying cached CA
/// certificates. Local attackers possessing access to the user profile are
/// out of scope.
///
/// The cache is shared across all identity cards inserted for this user profile
/// and seeded across sessions. Cached certificates are untrusted intermediates
/// (served with `CKA_TRUSTED = CK_FALSE`), never ambient trust anchors.
fn persistent_ca_dir() -> Option<std::path::PathBuf> {
    #[cfg(unix)]
    if crate::privilege::current_process_is_privileged() {
        return None;
    }
    if let Ok(dir) = std::env::var("REFINEID_CA_CACHE_DIR")
        && !dir.is_empty()
    {
        return Some(std::path::PathBuf::from(dir));
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA")
            && !local_app_data.is_empty()
        {
            return Some(
                std::path::PathBuf::from(local_app_data)
                    .join("refineid")
                    .join("ca-certificates"),
            );
        }
        if let Ok(app_data) = std::env::var("APPDATA")
            && !app_data.is_empty()
        {
            return Some(
                std::path::PathBuf::from(app_data)
                    .join("refineid")
                    .join("ca-certificates"),
            );
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME")
            && !home.is_empty()
        {
            return Some(
                std::path::PathBuf::from(home).join("Library/Caches/fi.refineid/ca-certificates"),
            );
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(xdg_cache) = std::env::var("XDG_CACHE_HOME")
            && !xdg_cache.is_empty()
        {
            return Some(
                std::path::PathBuf::from(xdg_cache)
                    .join("refineid")
                    .join("ca-certificates"),
            );
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.is_empty()
        {
            return Some(std::path::PathBuf::from(home).join(".cache/refineid/ca-certificates"));
        }
    }
    None
}

/// Mode of a CA cache directory the writer creates: owner read, write and
/// search only.
#[cfg(unix)]
const CA_CACHE_DIR_MODE: u32 = 0o700;

/// Mode of a CA cache file the writer creates: owner read and write only.
#[cfg(unix)]
const CA_CACHE_FILE_MODE: u32 = 0o600;

const MAX_CA_CERTS: usize = 16;
const MAX_CA_CERT_BYTES: u64 = 65536;

/// Check if an X.509 certificate's validity window includes `now` (fail closed).
///
/// Citing RFC 5280 §4.1.2.5: "The validity period for a certificate is the period
/// of time from notBefore through notAfter, inclusive."
fn is_cert_valid_at(cert: &OwnedCert, now: std::time::Duration) -> bool {
    let view = cert.view();
    view.not_before.unix_duration() <= now && now <= view.not_after.unix_duration()
}

/// Check if an X.509 certificate's validity window is currently valid (fail closed).
fn is_cert_valid(cert: &OwnedCert) -> bool {
    let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) else {
        return false;
    };
    is_cert_valid_at(cert, now)
}

/// Check if an X.509 certificate asserts certificate authority status via `BasicConstraints` CA:TRUE.
///
/// Citing RFC 5280 §4.2.1.9: "The cA boolean indicates whether the certified public key
/// may be used to verify certificate signatures. ... If the basic constraints extension
/// is not present in a version 3 certificate, or the extension is present but the cA
/// boolean is not asserted, then the certified public key MUST NOT be used to verify
/// certificate signatures."
fn is_ca_cert(cert: &OwnedCert) -> bool {
    let view = cert.view();
    view.extensions
        .is_some_and(|exts| refineid_cms::x509::extract_basic_constraints(exts).ca)
}

/// Check if a certificate meets the persistence policy: unexpired and asserts CA status.
fn meets_ca_persistence_policy(cert: &OwnedCert) -> bool {
    is_cert_valid(cert) && is_ca_cert(cert)
}

/// Load persisted CA certificates from a directory, purging any expired, oversized, or non-CA ones.
fn load_persisted_ca_certs_from(dir: &std::path::Path) -> Vec<OwnedCert> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<std::path::PathBuf> = Vec::new();
    for entry in entries.flatten() {
        if paths.len() >= MAX_CA_CERTS * 4 {
            break;
        }
        let path = entry.path();
        if path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("der"))
        {
            paths.push(path);
        }
    }
    paths.sort();

    let mut certs = Vec::new();
    for path in paths {
        if certs.len() >= MAX_CA_CERTS {
            break;
        }
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_symlink() || metadata.len() > MAX_CA_CERT_BYTES {
            let _ = std::fs::remove_file(&path);
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        if bytes.len() > usize::try_from(MAX_CA_CERT_BYTES).unwrap_or(usize::MAX) {
            let _ = std::fs::remove_file(&path);
            continue;
        }
        let Ok(cert) = OwnedCert::from_der(&bytes) else {
            let _ = std::fs::remove_file(&path);
            continue;
        };
        if !meets_ca_persistence_policy(&cert) {
            let _ = std::fs::remove_file(&path);
            continue;
        }
        certs.push(cert);
    }
    certs
}

/// Load persisted CA certificates from disk, purging any expired ones.
fn load_persisted_ca_certs() -> Vec<OwnedCert> {
    persistent_ca_dir().map_or_else(Vec::new, |dir| load_persisted_ca_certs_from(&dir))
}

/// Persist a policy-conformant CA certificate to a specific directory.
fn persist_ca_cert_to(dir: &std::path::Path, cert: &OwnedCert) {
    if !meets_ca_persistence_policy(cert) {
        return;
    }
    let mut dir_builder = std::fs::DirBuilder::new();
    dir_builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        dir_builder.mode(CA_CACHE_DIR_MODE);
    }
    if dir_builder.create(dir).is_err() {
        return;
    }
    let der = cert.as_der();
    let fingerprint = Sha256::of(der);
    let hex_name = hex::encode(fingerprint.as_bytes());
    let final_path = dir.join(format!("{hex_name}.der"));
    if final_path.exists() {
        return;
    }
    let temp_name = format!(".{hex_name}.tmp.{}", std::process::id());
    let temp_path = dir.join(temp_name);
    let mut open_options = std::fs::OpenOptions::new();
    open_options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        open_options.mode(CA_CACHE_FILE_MODE);
    }
    let write_res = open_options.open(&temp_path).and_then(|mut f| {
        f.write_all(der)?;
        f.flush()
    });
    if write_res.is_ok() {
        if std::fs::rename(&temp_path, &final_path).is_err() {
            let _ = std::fs::remove_file(&temp_path);
        }
    } else {
        let _ = std::fs::remove_file(&temp_path);
    }
}

/// Persist a policy-conformant CA certificate to disk.
fn persist_ca_cert(cert: &OwnedCert) {
    if let Some(dir) = persistent_ca_dir() {
        persist_ca_cert_to(&dir, cert);
    }
}

/// Bound on DFS exploration states when building a CA chain from
/// cached and on-card candidates, preventing exponential blowup on
/// adversarial cross-signed graphs.
const MAX_CA_CHAIN_SEARCH_STEPS: usize = 64;

/// Check whether `candidate` is a verified CA issuer of `child`:
///
/// 1. `child.issuer` semantically matches `candidate.subject` (RFC 5280 §7.1);
/// 2. `candidate` asserts `BasicConstraints` `cA:TRUE` (RFC 5280 §4.2.1.9);
/// 3. when both `child`'s `AuthorityKeyIdentifier.keyIdentifier` and
///    `candidate`'s `SubjectKeyIdentifier` are present, they match
///    (RFC 5280 §4.2.1.1 / §4.2.1.2);
/// 4. `child`'s signature verifies under `candidate`'s public key.
fn is_verified_issuer(child: Certificate<'_>, candidate: Certificate<'_>) -> bool {
    if !child.issuer.semantically_eq(candidate.subject) {
        return false;
    }
    if !candidate
        .extensions
        .is_some_and(|exts| refineid_cms::x509::extract_basic_constraints(exts).ca)
    {
        return false;
    }
    if let (Some(aki), Some(ski)) = (
        child.authority_key_identifier_key_id(),
        candidate.subject_key_identifier(),
    ) && aki != ski
    {
        return false;
    }
    child.verify_signed_by(candidate).is_ok()
}

/// Check whether `cert` is a self-signed CA certificate.
fn is_self_signed_ca(cert: Certificate<'_>) -> bool {
    is_verified_issuer(cert, cert)
}

/// Select the CA certificates that cryptographically link `leaf` toward a
/// root, in chain order.
///
/// Links are established by semantic DN match (RFC 5280 §7.1),
/// `BasicConstraints cA:TRUE`, matching `AKI.keyIdentifier` / `SKI` when
/// both are present, and cryptographic signature verification. When
/// multiple cross-signed paths exist, a path terminating in a self-signed
/// root is preferred over an incomplete path, breaking ties by longest
/// chain and then earlier candidate order. Cached CAs belong to the user
/// profile rather than to one card, so a card never receives certificates
/// from another card's chain or from a superseded CA key with the same DN.
fn ca_chain_for_leaf(leaf: &OwnedCert, candidates: &[OwnedCert]) -> Vec<OwnedCert> {
    struct SearchState {
        best_indices: Vec<usize>,
        best_reaches_root: bool,
        steps: usize,
    }

    fn dfs(
        leaf_der: &[u8],
        current: Certificate<'_>,
        candidates: &[OwnedCert],
        path: &mut Vec<usize>,
        state: &mut SearchState,
    ) {
        if state.steps >= MAX_CA_CHAIN_SEARCH_STEPS {
            return;
        }
        state.steps = state.steps.saturating_add(1);

        let reached_root = !path.is_empty() && is_self_signed_ca(current);
        let better = if reached_root != state.best_reaches_root {
            reached_root
        } else {
            path.len() > state.best_indices.len()
        };
        if better {
            state.best_indices.clone_from(path);
            state.best_reaches_root = reached_root;
        }
        if reached_root || path.len() >= MAX_CA_CERTS {
            return;
        }

        for (index, candidate) in candidates.iter().enumerate() {
            if candidate.as_der() == leaf_der
                || path.iter().any(|&chosen| {
                    chosen == index
                        || candidates
                            .get(chosen)
                            .is_some_and(|cert| cert.as_der() == candidate.as_der())
                })
            {
                continue;
            }
            let cand_view = candidate.view();
            if is_verified_issuer(current, cand_view) {
                path.push(index);
                dfs(leaf_der, cand_view, candidates, path, state);
                path.pop();
            }
        }
    }

    let mut path = Vec::new();
    let mut state = SearchState {
        best_indices: Vec::new(),
        best_reaches_root: false,
        steps: 0,
    };
    dfs(
        leaf.as_der(),
        leaf.view(),
        candidates,
        &mut path,
        &mut state,
    );
    state
        .best_indices
        .into_iter()
        .filter_map(|index| candidates.get(index).cloned())
        .collect()
}

/// Attempt to read and parse an optional CA certificate from a card slot.
///
/// Returns `Some(OwnedCert)` when the slot is populated on the card profile
/// and contains a valid DER X.509 certificate; returns `None` when the slot
/// is absent on older card generations or unreadable.
fn read_optional_ca_cert<T: CardTransport>(card: &mut T, slot: CertSlot) -> Option<OwnedCert> {
    let raw = match card.read_certificate(slot) {
        Ok(raw) => raw,
        Err(_read_err) => return None,
    };
    OwnedCert::from_der(raw.as_bytes()).ok()
}

/// Extract the plastic-printed or rendered chip serial from a parsed
/// EF.TokenInfo, if present.
fn token_info_serial(info: Option<TokenInfo>) -> Option<String> {
    info.as_ref()
        .and_then(TokenInfo::serial_number_hex)
        .cloned()
        .map(render_token_serial)
        .map(|full| {
            derive_printed_serial(&full).map_or_else(
                || full.as_str().to_owned(),
                |printed| printed.as_str().to_owned(),
            )
        })
}

/// Build the token objects for `reader`: open the card once, resolve
/// either the FINEID authentication certificate or the ISO/IEC 7816-15
/// directory-discovered Estonian eID authentication profile, read the
/// serial / document number and chain CAs, drop the card, and parse.
///
/// A missing or unreadable EF.TokenInfo or document number is tolerated;
/// the authentication certificate and (for directory-discovered cards)
/// its EF.DIR / EF.ODF / EF.CDF / EF.PrKDF / EF.AOD chain are mandatory.
///
/// # Errors
/// [`CKR_DEVICE_ERROR`] if the reader cannot be opened, directory
/// discovery fails or omits required EF.AOD parameters, or the
/// certificate cannot be read or parsed.
#[expect(
    clippy::redundant_pub_crate,
    reason = "private root module helper is used by sibling state module; plain pub would violate the public-surface typing grep"
)]
pub(super) fn build_token_objects(reader: &ReaderId) -> Result<TokenObjects, CkRv> {
    let backend = PcscBackend;
    let mut card = backend
        .open_session(reader, ReaderAccessCap::Read)
        .map_err(|_open_err| CKR_DEVICE_ERROR)?;
    let persisted_cas = load_persisted_ca_certs();
    let objects = build_token_objects_from_card(&mut card, persisted_cas, persist_ca_cert)?;
    drop(card);
    Ok(objects)
}

/// Transport-generic core of [`build_token_objects`], testable without
/// PC/SC hardware.
fn build_token_objects_from_card<T, F>(
    card: &mut T,
    cas: Vec<OwnedCert>,
    mut persist_ca: F,
) -> Result<TokenObjects, CkRv>
where
    T: CardTransport,
    F: FnMut(&OwnedCert),
{
    let (cert_der, directory_profile, token_serial) =
        match card.read_certificate(CertSlot::Authentication) {
            Ok(cert) => {
                let serial = token_info_serial(card.read_token_info().ok());
                (cert.as_bytes().to_vec(), None, serial)
            }
            Err(
                Pkcs15Error::Transport(_)
                | Pkcs15Error::Outcome(_)
                | Pkcs15Error::Status(
                    StatusWord::SecurityNotSatisfied | StatusWord::SmDataObjectsIncorrect,
                ),
            ) => return Err(CKR_DEVICE_ERROR),
            Err(_) => {
                let label = ApplicationLabel::try_from(ESTONIAN_EID_APPLICATION_LABEL)
                    .map_err(|_empty| CKR_DEVICE_ERROR)?;
                match card.discover_application_by_label(&label) {
                    Ok(aid) => {
                        let discovered = card
                            .discover_authentication_profile(&aid)
                            .map_err(|_disc_err| CKR_DEVICE_ERROR)?;
                        let pin1 = CardPinParameters::from_aod(
                            PinReferenceScheme::Estonian,
                            discovered.pin1(),
                        )
                        .map_err(|_param_err| CKR_DEVICE_ERROR)?;
                        if pin1.lengths().max() < crate::state::PIN1_MIN_DIGITS
                            || pin1.lengths().min() > crate::state::PIN1_MAX_DIGITS
                        {
                            return Err(CKR_DEVICE_ERROR);
                        }
                        let cert = card
                            .read_certificate_at(discovered.auth_cert_path())
                            .map_err(|_cert_err| CKR_DEVICE_ERROR)?;
                        let document_number = card.read_document_number().ok();
                        let serial = if let Some(number) = document_number {
                            Some(number.as_str().to_owned())
                        } else {
                            token_info_serial(
                                card.read_token_info_in_application(discovered.application_aid())
                                    .ok(),
                            )
                        };
                        let profile = DirectoryAuthProfile::new(
                            discovered.application_aid().clone(),
                            discovered.auth_key_reference(),
                            discovered.aod_path().clone(),
                            discovered.pin1_auth_id().clone(),
                            pin1,
                        );
                        (cert.as_bytes().to_vec(), Some(profile), serial)
                    }
                    Err(
                        Pkcs15Error::Transport(_)
                        | Pkcs15Error::Outcome(_)
                        | Pkcs15Error::Status(
                            StatusWord::SecurityNotSatisfied | StatusWord::SmDataObjectsIncorrect,
                        ),
                    ) => return Err(CKR_DEVICE_ERROR),
                    Err(_) => {
                        let cert = card
                            .read_certificate(CertSlot::AuthenticationAlt)
                            .map_err(|_read_err| CKR_DEVICE_ERROR)?;
                        let serial = token_info_serial(card.read_token_info().ok());
                        (cert.as_bytes().to_vec(), None, serial)
                    }
                }
            }
        };

    let mut objects = TokenObjects::from_cert_der(cert_der, KeyGate::Login)?;
    let is_directory = directory_profile.is_some();
    if let Some(profile) = directory_profile {
        objects.set_directory_profile(profile);
    }
    if let Some(serial) = token_serial {
        objects.token_serial = serial;
    }

    // Skip on-card CA reads only when cached CAs already form a verified
    // chain from the leaf certificate up to a self-signed root. Checking
    // signature + key-identifier linkage rather than issuer DN alone ensures
    // a re-issued CA with the same DN and a new key triggers on-card CA
    // discovery instead of serving a stale cached intermediate.
    let cached_chain = ca_chain_for_leaf(&objects.auth_cert, &cas);
    let has_complete_cached_chain = cached_chain
        .last()
        .is_some_and(|last| is_self_signed_ca(last.view()));
    let selected_chain = if !has_complete_cached_chain && !is_directory {
        let on_card_cas: Vec<OwnedCert> = ON_CARD_CA_SLOTS
            .iter()
            .filter_map(|slot| read_optional_ca_cert(card, *slot))
            .filter(meets_ca_persistence_policy)
            .collect();
        for ca in &on_card_cas {
            if !cas
                .iter()
                .any(|cached: &OwnedCert| cached.as_der() == ca.as_der())
            {
                persist_ca(ca);
            }
        }
        // Place on-card CAs before cached CAs so on-card certificates are
        // preferred over cached entries whenever both verify a link.
        let mut combined = Vec::with_capacity(on_card_cas.len().saturating_add(cas.len()));
        for ca in on_card_cas {
            if !combined
                .iter()
                .any(|existing: &OwnedCert| existing.as_der() == ca.as_der())
            {
                combined.push(ca);
            }
        }
        for ca in cas {
            if !combined
                .iter()
                .any(|existing: &OwnedCert| existing.as_der() == ca.as_der())
            {
                combined.push(ca);
            }
        }
        ca_chain_for_leaf(&objects.auth_cert, &combined)
    } else {
        cached_chain
    };

    for ca in selected_chain {
        objects.push_ca_cert(ca);
    }
    Ok(objects)
}

/// Re-read the card's live EF.AOD at `profile.aod_path()` inside the
/// current card transaction, validate the PIN1 record identified by
/// `profile.pin1_auth_id()`, confirm that its live parameters match the
/// discovered `profile.pin1()`, and select `profile.application_aid()`.
///
/// Fails closed with [`CKR_DEVICE_ERROR`] before any credential APDU is
/// sent if EF.AOD is unreadable, omits `padChar` when `needs-padding` is
/// set, or disagrees with the cached discovery profile.
fn confirm_live_directory_pin1<T: CardTransport>(
    card: &mut T,
    profile: &DirectoryAuthProfile,
) -> Result<CardPinParameters, CkRv> {
    if !profile.aod_path().is_absolute_from_mf() {
        card.select_application(profile.application_aid())
            .map_err(|_select_err| CKR_DEVICE_ERROR)?;
    }
    let aod = card
        .read_authentication_objects_at(profile.aod_path())
        .map_err(|_aod_err| CKR_DEVICE_ERROR)?;
    let pin_obj = aod
        .unique_by_auth_id(profile.pin1_auth_id())
        .ok_or(CKR_DEVICE_ERROR)?;
    if pin_obj.flags().unblocking_password() {
        return Err(CKR_DEVICE_ERROR);
    }
    let live = CardPinParameters::from_aod(profile.pin1().scheme(), pin_obj)
        .map_err(|_param_err| CKR_DEVICE_ERROR)?;
    if live != profile.pin1() {
        return Err(CKR_DEVICE_ERROR);
    }
    card.select_application(profile.application_aid())
        .map_err(|_select_err| CKR_DEVICE_ERROR)?;
    Ok(live)
}

/// Probe the live PIN1 retry state without consuming a retry.
#[expect(
    clippy::redundant_pub_crate,
    reason = "private root module helper is used by sibling api module; plain pub would violate the public-surface typing grep"
)]
#[cfg(test)]
pub(super) fn card_pin1_status(kind: &SlotKind) -> Result<PinStatus, CkRv> {
    card_pin1_status_with_profile(kind, &CardSessionProfile::Fineid)
}

/// Probe the live PIN1 retry state under `profile`.
pub(super) fn card_pin1_status_with_profile(
    kind: &SlotKind,
    profile: &CardSessionProfile,
) -> Result<PinStatus, CkRv> {
    // A remote reader reports its own PIN1 state over an authenticated
    // pairing, and this computer has no card to ask. Reaching this arm
    // requires a host-admitted pairing, not a reader name.
    let Some(reader) = kind.local_reader() else {
        return Ok(PinStatus::Verified);
    };
    let backend = PcscBackend;
    let mut card = backend
        .open_session(reader, ReaderAccessCap::Read)
        .map_err(|_open_err| CKR_DEVICE_ERROR)?;
    match profile {
        CardSessionProfile::Fineid => {
            card.select_pkcs15_application()
                .map_err(|_select_err| CKR_DEVICE_ERROR)?;
            card.pin_status(PinSlot::Pin1)
                .map_err(|_status_err| CKR_DEVICE_ERROR)
        }
        CardSessionProfile::Directory(directory) => {
            let live = confirm_live_directory_pin1(&mut card, directory)?;
            card.pin_status_for_parameters(&live)
                .map_err(|_status_err| CKR_DEVICE_ERROR)
        }
    }
}

/// Run a signature on the card of a local reader.
///
/// Mirrors the proven FINEID chain: open the card, select the
/// PKCS#15 application, VERIFY PIN1 in that application context (the
/// card refuses VERIFY from MF context with `SW=6985`), then run the
/// pre-hashed PSO chain via [`sign_with_card`]. The whole sequence
/// runs inside one PC/SC transaction ([`PcscCard::pin_sequence`])
/// that ends with a card reset, so no other PC/SC client can slip a
/// command between the VERIFY and the signature or use the verified
/// state afterwards.
///
/// PIN1 is presented for every signature: the card drops its PIN1
/// verification after each signature with the authentication key
/// (FINEID S4-1 v4.2 section 8.1.7). The held PIN1 is checked out for
/// the card's token serial and the reader's card insertion and removal
/// count, under the retry state the card reports, all read in the same
/// card session, settled by the card's answer to the VERIFY
/// ([`crate::pin_cache::CheckedOutPin1::settle_verify`]), and an
/// accepted value settled again by what became of the card in the
/// signature ([`crate::pin_cache::AcceptedPin1::settle_operation`]).
/// The reader's card lane is held from before the checkout until the
/// value is settled.
///
/// # Errors
/// [`CKR_DATA_INVALID`] / [`CKR_DATA_LEN_RANGE`] on bad input, before
/// the card is opened; [`CKR_USER_NOT_LOGGED_IN`] when no usable PIN1
/// is held; [`CKR_PIN_INCORRECT`] / [`CKR_PIN_LOCKED`] on PIN failure;
/// [`CKR_DEVICE_ERROR`] on any other card / transport failure.
#[expect(
    clippy::redundant_pub_crate,
    reason = "private root module helper is used by sibling api module; plain pub would violate the public-surface typing grep"
)]
#[cfg(test)]
pub(super) fn card_sign(
    kind: &SlotKind,
    pin_cache: &Arc<Mutex<PinSafetyCache>>,
    mechanism: Mechanism,
    input: &[u8],
) -> Result<Vec<u8>, CkRv> {
    card_sign_with_profile(
        kind,
        pin_cache,
        mechanism,
        input,
        &CardSessionProfile::Fineid,
    )
}

/// Run a signature under `profile`.
pub(super) fn card_sign_with_profile(
    kind: &SlotKind,
    pin_cache: &Arc<Mutex<PinSafetyCache>>,
    mechanism: Mechanism,
    input: &[u8],
    profile: &CardSessionProfile,
) -> Result<Vec<u8>, CkRv> {
    let request = CardSignInput::parse(mechanism, input)?;
    let backend = PcscBackend;
    // A remote slot has no local reader; its signatures go through
    // `remote_card_sign`.
    let Some(reader) = kind.local_reader() else {
        clear_positive(pin_cache);
        return Err(CKR_DEVICE_ERROR);
    };
    // The lane keeps this process's other PIN-bearing operations on
    // this reader waiting until the held PIN1 is settled. The PIN is
    // already in the cache -- no prompt or non-card wait happens while
    // the card is open.
    let lane = card_lane(reader).inspect_err(|_lane_err| clear_positive(pin_cache))?;
    let _turn = lane
        .lock()
        .inspect_err(|_poisoned| clear_positive(pin_cache))
        .map_err(|_poisoned| CKR_DEVICE_ERROR)?;
    let Ok(card) = backend.open_session(reader, ReaderAccessCap::PinSequence) else {
        clear_positive(pin_cache);
        return Err(CKR_DEVICE_ERROR);
    };
    card.pin_sequence(|mut card| {
        run_card_sign_with_profile(
            &mut card,
            || {
                backend
                    .card_events(reader)
                    .map_err(|_status_err| CKR_DEVICE_ERROR)
            },
            pin_cache,
            profile,
            request,
        )
    })
    .inspect_err(|_transaction_err| clear_positive(pin_cache))
    .map_err(|_transaction_err| CKR_DEVICE_ERROR)?
}

#[cfg(test)]
fn run_card_sign<T, F>(
    card: &mut T,
    read_card_events: F,
    pin_cache: &Arc<Mutex<PinSafetyCache>>,
    request: CardSignInput,
) -> Result<Vec<u8>, CkRv>
where
    T: CardTransport,
    T::Error: refineid_apdu::TransportErrorExt,
    F: FnOnce() -> Result<u32, CkRv>,
{
    run_card_sign_with_profile(
        card,
        read_card_events,
        pin_cache,
        &CardSessionProfile::Fineid,
        request,
    )
}

fn run_card_sign_with_profile<T, F>(
    card: &mut T,
    read_card_events: F,
    pin_cache: &Arc<Mutex<PinSafetyCache>>,
    profile: &CardSessionProfile,
    request: CardSignInput,
) -> Result<Vec<u8>, CkRv>
where
    T: CardTransport,
    T::Error: refineid_apdu::TransportErrorExt,
    F: FnOnce() -> Result<u32, CkRv>,
{
    let (live_directory, resolved_scheme, pin1_status) = match profile {
        CardSessionProfile::Fineid => {
            if card.select_pkcs15_application().is_err() {
                clear_positive(pin_cache);
                return Err(CKR_DEVICE_ERROR);
            }
            let (scheme, status) = match card.pin1_status_and_scheme() {
                Ok(resolved) => resolved,
                Err(_status_err) => {
                    clear_positive(pin_cache);
                    return Err(CKR_DEVICE_ERROR);
                }
            };
            (None, scheme, status)
        }
        CardSessionProfile::Directory(directory) => {
            let live = match confirm_live_directory_pin1(card, directory) {
                Ok(live) => live,
                Err(error) => {
                    clear_positive(pin_cache);
                    return Err(error);
                }
            };
            let status = match card.pin_status_for_parameters(&live) {
                Ok(status) => status,
                Err(_status_err) => {
                    clear_positive(pin_cache);
                    return Err(CKR_DEVICE_ERROR);
                }
            };
            (Some((directory, live)), live.scheme(), status)
        }
    };
    if !pin1_status_permits_reusable_cache(pin1_status, resolved_scheme) {
        clear_positive(pin_cache);
    }
    if let Err(error) = pin1_verify_guard(pin1_status, resolved_scheme) {
        clear_positive(pin_cache);
        return Err(error);
    }
    let serial = match live_token_serial_in_application(
        card,
        live_directory.map(|(dir, _)| dir.application_aid()),
        resolved_scheme,
    ) {
        Ok(serial) => serial,
        Err(error) => {
            clear_positive(pin_cache);
            return Err(error);
        }
    };
    // The count is read while the transaction holds the card: a
    // card that leaves now ends this handle, so an unmoved count
    // proves no card left the reader since the card accepted the
    // held value.
    let Ok(card_events) = read_card_events() else {
        clear_positive(pin_cache);
        return Err(CKR_DEVICE_ERROR);
    };
    // A blocked PIN 1 is the card's to answer, but a held value is
    // never handed out for one; the lock is reported as the reason.
    let no_pin_to_present = match pin1_status {
        PinStatus::Locked => CKR_PIN_LOCKED,
        PinStatus::Verified | PinStatus::Remaining(_) | PinStatus::NoInfo | PinStatus::Other(_) => {
            CKR_USER_NOT_LOGGED_IN
        }
    };
    let checkout = {
        let mut cache = pin_cache.lock().map_err(|_poisoned| CKR_DEVICE_ERROR)?;
        match live_directory {
            Some((_, live)) => {
                cache.checkout_pin1_with_parameters(&serial, card_events, live, pin1_status)
            }
            None => cache.checkout_pin1(&serial, card_events, resolved_scheme, pin1_status),
        }
    }
    .ok_or(no_pin_to_present)?;
    let secret =
        refineid_auth::UnvalidatedSecret::from_owned_bytes(checkout.pin().as_bytes().to_vec());
    let Ok(pin1) = refineid_auth::Pin1::reconstruct(secret) else {
        return Err(CKR_DEVICE_ERROR);
    };
    let answer = match live_directory {
        Some((_, live)) => card.verify_pin1_with_parameters(&live, pin1),
        None => card.verify_pin1_with_scheme(resolved_scheme, pin1),
    };
    let accepted = checkout.settle_verify(
        &mut pin_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        &answer,
    );
    let accepted = match (answer, accepted) {
        (Ok(VerifyOutcome::Ok), Some(accepted)) => accepted,
        (Ok(VerifyOutcome::WrongPin { .. }), _) => return Err(CKR_PIN_INCORRECT),
        (Ok(VerifyOutcome::Locked), _) => return Err(CKR_PIN_LOCKED),
        (Err(AuthError::RetryFloor(refusal)), _) => return Err(retry_floor_rv(refusal)),
        _ => return Err(CKR_DEVICE_ERROR),
    };
    let signed = sign_with_card(
        card,
        refineid_sign::SignScheme::from(resolved_scheme),
        live_directory.map(|(dir, _)| dir.auth_key_reference()),
        request,
    );
    accepted.settle_operation(
        &mut pin_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        signed.as_ref().err(),
    );
    signed.map_err(|_card_err| CKR_DEVICE_ERROR)
}

/// The card lane of each local reader this process has signed or
/// logged in on, by reader name.
static CARD_LANES: Mutex<BTreeMap<String, Arc<Mutex<()>>>> = Mutex::new(BTreeMap::new());

/// The card lane of `reader`: held by one PIN-bearing card operation at
/// a time, from before its PIN1 is checked out or verified until the
/// PIN1 is settled, so a concurrent operation on the same card waits
/// instead of finding the PIN1 out or interleaving its commands.
fn card_lane(reader: &ReaderId) -> Result<Arc<Mutex<()>>, CkRv> {
    let mut lanes = CARD_LANES.lock().map_err(|_poisoned| CKR_DEVICE_ERROR)?;
    Ok(Arc::clone(
        lanes.entry(reader.as_str().to_owned()).or_default(),
    ))
}

/// Ask the paired phone of `pair_id` for the signature of `input`
/// under `mechanism`.
///
/// The request is built once at this border: for `CKM_RSA_PKCS` the
/// caller's `DigestInfo` names the hash and carries the digest; for
/// `CKM_ECDSA` the caller's raw digest names the hash by its length
/// and travels at that length. The phone verifies PIN 1 on the
/// device, so no credential leaves this computer. One call per
/// `C_Sign`; an answer that misses [`REMOTE_SIGN_DEADLINE`], a
/// signature of the wrong length, or an unclassifiable outcome is
/// reported and never retried.
///
/// # Errors
/// [`CKR_DATA_INVALID`] / [`CKR_DATA_LEN_RANGE`] on bad input, the
/// [`RemoteSignError::ck_rv`] of the source's answer, or
/// [`CKR_DEVICE_ERROR`] when the signature is not the length the
/// key produces.
#[expect(
    clippy::redundant_pub_crate,
    reason = "private root module helper is used by sibling api module; plain pub would violate the public-surface typing grep"
)]
pub(super) fn remote_card_sign(
    source: &dyn RemoteTokenSource,
    pair_id: &RemoteSlotId,
    key: RemoteKey,
    context: &DisplayText,
    mechanism: Mechanism,
    input: &[u8],
) -> Result<Vec<u8>, CkRv> {
    let request = remote_signature_request(key, mechanism, input)?;
    let started = Instant::now();
    let signature = source
        .sign(pair_id, &request, context, REMOTE_SIGN_DEADLINE)
        .map_err(RemoteSignError::ck_rv)?;
    if started.elapsed() > REMOTE_SIGN_DEADLINE {
        crate::diag::diag!("remote_card_sign: the answer missed the deadline");
        return Err(RemoteSignError::Expired.ck_rv());
    }
    if signature.len() != key.signature_len() {
        crate::diag::diag!("remote_card_sign: signature length is not the key's");
        return Err(CKR_DEVICE_ERROR);
    }
    Ok(signature)
}

/// Build the typed request a phone signs, from the caller's PKCS#11
/// input shape.
///
/// # Errors
/// [`CKR_DATA_INVALID`] on a malformed or degenerate digest,
/// [`CKR_DATA_LEN_RANGE`] on an ECDSA digest of no SHA-2 length,
/// [`CKR_MECHANISM_INVALID`] when the mechanism does not fit the key.
fn remote_signature_request(
    key: RemoteKey,
    mechanism: Mechanism,
    input: &[u8],
) -> Result<SignatureRequest, CkRv> {
    let (algorithm, digest) = match mechanism {
        Mechanism::RsaPkcs => {
            let (hash, digest) = parse_digest_info(input)?;
            let algorithm = match hash {
                DigestInfoHash::Sha256 => RemoteSignatureAlgorithm::RsaPkcs1Sha256,
                DigestInfoHash::Sha384 => RemoteSignatureAlgorithm::RsaPkcs1Sha384,
                DigestInfoHash::Sha512 => RemoteSignatureAlgorithm::RsaPkcs1Sha512,
            };
            (algorithm, digest)
        }
        Mechanism::Ecdsa => {
            let algorithm = match input.len() {
                SHA256_LEN => RemoteSignatureAlgorithm::EcdsaSha256,
                SHA384_LEN => RemoteSignatureAlgorithm::EcdsaSha384,
                SHA512_LEN => RemoteSignatureAlgorithm::EcdsaSha512,
                _ => return Err(CKR_DATA_LEN_RANGE),
            };
            reject_degenerate_digest(input)?;
            (algorithm, input)
        }
    };
    SignatureRequest::new(key.profile(), algorithm, digest.to_vec()).map_err(|error| match error {
        RemoteOperationError::IncompatibleAlgorithm => CKR_MECHANISM_INVALID,
        RemoteOperationError::DigestLength { .. } => CKR_DATA_LEN_RANGE,
        RemoteOperationError::UnknownName
        | RemoteOperationError::EmptyDisplayText
        | RemoteOperationError::DisplayTextTooLong => CKR_DEVICE_ERROR,
    })
}

/// The key a remote token serves: one of the two authentication key
/// profiles a FINEID card carries, decided from the certificate's
/// public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteKey {
    /// RSA-3072 (FINEID S4-1 v3.1).
    Rsa3072,
    /// ECDSA over P-384 (FINEID S4-1 v4.0).
    EcdsaP384,
}

impl RemoteKey {
    /// The registered key profile the request asserts.
    #[must_use]
    pub(crate) const fn profile(self) -> RemoteKeyProfile {
        match self {
            Self::Rsa3072 => RemoteKeyProfile::Rsa3072,
            Self::EcdsaP384 => RemoteKeyProfile::EcdsaP384,
        }
    }

    /// The length of every signature the key produces: the PKCS#1
    /// block for RSA, the fixed-width `r || s` for ECDSA.
    #[must_use]
    pub(crate) const fn signature_len(self) -> usize {
        match self {
            Self::Rsa3072 => RSA3072_SIGNATURE_BYTES,
            Self::EcdsaP384 => ECDSA_P384_SIGNATURE_BYTES,
        }
    }
}

/// Token objects for a phone-served card, from the certificate the
/// source checked on its session; the serial names the pairing, the
/// persisted CA certificates complete the chain, and the phone gates
/// the key ([`KeyGate::Device`]).
///
/// # Errors
/// [`CKR_DEVICE_ERROR`] if the certificate does not parse or carries
/// a key outside the two FINEID authentication profiles.
#[expect(
    clippy::redundant_pub_crate,
    reason = "private root module helper is used by sibling state module; plain pub would violate the public-surface typing grep"
)]
pub(super) fn remote_token_objects(
    pair_id: &RemoteSlotId,
    certificate: &SessionCertificate,
) -> Result<TokenObjects, CkRv> {
    let mut objects = TokenObjects::from_cert_der(certificate.as_der().to_vec(), KeyGate::Device)?;
    objects.remote_key()?;
    objects.set_token_serial(pair_id.token_serial());
    let cas = load_persisted_ca_certs();
    for ca in ca_chain_for_leaf(&objects.auth_cert, &cas) {
        objects.push_ca_cert(ca);
    }
    Ok(objects)
}

/// Verify a `C_Login` PIN on the live card and hold it once the card
/// accepts it ([`PinSafetyCache::store_pin1`]): an accepted VERIFY
/// restores PIN1's retry counter to its five-try limit (FINEID S1 v4.2
/// section 3.5), while the retry floor refuses one try left or
/// an unreadable counter before any VERIFY is sent.
///
/// The held value is bound to the card's token serial and the reader's
/// card insertion and removal count, both read in the same card session
/// before the VERIFY; a failed pre-VERIFY read destroys any held PIN1
/// and refuses the login before any credential command is sent.
///
/// The VERIFY runs inside one PC/SC transaction that ends with a card
/// reset ([`PcscCard::pin_sequence`]): the login proves the PIN to this
/// module and leaves no verified state on the card for another PC/SC
/// client to use. Each signature presents PIN1 again.
#[expect(
    clippy::redundant_pub_crate,
    reason = "private root module helper is used by sibling api module; plain pub would violate the public-surface typing grep"
)]
#[cfg(test)]
pub(super) fn card_login(
    kind: &SlotKind,
    pin_cache: &Arc<Mutex<PinSafetyCache>>,
    pin1: PinBytes,
) -> Result<(), CkRv> {
    card_login_with_profile(kind, pin_cache, pin1, &CardSessionProfile::Fineid)
}

/// Log in under `profile`.
pub(super) fn card_login_with_profile(
    kind: &SlotKind,
    pin_cache: &Arc<Mutex<PinSafetyCache>>,
    pin1: PinBytes,
    profile: &CardSessionProfile,
) -> Result<(), CkRv> {
    // Protected authentication path: the paired device verifies PIN1 in
    // its own protected storage, so there is no secret for this
    // computer to accept or check. Reaching this arm requires a
    // host-admitted pairing, not a reader name.
    if kind.is_remote() {
        return Ok(());
    }
    let backend = PcscBackend;
    let Some(reader) = kind.local_reader() else {
        clear_positive(pin_cache);
        return Err(CKR_DEVICE_ERROR);
    };
    // The reader to open is this one; a remote slot has no local
    // reader and never reaches here. The lane keeps this process's
    // other PIN-bearing operations on this reader waiting until the
    // VERIFY is settled; the PIN arrived with the call, so nothing
    // non-card happens while the card is open.
    let lane = card_lane(reader).inspect_err(|_lane_err| clear_positive(pin_cache))?;
    let _turn = lane
        .lock()
        .inspect_err(|_poisoned| clear_positive(pin_cache))
        .map_err(|_poisoned| CKR_DEVICE_ERROR)?;
    let Ok(card) = backend.open_session(reader, ReaderAccessCap::PinSequence) else {
        clear_positive(pin_cache);
        return Err(CKR_DEVICE_ERROR);
    };
    card.pin_sequence(|mut card| {
        run_card_login_with_profile(
            &mut card,
            || {
                backend
                    .card_events(reader)
                    .map_err(|_status_err| CKR_DEVICE_ERROR)
            },
            pin_cache,
            pin1,
            profile,
        )
    })
    .inspect_err(|_transaction_err| clear_positive(pin_cache))
    .map_err(|_transaction_err| CKR_DEVICE_ERROR)?
}

/// Run the card-session steps of [`card_login`] against `card` and
/// `read_card_events`, destroying any held PIN1 when a pre-VERIFY read,
/// the retry floor, or the VERIFY itself fails.
#[cfg(test)]
fn run_card_login<T, F>(
    card: &mut T,
    read_card_events: F,
    pin_cache: &Arc<Mutex<PinSafetyCache>>,
    pin1: PinBytes,
) -> Result<(), CkRv>
where
    T: CardTransport,
    F: FnOnce() -> Result<u32, CkRv>,
{
    run_card_login_with_profile(
        card,
        read_card_events,
        pin_cache,
        pin1,
        &CardSessionProfile::Fineid,
    )
}

fn run_card_login_with_profile<T, F>(
    card: &mut T,
    read_card_events: F,
    pin_cache: &Arc<Mutex<PinSafetyCache>>,
    pin1: PinBytes,
    profile: &CardSessionProfile,
) -> Result<(), CkRv>
where
    T: CardTransport,
    F: FnOnce() -> Result<u32, CkRv>,
{
    let (live_directory, resolved_scheme, pin1_status) = match profile {
        CardSessionProfile::Fineid => {
            if card.select_pkcs15_application().is_err() {
                clear_positive(pin_cache);
                return Err(CKR_DEVICE_ERROR);
            }
            let (scheme, status) = match card.pin1_status_and_scheme() {
                Ok(resolved) => resolved,
                Err(_status_err) => {
                    clear_positive(pin_cache);
                    return Err(CKR_DEVICE_ERROR);
                }
            };
            (None, scheme, status)
        }
        CardSessionProfile::Directory(directory) => {
            let live = match confirm_live_directory_pin1(card, directory) {
                Ok(live) => live,
                Err(error) => {
                    clear_positive(pin_cache);
                    return Err(error);
                }
            };
            let status = match card.pin_status_for_parameters(&live) {
                Ok(status) => status,
                Err(_status_err) => {
                    clear_positive(pin_cache);
                    return Err(CKR_DEVICE_ERROR);
                }
            };
            (Some((directory, live)), live.scheme(), status)
        }
    };
    if !pin1_status_permits_reusable_cache(pin1_status, resolved_scheme) {
        clear_positive(pin_cache);
    }
    if let Err(error) = pin1_verify_guard(pin1_status, resolved_scheme) {
        clear_positive(pin_cache);
        return Err(error);
    }
    let serial = match live_token_serial_in_application(
        card,
        live_directory.map(|(dir, _)| dir.application_aid()),
        resolved_scheme,
    ) {
        Ok(serial) => serial,
        Err(error) => {
            clear_positive(pin_cache);
            return Err(error);
        }
    };
    let card_events = match read_card_events() {
        Ok(events) => events,
        Err(error) => {
            clear_positive(pin_cache);
            return Err(error);
        }
    };
    // The cache mutex is bookkeeping and is never held across a card
    // exchange: rejection memory is consulted and released before
    // the VERIFY, and the answer is settled under a second lock. The
    // reader's lane, held by `card_login`, serialises PIN-bearing
    // operations.
    {
        let mut cache = pin_cache.lock().map_err(|_poisoned| CKR_DEVICE_ERROR)?;
        if cache.is_rejected(&serial, &pin1) {
            cache.clear_positive();
            return Err(CKR_PIN_INCORRECT);
        }
    }
    let secret = refineid_auth::UnvalidatedSecret::from_owned_bytes(pin1.as_bytes().to_vec());
    let Ok(pin1_val) = refineid_auth::Pin1::reconstruct(secret) else {
        clear_positive(pin_cache);
        return Err(CKR_PIN_INCORRECT);
    };
    if let Some((_, live)) = live_directory
        && live
            .check_length(CredentialRole::Pin1, pin1_val.digit_count())
            .is_err()
    {
        clear_positive(pin_cache);
        return Err(CKR_PIN_LEN_RANGE);
    }
    let outcome = match live_directory {
        Some((_, live)) => card.verify_pin1_with_parameters(&live, pin1_val),
        None => card.verify_pin1_with_scheme(resolved_scheme, pin1_val),
    };
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(AuthError::RetryFloor(refusal)) => {
            clear_positive(pin_cache);
            return Err(retry_floor_rv(refusal));
        }
        Err(AuthError::PinLength(_)) => {
            clear_positive(pin_cache);
            return Err(CKR_PIN_LEN_RANGE);
        }
        Err(AuthError::Pin2ChangeRequired) => {
            clear_positive(pin_cache);
            return Err(CKR_PIN_EXPIRED);
        }
        Err(
            AuthError::Transport(_)
            | AuthError::Outcome(_)
            | AuthError::Command(_)
            | AuthError::UnsupportedSlot { .. },
        ) => {
            clear_positive(pin_cache);
            return Err(CKR_DEVICE_ERROR);
        }
    };
    let mut cache = pin_cache.lock().map_err(|_poisoned| CKR_DEVICE_ERROR)?;
    match live_directory {
        Some((_, live)) => {
            settle_directory_login(&mut cache, serial, card_events, live, pin1, outcome)
        }
        None => settle_login(
            &mut cache,
            serial,
            card_events,
            resolved_scheme,
            pin1,
            outcome,
        ),
    }
}

/// Settle a `C_Login` VERIFY by the card's answer: hold an accepted
/// value under `scheme` (whose counter the card has restored to its
/// profile's retry limit); remember a refused value as rejected;
/// clear any held value for a blocked PIN or any other status word.
fn settle_login(
    cache: &mut PinSafetyCache,
    serial: TokenSerial,
    card_events: u32,
    scheme: PinReferenceScheme,
    pin1: PinBytes,
    outcome: VerifyOutcome,
) -> Result<(), CkRv> {
    match outcome {
        VerifyOutcome::Ok => cache
            .store_pin1(serial, card_events, scheme, pin1)
            .inspect_err(|_rejected| cache.clear_positive())
            .map_err(|_rejected| CKR_PIN_INCORRECT),
        VerifyOutcome::WrongPin { .. } => {
            cache.record_rejected(&serial, &pin1);
            Err(CKR_PIN_INCORRECT)
        }
        VerifyOutcome::Locked => {
            cache.clear_positive();
            Err(CKR_PIN_LOCKED)
        }
        VerifyOutcome::Other(_sw) => {
            cache.clear_positive();
            Err(CKR_DEVICE_ERROR)
        }
    }
}

/// Settle a `C_Login` VERIFY for an ISO/IEC 7816-15 directory-discovered
/// card, binding the held PIN1 to the exact live [`CardPinParameters`].
fn settle_directory_login(
    cache: &mut PinSafetyCache,
    serial: TokenSerial,
    card_events: u32,
    parameters: CardPinParameters,
    pin1: PinBytes,
    outcome: VerifyOutcome,
) -> Result<(), CkRv> {
    match outcome {
        VerifyOutcome::Ok => cache
            .store_pin1_with_parameters(serial, card_events, parameters, pin1)
            .inspect_err(|_rejected| cache.clear_positive())
            .map_err(|_rejected| CKR_PIN_INCORRECT),
        VerifyOutcome::WrongPin { .. } => {
            cache.record_rejected(&serial, &pin1);
            Err(CKR_PIN_INCORRECT)
        }
        VerifyOutcome::Locked => {
            cache.clear_positive();
            Err(CKR_PIN_LOCKED)
        }
        VerifyOutcome::Other(_sw) => {
            cache.clear_positive();
            Err(CKR_DEVICE_ERROR)
        }
    }
}

/// Apply the shared retry floor to the PIN 1 status login and signing
/// read for the cache's sake, so a refusal is reported before the held
/// or typed value is consulted. The VERIFY applies the same rule itself
/// on its own probe; this is the same answer earlier, not a second
/// rule. A PIN 1 at one try left answers as locked, since this
/// module never spends the last attempt (on a three-try Estonian eID
/// card, two wrong entries drop the counter to one and hit this floor on
/// the next login, intentionally surfacing `CKR_PIN_LOCKED` rather than
/// risking lockout); a counter above the profile's limit or unreadable is
/// a device error. At no tries left or blocked the VERIFY goes to the
/// card, whose answer is reported.
const fn pin1_verify_guard(status: PinStatus, scheme: PinReferenceScheme) -> Result<(), CkRv> {
    match check_retry_floor_with_scheme(FlooredCredential::Pin1, status, scheme) {
        Ok(()) => Ok(()),
        Err(refusal) => Err(retry_floor_rv(refusal)),
    }
}

/// The return value a retry-floor refusal answers: `CKR_PIN_LOCKED` at
/// one try left, `CKR_DEVICE_ERROR` at a counter the card did
/// not report.
const fn retry_floor_rv(refusal: RetryFloorRefusal) -> CkRv {
    match refusal {
        RetryFloorRefusal::TriesBelowFloor { .. } => CKR_PIN_LOCKED,
        RetryFloorRefusal::CounterUnreadable { .. } => CKR_DEVICE_ERROR,
    }
}

/// Read the live card's binding serial for [`PinSafetyCache`].
///
/// Prefers EF.TokenInfo under `aid` (or the standard PKCS#15 AID when
/// `aid` is `None`). If an Estonian card lacks a usable EF.TokenInfo
/// serial (non-transport, non-security-status failure), falls back to
/// its printed document number (matching [`build_token_objects`]) and
/// immediately re-selects `aid` (or the PKCS#15 application) because
/// `read_document_number` traverses from the MF.
fn live_token_serial_in_application<T: CardTransport>(
    card: &mut T,
    aid: Option<&Aid>,
    scheme: PinReferenceScheme,
) -> Result<TokenSerial, CkRv> {
    let token_info = match aid {
        Some(aid) => card.read_token_info_in_application(aid),
        None => card.read_token_info(),
    };
    match token_info {
        Ok(info) => {
            if let Some(serial) = info
                .serial_number_hex()
                .cloned()
                .map(render_token_serial)
                .filter(|serial| !serial.as_str().is_empty())
            {
                return Ok(serial);
            }
        }
        Err(
            Pkcs15Error::Transport(_)
            | Pkcs15Error::Outcome(_)
            | Pkcs15Error::Aid(_)
            | Pkcs15Error::Command(_)
            | Pkcs15Error::Status(
                StatusWord::SecurityNotSatisfied | StatusWord::SmDataObjectsIncorrect,
            ),
        ) => {
            return Err(CKR_DEVICE_ERROR);
        }
        Err(
            Pkcs15Error::Status(_)
            | Pkcs15Error::Empty
            | Pkcs15Error::TooLarge
            | Pkcs15Error::InvalidData(_),
        ) => {}
    }
    if scheme == PinReferenceScheme::Estonian {
        let number = card
            .read_document_number()
            .map_err(|_read_err| CKR_DEVICE_ERROR)?;
        match aid {
            Some(aid) => card.select_application(aid),
            None => card.select_pkcs15_application(),
        }
        .map_err(|_select_err| CKR_DEVICE_ERROR)?;
        let serial = TokenSerial::new(number.as_str().to_owned());
        if !serial.as_str().is_empty() {
            return Ok(serial);
        }
    }
    Err(CKR_DEVICE_ERROR)
}

fn clear_positive(pin_cache: &Arc<Mutex<PinSafetyCache>>) {
    pin_cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear_positive();
}

/// Change PIN1 on the card at `reader` under `profile`.
///
/// Only compiled into the `pin-change` build; the default
/// (login-only) beta stubs `C_SetPIN`, so this has no caller there.
///
/// # Errors
/// [`CKR_PIN_INCORRECT`] when the current PIN is wrong,
/// [`CKR_PIN_LOCKED`] when the slot is blocked or the retry floor
/// refuses the change at one try left,
/// [`CKR_PIN_LEN_RANGE`] when the new PIN's length is outside the
/// card's accepted bounds,
/// [`CKR_DEVICE_ERROR`] on any card / transport failure, an unreadable
/// counter, or a directory EF.AOD confirmation failure.
#[cfg(feature = "pin-change")]
#[expect(
    clippy::redundant_pub_crate,
    reason = "private root module helper is called from sibling api module; plain pub would violate the public-surface typing grep"
)]
pub(super) fn card_change_pin1_with_profile(
    reader: &ReaderId,
    current_pin1: PinBytes,
    new_pin1: PinBytes,
    profile: &CardSessionProfile,
) -> Result<(), CkRv> {
    let backend = PcscBackend;
    // SELECT -> probe -> length read -> CHANGE REFERENCE DATA is one
    // held transaction, ended with a card reset; both PINs arrived
    // with the call.
    let card = backend
        .open_session(reader, ReaderAccessCap::PinSequence)
        .map_err(|_open_err| CKR_DEVICE_ERROR)?;
    card.pin_sequence(|mut card| {
        run_card_change_pin1_with_profile(&mut card, current_pin1, new_pin1, profile)
    })
    .map_err(|_transaction_err| CKR_DEVICE_ERROR)?
}

#[cfg(feature = "pin-change")]
fn run_card_change_pin1_with_profile<T: CardTransport>(
    card: &mut T,
    current_pin1: PinBytes,
    new_pin1: PinBytes,
    profile: &CardSessionProfile,
) -> Result<(), CkRv> {
    let curr_secret =
        refineid_auth::UnvalidatedSecret::from_owned_bytes(current_pin1.as_bytes().to_vec());
    let Ok(curr_pin) = refineid_auth::Pin1::reconstruct(curr_secret) else {
        return Err(CKR_PIN_INCORRECT);
    };
    let new_secret =
        refineid_auth::UnvalidatedSecret::from_owned_bytes(new_pin1.as_bytes().to_vec());
    let Ok(new_pin) = refineid_auth::Pin1::reconstruct(new_secret) else {
        return Err(CKR_PIN_LEN_RANGE);
    };
    let outcome = match profile {
        CardSessionProfile::Fineid => {
            card.select_pkcs15_application()
                .map_err(|_select_err| CKR_DEVICE_ERROR)?;
            // The empty-body VERIFY probe consumes no retry and resolves the
            // numbering the length read and the change address. The change
            // itself probes PIN 1's counter again and applies the retry
            // floor before CHANGE REFERENCE DATA.
            let scheme = card
                .resolve_pin_reference_scheme()
                .map_err(|_probe_err| CKR_DEVICE_ERROR)?;
            // Reads only; no retry counter is touched.
            let lengths = card
                .read_card_pin_lengths_with_scheme(scheme)
                .map_err(|_lengths_err| CKR_DEVICE_ERROR)?;
            // A current PIN of a length the card does not accept cannot be
            // the card's PIN1, so it is refused as incorrect, as above;
            // the length refusal left for `change_pin1` is the new PIN's.
            if lengths.check_pin1(&curr_pin).is_err() {
                return Err(CKR_PIN_INCORRECT);
            }
            card.change_pin1(&lengths, curr_pin, new_pin)
        }
        CardSessionProfile::Directory(directory) => {
            let live = confirm_live_directory_pin1(card, directory)?;
            if live
                .check_length(CredentialRole::Pin1, curr_pin.digit_count())
                .is_err()
            {
                return Err(CKR_PIN_INCORRECT);
            }
            if live
                .check_length(CredentialRole::Pin1, new_pin.digit_count())
                .is_err()
            {
                return Err(CKR_PIN_LEN_RANGE);
            }
            card.change_pin1_with_parameters(&live, curr_pin, new_pin)
        }
    }
    .map_err(|change_err| match change_err {
        AuthError::PinLength(_) => CKR_PIN_LEN_RANGE,
        AuthError::RetryFloor(refusal) => retry_floor_rv(refusal),
        AuthError::Pin2ChangeRequired => CKR_PIN_EXPIRED,
        AuthError::Transport(_)
        | AuthError::Outcome(_)
        | AuthError::Command(_)
        | AuthError::UnsupportedSlot { .. } => CKR_DEVICE_ERROR,
    })?;
    match outcome {
        refineid_auth::ManageOutcome::Ok => Ok(()),
        refineid_auth::ManageOutcome::WrongCredential { .. } => Err(CKR_PIN_INCORRECT),
        refineid_auth::ManageOutcome::Locked => Err(CKR_PIN_LOCKED),
        refineid_auth::ManageOutcome::Other(_sw) => Err(CKR_DEVICE_ERROR),
    }
}

#[cfg(test)]
mod personal_code_tests {
    use super::PersonalCode;

    #[test]
    fn the_code_is_the_last_segment_of_the_common_name() {
        for (common_name, expected) in [
            ("TESTI,MATTI TAPIO,39901010000", "39901010000"),
            ("TESTI,MATTI TAPIO,39901010000 ", "39901010000"),
            ("TESTI,MATTI TAPIO,39901010000,", "39901010000"),
            ("TESTI MATTI TAPIO 12345678X", "12345678X"),
            ("TESTI MATTI TAPIO 12345678X ", "12345678X"),
        ] {
            let code = PersonalCode::from_subject_common_name(common_name)
                .unwrap_or_else(|| panic!("{common_name:?} names a code"));
            assert_eq!(code.into_string(), expected);
        }
    }

    #[test]
    fn the_serial_number_carries_the_code_and_the_estonian_prefix_is_stripped() {
        for (value, expected) in [
            ("PNOEE-39901010000", "39901010000"),
            (" PNOEE-39901010000 ", "39901010000"),
            ("12345678X", "12345678X"),
            (" 12345678X ", "12345678X"),
        ] {
            let code = PersonalCode::from_serial_number(value)
                .unwrap_or_else(|| panic!("{value:?} names a code"));
            assert_eq!(code.into_string(), expected);
        }
    }

    #[test]
    fn a_serial_number_without_a_holder_code_shape_is_refused() {
        for value in [
            "PNOEE-3990101000",
            "PNOEE-39901010000X",
            "PNOEE-12345678X",
            "PNOEE- 39901010000",
            "1234567",
            "12345678!",
            "123456789012",
            "",
        ] {
            assert!(
                PersonalCode::from_serial_number(value).is_none(),
                "{value:?} must not parse as a personal code"
            );
        }
    }

    #[test]
    fn a_common_name_without_a_code_names_no_personal_code() {
        for common_name in [
            "TESTI MATTI",
            "ACME OY 2024",
            "TESTI,MATTI,12345",
            "TESTI,MATTI,123456",
            "TESTI MATTI 140378-71J",
            "TESTI MATTI 123456789012345678901",
            "TESTI MATTI 1234567!",
        ] {
            assert!(
                PersonalCode::from_subject_common_name(common_name).is_none(),
                "{common_name:?} must not parse as a personal code"
            );
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "unit tests assert on fixed offsets of compile-time-known byte fixtures; production code stays panic-free."
)]
mod tests {
    use refineid_apdu::{PinRetries, StatusWord};
    use refineid_auth::PinStatus;

    use super::{
        DER_LONG_FORM_ONE_OCTET, DER_TAG_INTEGER, DER_TAG_OCTET_STRING, OBJ_CERTIFICATE,
        OBJ_PRIVATE_KEY, OBJ_PROFILE, OBJ_PUBLIC_KEY, ObjectKind, OwnedCert, der_integer,
        der_octet_string, pin1_verify_guard,
    };
    use crate::ck::{CKR_DEVICE_ERROR, CKR_PIN_LOCKED};

    #[test]
    fn pin1_verify_guard_refuses_the_last_try_and_an_unreadable_counter() {
        let retries = |count| {
            PinRetries::from_nibble(count).expect("test retry count fits the status-word nibble")
        };
        let citizen = refineid_auth::PinReferenceScheme::Citizen;
        let estonian = refineid_auth::PinReferenceScheme::Estonian;

        assert_eq!(
            pin1_verify_guard(PinStatus::Remaining(retries(5)), citizen),
            Ok(())
        );
        assert_eq!(
            pin1_verify_guard(PinStatus::Remaining(retries(4)), citizen),
            Ok(())
        );
        assert_eq!(
            pin1_verify_guard(PinStatus::Remaining(retries(3)), citizen),
            Ok(())
        );
        assert_eq!(
            pin1_verify_guard(PinStatus::Remaining(retries(2)), citizen),
            Ok(())
        );
        assert_eq!(
            pin1_verify_guard(PinStatus::Remaining(retries(3)), estonian),
            Ok(())
        );
        assert_eq!(
            pin1_verify_guard(PinStatus::Remaining(retries(2)), estonian),
            Ok(())
        );
        assert_eq!(
            pin1_verify_guard(PinStatus::Remaining(retries(4)), estonian),
            Err(CKR_DEVICE_ERROR)
        );
        assert_eq!(
            pin1_verify_guard(PinStatus::Remaining(retries(1)), citizen),
            Err(CKR_PIN_LOCKED)
        );
        assert_eq!(
            pin1_verify_guard(PinStatus::Remaining(retries(1)), estonian),
            Err(CKR_PIN_LOCKED)
        );
        // At no tries left or blocked the VERIFY goes to the card, which
        // answers blocked and spends nothing.
        assert_eq!(
            pin1_verify_guard(PinStatus::Remaining(retries(0)), citizen),
            Ok(())
        );
        assert_eq!(pin1_verify_guard(PinStatus::Locked, citizen), Ok(()));
        assert_eq!(pin1_verify_guard(PinStatus::Verified, citizen), Ok(()));
        assert_eq!(
            pin1_verify_guard(PinStatus::NoInfo, citizen),
            Err(CKR_DEVICE_ERROR)
        );
        assert_eq!(
            pin1_verify_guard(
                PinStatus::Other(StatusWord::from_bytes(0x6F, 0x00)),
                citizen
            ),
            Err(CKR_DEVICE_ERROR)
        );
    }

    #[test]
    fn object_kind_handle_round_trip() {
        assert_eq!(
            ObjectKind::from_handle(OBJ_CERTIFICATE),
            Some(ObjectKind::Certificate)
        );
        assert_eq!(
            ObjectKind::from_handle(OBJ_PRIVATE_KEY),
            Some(ObjectKind::PrivateKey)
        );
        assert_eq!(
            ObjectKind::from_handle(OBJ_PUBLIC_KEY),
            Some(ObjectKind::PublicKey)
        );
        assert_eq!(
            ObjectKind::from_handle(OBJ_PROFILE),
            Some(ObjectKind::Profile)
        );
        assert_eq!(ObjectKind::from_handle(0), None);
        assert_eq!(ObjectKind::Certificate.handle(), OBJ_CERTIFICATE);
        assert_eq!(ObjectKind::PrivateKey.handle(), OBJ_PRIVATE_KEY);
        assert_eq!(ObjectKind::PublicKey.handle(), OBJ_PUBLIC_KEY);
        assert_eq!(ObjectKind::Profile.handle(), OBJ_PROFILE);
    }

    /// Optional key attributes are answered explicitly, including the
    /// operations this token does not perform and the key pair's on-card
    /// generation.
    #[test]
    fn key_locality_and_unused_usages_are_answered() {
        use crate::ck::{CK_FALSE, CK_TRUE, CKA_DECRYPT, CKA_LOCAL, CKA_VERIFY_RECOVER};

        const TEST_CERT_DER: &[u8] =
            include_bytes!("../test-certs/fineid-intermediate-01-citizen-g4e.der");
        let objects =
            super::TokenObjects::from_cert_der(TEST_CERT_DER.to_vec(), super::KeyGate::Login)
                .expect("token objects from cert der");
        let value = |kind, attr| {
            objects
                .attribute(kind, attr)
                .and_then(|value| value.as_bytes().map(<[u8]>::to_vec))
                .expect("attribute present")
        };

        assert_eq!(
            value(ObjectKind::PublicKey, CKA_VERIFY_RECOVER),
            vec![CK_FALSE]
        );
        assert_eq!(value(ObjectKind::PublicKey, CKA_LOCAL), vec![CK_TRUE]);
        assert_eq!(value(ObjectKind::PrivateKey, CKA_DECRYPT), vec![CK_FALSE]);
        assert_eq!(value(ObjectKind::PrivateKey, CKA_LOCAL), vec![CK_TRUE]);
    }

    /// The profile object is a constant of the module: a public,
    /// unmodifiable token object claiming the public-certificates
    /// profile and no other, on a login-gated token with no CA
    /// certificate as much as on one with them.
    #[test]
    fn the_profile_object_claims_public_certificates_only() {
        use crate::ck::{
            CK_FALSE, CK_TRUE, CKA_CLASS, CKA_LABEL, CKA_MODIFIABLE, CKA_PRIVATE, CKA_PROFILE_ID,
            CKA_TOKEN, CKO_PROFILE, CKP_AUTHENTICATION_TOKEN, CKP_PUBLIC_CERTIFICATES_TOKEN,
        };

        const TEST_CA_1_DER: &[u8] =
            include_bytes!("../test-certs/fineid-intermediate-01-citizen-g4e.der");
        let mut objects =
            super::TokenObjects::from_cert_der(TEST_CA_1_DER.to_vec(), super::KeyGate::Login)
                .expect("token objects from cert der");

        let ulong = |value: crate::ck::CkUlong| value.to_ne_bytes().to_vec();
        let profile_class = [(CKA_CLASS, ulong(CKO_PROFILE))];
        let profiles = |objects: &super::TokenObjects| {
            objects
                .all_object_kinds()
                .into_iter()
                .filter(|kind| objects.matches(*kind, &profile_class))
                .collect::<Vec<_>>()
        };
        assert_eq!(profiles(&objects), vec![ObjectKind::Profile]);
        objects.push_ca_cert(OwnedCert::from_der(TEST_CA_1_DER).expect("valid cert"));
        assert_eq!(profiles(&objects), vec![ObjectKind::Profile]);

        let read = |attr| {
            objects
                .attribute(ObjectKind::Profile, attr)
                .and_then(|value| value.as_bytes().map(<[u8]>::to_vec))
        };
        assert_eq!(read(CKA_CLASS), Some(ulong(CKO_PROFILE)));
        assert_eq!(
            read(CKA_PROFILE_ID),
            Some(ulong(CKP_PUBLIC_CERTIFICATES_TOKEN))
        );
        assert_eq!(read(CKA_TOKEN), Some(vec![CK_TRUE]));
        assert_eq!(read(CKA_PRIVATE), Some(vec![CK_FALSE]));
        assert_eq!(read(CKA_MODIFIABLE), Some(vec![CK_FALSE]));
        assert_eq!(read(CKA_LABEL), None);

        // NSS's own search template, then the one profile this token
        // must never claim.
        let nss_template = [(CKA_TOKEN, vec![CK_TRUE]), (CKA_CLASS, ulong(CKO_PROFILE))];
        assert!(objects.matches(ObjectKind::Profile, &nss_template));
        let authentication_token = [(CKA_PROFILE_ID, ulong(CKP_AUTHENTICATION_TOKEN))];
        assert!(
            objects
                .all_object_kinds()
                .into_iter()
                .all(|kind| !objects.matches(kind, &authentication_token))
        );
    }

    #[test]
    fn empty_der_span_is_an_absent_attribute() {
        const EMPTY_SPAN: &[u8] = &[];
        const NON_EMPTY_SPAN: &[u8] = b"non-empty";
        assert_eq!(super::non_empty(EMPTY_SPAN), None);
        assert_eq!(super::non_empty(NON_EMPTY_SPAN), Some(NON_EMPTY_SPAN));
    }

    #[test]
    fn der_integer_short_form() {
        const TEST_SERIAL_BYTES: [u8; 3] = [1, 2, 3];
        let tlv = der_integer(&TEST_SERIAL_BYTES);
        let mut expected = Vec::with_capacity(TEST_SERIAL_BYTES.len().saturating_add(2));
        expected.push(DER_TAG_INTEGER);
        expected.push(u8::try_from(TEST_SERIAL_BYTES.len()).expect("test serial len fits in u8"));
        expected.extend_from_slice(&TEST_SERIAL_BYTES);
        assert_eq!(tlv, expected);
    }

    #[test]
    fn der_octet_string_short_form() {
        const TEST_OCTETS: &[u8] = b"sample-point-bytes";
        let tlv = der_octet_string(TEST_OCTETS);
        let mut expected = Vec::with_capacity(TEST_OCTETS.len().saturating_add(2));
        expected.push(DER_TAG_OCTET_STRING);
        expected.push(u8::try_from(TEST_OCTETS.len()).expect("test octet len fits in u8"));
        expected.extend_from_slice(TEST_OCTETS);
        assert_eq!(tlv, expected);
    }

    #[test]
    fn der_length_long_form_one_octet() {
        const TEST_PAYLOAD_LEN: usize = 200;
        const ZERO_BYTE: u8 = 0;
        const TAG_OVERHEAD_BYTES: usize = 1;
        const LENGTH_FLAG_BYTES: usize = 1;
        const LENGTH_VALUE_BYTES: usize = 1;
        const TOTAL_HEADER_BYTES: usize =
            TAG_OVERHEAD_BYTES + LENGTH_FLAG_BYTES + LENGTH_VALUE_BYTES;

        let body = vec![ZERO_BYTE; TEST_PAYLOAD_LEN];
        let tlv = der_octet_string(&body);
        assert_eq!(tlv[0], DER_TAG_OCTET_STRING);
        assert_eq!(tlv[1], DER_LONG_FORM_ONE_OCTET);
        assert_eq!(
            tlv[2],
            u8::try_from(TEST_PAYLOAD_LEN).expect("200 fits in u8")
        );
        assert_eq!(tlv.len(), TEST_PAYLOAD_LEN + TOTAL_HEADER_BYTES);
    }

    #[test]
    fn refined_trust_store_invariants() {
        const INITIAL_COUNT: usize = 2;
        const OUT_OF_BOUNDS_INDEX: usize = 99;

        const TEST_CA_1_DER: &[u8] =
            include_bytes!("../test-certs/fineid-intermediate-01-citizen-g4e.der");
        const TEST_CA_2_DER: &[u8] =
            include_bytes!("../test-certs/fineid-intermediate-02-citizen-g4r.der");

        let cert1 = OwnedCert::from_der(TEST_CA_1_DER).expect("valid cert1");
        let cert2 = OwnedCert::from_der(TEST_CA_2_DER).expect("valid cert2");

        let mut store = super::RefinedTrustStore::default();
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);

        store.push_anchor(super::CaObject::new(cert1.clone()));
        store.push_anchor(super::CaObject::new(cert2.clone()));
        assert_eq!(store.len(), INITIAL_COUNT);
        assert!(!store.is_empty());

        // Invariant 1: Zero duplicate certificates on push or prepend
        store.push_anchor(super::CaObject::new(cert1.clone()));
        assert_eq!(store.len(), INITIAL_COUNT);
        store.prepend_anchor(super::CaObject::new(cert2.clone()));
        assert_eq!(store.len(), INITIAL_COUNT);

        // Invariant 2: Total lookup without panicking
        assert!(store.get(0).is_some());
        assert!(store.get(1).is_some());
        assert!(store.get(OUT_OF_BOUNDS_INDEX).is_none());

        // Invariant 3: Iteration
        let count = store.iter().count();
        assert_eq!(count, INITIAL_COUNT);
    }

    #[test]
    fn persistent_ca_roundtrip_and_pruning() {
        const TEST_CA_1_DER: &[u8] =
            include_bytes!("../test-certs/fineid-intermediate-01-citizen-g4e.der");

        let unique_name = format!("refineid-test-ca-cache-pkcs11-{}", std::process::id());
        let temp_dir = std::env::temp_dir().join(unique_name);
        let _ = std::fs::remove_dir_all(&temp_dir);
        let _ = std::fs::create_dir_all(&temp_dir);

        let cert1 = OwnedCert::from_der(TEST_CA_1_DER).expect("valid cert1");
        super::persist_ca_cert_to(&temp_dir, &cert1);

        // Plant an unparseable / corrupted file to verify purging
        let corrupt_path = temp_dir.join("corrupt.der");
        let _ = std::fs::write(&corrupt_path, b"not-a-valid-der-certificate");

        // Plant an oversized file (> 64 KB) to verify purging
        let oversized_path = temp_dir.join("oversized.der");
        let oversized_len = usize::try_from(super::MAX_CA_CERT_BYTES).unwrap_or(usize::MAX) + 1;
        let _ = std::fs::write(&oversized_path, vec![0u8; oversized_len]);

        let loaded = super::load_persisted_ca_certs_from(&temp_dir);
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].as_der(), cert1.as_der());

        // Corrupt and oversized files should have been purged
        assert!(!corrupt_path.exists());
        assert!(!oversized_path.exists());

        // Test object_exists and ca_object_for_kind
        let mut objects =
            super::TokenObjects::from_cert_der(TEST_CA_1_DER.to_vec(), super::KeyGate::Login)
                .expect("token objects from cert der");
        assert!(!objects.object_exists(ObjectKind::Ca(0)));

        objects.push_ca_cert(cert1);
        assert!(objects.object_exists(ObjectKind::Ca(0)));
        assert!(!objects.object_exists(ObjectKind::Ca(1)));
        assert_eq!(
            objects.all_object_kinds(),
            vec![
                ObjectKind::Certificate,
                ObjectKind::PublicKey,
                ObjectKind::PrivateKey,
                ObjectKind::Profile,
                ObjectKind::Ca(0),
                ObjectKind::Trust(0),
            ]
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[cfg(unix)]
    #[test]
    fn persistent_ca_writer_creates_private_dirs_and_files() {
        use std::os::unix::fs::PermissionsExt as _;

        const TEST_CA_1_DER: &[u8] =
            include_bytes!("../test-certs/fineid-intermediate-01-citizen-g4e.der");
        // The permission bits of `st_mode`: owner, group and other rwx.
        const PERMISSION_BITS: u32 = 0o777;

        let unique_name = format!("refineid-test-ca-cache-modes-{}", std::process::id());
        let temp_dir = std::env::temp_dir().join(unique_name);
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).expect("create test base dir");

        let parent_dir = temp_dir.join("refineid");
        let cache_dir = parent_dir.join("ca-certificates");
        let cert1 = OwnedCert::from_der(TEST_CA_1_DER).expect("valid cert1");
        super::persist_ca_cert_to(&cache_dir, &cert1);

        let mode_of = |path: &std::path::Path| {
            std::fs::metadata(path)
                .expect("cache path metadata")
                .permissions()
                .mode()
                & PERMISSION_BITS
        };
        assert_eq!(mode_of(&parent_dir), super::CA_CACHE_DIR_MODE);
        assert_eq!(mode_of(&cache_dir), super::CA_CACHE_DIR_MODE);

        let files: Vec<std::path::PathBuf> = std::fs::read_dir(&cache_dir)
            .expect("read cache dir")
            .flatten()
            .map(|entry| entry.path())
            .collect();
        assert_eq!(files.len(), 1);
        for file in &files {
            assert_eq!(mode_of(file), super::CA_CACHE_FILE_MODE);
        }

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn leaf_cert_rejected_by_ca_policy() {
        // BasicConstraints extension OID (2.5.29.19) DER OBJECT IDENTIFIER TLV
        const BASIC_CONSTRAINTS_OID_DER: &[u8] = b"\x06\x03\x55\x1d\x13";
        // Non-CA extension OID (2.5.29.20: CRL Number) DER OBJECT IDENTIFIER TLV
        const NON_CA_EXTENSION_OID_DER: &[u8] = b"\x06\x03\x55\x1d\x14";

        const CA_DER: &[u8] =
            include_bytes!("../test-certs/fineid-intermediate-01-citizen-g4e.der");
        let mut leaf_der = CA_DER.to_vec();
        let pos = leaf_der
            .windows(BASIC_CONSTRAINTS_OID_DER.len())
            .position(|w| w == BASIC_CONSTRAINTS_OID_DER)
            .expect("BasicConstraints found");
        let rpos = leaf_der
            .windows(BASIC_CONSTRAINTS_OID_DER.len())
            .rposition(|w| w == BASIC_CONSTRAINTS_OID_DER)
            .expect("BasicConstraints found");
        assert_eq!(
            pos, rpos,
            "BasicConstraints OID must appear uniquely in fixture"
        );
        leaf_der[pos..pos + BASIC_CONSTRAINTS_OID_DER.len()]
            .copy_from_slice(NON_CA_EXTENSION_OID_DER);

        let leaf = OwnedCert::from_der(&leaf_der).expect("valid leaf cert DER");
        assert!(!super::is_ca_cert(&leaf));
        assert!(!super::meets_ca_persistence_policy(&leaf));

        let unique_name = format!("refineid-test-leaf-rejection-{}", std::process::id());
        let temp_dir = std::env::temp_dir().join(unique_name);
        let _ = std::fs::remove_dir_all(&temp_dir);
        let _ = std::fs::create_dir_all(&temp_dir);

        // Directly plant the leaf certificate DER in cache dir
        let leaf_path = temp_dir.join("leaf.der");
        std::fs::write(&leaf_path, &leaf_der).expect("write leaf");

        let loaded = super::load_persisted_ca_certs_from(&temp_dir);
        assert!(loaded.is_empty());
        assert!(
            !leaf_path.exists(),
            "leaf certificate must be purged from cache"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn expired_ca_cert_purged_from_cache() {
        use spki::der::Encode as _;
        use spki::der::asn1::UtcTime;

        const CA_DER: &[u8] =
            include_bytes!("../test-certs/fineid-intermediate-01-citizen-g4e.der");
        let parsed_fixture = OwnedCert::from_der(CA_DER).expect("valid fixture DER");

        // Dynamically encode the fixture's actual parsed notAfter as ASN.1 UTCTime TLV
        let original_not_after_tlv = UtcTime::from_date_time(parsed_fixture.view().not_after)
            .expect("valid fixture notAfter in UTCTime window")
            .to_der()
            .expect("UTCTime encodes");

        // Construct an expired timestamp in the past (year 2020)
        const EXPIRED_YEAR: u16 = 2020;
        const EXPIRED_MONTH: u8 = 1;
        const EXPIRED_DAY: u8 = 1;
        let expired_dt =
            spki::der::DateTime::new(EXPIRED_YEAR, EXPIRED_MONTH, EXPIRED_DAY, 0, 0, 0)
                .expect("valid expired DateTime");
        let expired_not_after_tlv = UtcTime::from_date_time(expired_dt)
            .expect("valid expired notAfter in UTCTime window")
            .to_der()
            .expect("UTCTime encodes");
        assert_eq!(original_not_after_tlv.len(), expired_not_after_tlv.len());

        let mut expired_der = CA_DER.to_vec();
        let tlv_len = original_not_after_tlv.len();
        let pos = expired_der
            .windows(tlv_len)
            .position(|w| w == original_not_after_tlv)
            .expect("notAfter TLV found in CA");
        let rpos = expired_der
            .windows(tlv_len)
            .rposition(|w| w == original_not_after_tlv)
            .expect("notAfter TLV found in CA");
        assert_eq!(pos, rpos, "notAfter TLV must appear uniquely in fixture");
        expired_der[pos..pos + tlv_len].copy_from_slice(&expired_not_after_tlv);

        let expired_cert = OwnedCert::from_der(&expired_der).expect("valid DER structure");
        assert!(super::is_ca_cert(&expired_cert));
        assert!(!super::is_cert_valid(&expired_cert));
        assert!(!super::meets_ca_persistence_policy(&expired_cert));

        let unique_name = format!("refineid-test-expired-purge-{}", std::process::id());
        let temp_dir = std::env::temp_dir().join(unique_name);
        let _ = std::fs::remove_dir_all(&temp_dir);
        let _ = std::fs::create_dir_all(&temp_dir);

        let expired_path = temp_dir.join("expired.der");
        std::fs::write(&expired_path, &expired_der).expect("write expired CA");

        let loaded = super::load_persisted_ca_certs_from(&temp_dir);
        assert!(loaded.is_empty());
        assert!(
            !expired_path.exists(),
            "expired CA certificate must be purged from cache"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn only_the_leafs_issuing_chain_is_selected() {
        const LEAF_DER: &[u8] =
            include_bytes!("../test-certs/fineid-intermediate-01-citizen-g4e.der");
        const ROOT_DER: &[u8] = include_bytes!("../test-certs/dvv-gov-root-ca-g3-ecc.der");
        const UNRELATED_DER: &[u8] = include_bytes!("../test-certs/dvv-gov-root-ca-g3-rsa.der");
        let leaf = OwnedCert::from_der(LEAF_DER).expect("valid leaf");
        let root = OwnedCert::from_der(ROOT_DER).expect("valid root");
        let unrelated = OwnedCert::from_der(UNRELATED_DER).expect("valid unrelated CA");

        let chain = super::ca_chain_for_leaf(&leaf, &[unrelated, root.clone()]);
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].as_der(), root.as_der());
    }

    #[test]
    fn reissued_ca_with_same_dn_and_new_key_prefers_on_card_ca_over_cached_and_keeps_cka_trusted_false()
     {
        use refineid_cms::oid::known;
        use refineid_cms::testkit::{self, CertificateSpec, TestCurve, TestKey};
        use refineid_cms::x509::DateTime;

        const VALID_FROM_YEAR: u16 = 2020;
        const VALID_UNTIL_YEAR: u16 = 2049;
        const JAN: u8 = 1;
        const DEC: u8 = 12;
        const LAST_DEC_DAY: u8 = 31;
        const SERIAL_ROOT: u8 = 1;
        const SERIAL_OLD_CA: u8 = 2;
        const SERIAL_NEW_CA: u8 = 3;
        const SERIAL_LEAF: u8 = 4;
        const OLD_CA_SKI: &[u8] = &[0x11; 20];
        const NEW_CA_SKI: &[u8] = &[0x22; 20];
        const ROOT_SKI: &[u8] = &[0x33; 20];

        let not_before = DateTime::new(VALID_FROM_YEAR, JAN, JAN, 0, 0, 0).expect("valid date");
        let not_after =
            DateTime::new(VALID_UNTIL_YEAR, DEC, LAST_DEC_DAY, 0, 0, 0).expect("valid date");

        let root_key = TestKey::derive(TestCurve::P384, b"issue-388-root");
        let old_ca_key = TestKey::derive(TestCurve::P384, b"issue-388-old-ca");
        let new_ca_key = TestKey::derive(TestCurve::P384, b"issue-388-new-ca");
        let leaf_key = TestKey::derive(TestCurve::P384, b"issue-388-leaf");

        let ski_ext = |id: &[u8]| {
            testkit::extension(
                known::SUBJECT_KEY_IDENTIFIER,
                false,
                &testkit::tlv(testkit::OCTET_STRING, id),
            )
        };
        let aki_ext = |id: &[u8]| {
            testkit::extension(
                known::AUTHORITY_KEY_IDENTIFIER,
                false,
                &testkit::tlv(
                    testkit::SEQUENCE,
                    testkit::tlv(testkit::CONTEXT_0_PRIMITIVE, id),
                ),
            )
        };

        let mut root_exts = testkit::ca_extensions();
        root_exts.push(ski_ext(ROOT_SKI));
        let root_der = testkit::certificate(
            &CertificateSpec {
                serial: SERIAL_ROOT,
                subject: "Synthetic Root CA",
                issuer: "Synthetic Root CA",
                not_before,
                not_after,
                extensions: root_exts,
            },
            &root_key,
            &root_key,
        );

        let mut old_ca_exts = testkit::ca_extensions();
        old_ca_exts.push(ski_ext(OLD_CA_SKI));
        old_ca_exts.push(aki_ext(ROOT_SKI));
        let old_ca_der = testkit::certificate(
            &CertificateSpec {
                serial: SERIAL_OLD_CA,
                subject: "Synthetic Issuing CA",
                issuer: "Synthetic Root CA",
                not_before,
                not_after,
                extensions: old_ca_exts,
            },
            &old_ca_key,
            &root_key,
        );

        let mut new_ca_exts = testkit::ca_extensions();
        new_ca_exts.push(ski_ext(NEW_CA_SKI));
        new_ca_exts.push(aki_ext(ROOT_SKI));
        let new_ca_der = testkit::certificate(
            &CertificateSpec {
                serial: SERIAL_NEW_CA,
                subject: "Synthetic Issuing CA",
                issuer: "Synthetic Root CA",
                not_before,
                not_after,
                extensions: new_ca_exts,
            },
            &new_ca_key,
            &root_key,
        );

        let leaf_der = testkit::certificate(
            &CertificateSpec {
                serial: SERIAL_LEAF,
                subject: "Synthetic Cardholder",
                issuer: "Synthetic Issuing CA",
                not_before,
                not_after,
                extensions: vec![aki_ext(NEW_CA_SKI)],
            },
            &leaf_key,
            &new_ca_key,
        );

        struct FileCard {
            auth_cert: Vec<u8>,
            issuing_ca: Vec<u8>,
            root_ca: Vec<u8>,
            selected_fid: Option<u16>,
            ca_slot_reads: usize,
        }

        impl refineid_apdu::CardTransport for FileCard {
            type Error = String;

            fn transmit(
                &mut self,
                command: &refineid_apdu::CommandApdu,
            ) -> Result<refineid_apdu::TransportOutcome, Self::Error> {
                const INS_SELECT: u8 = 0xA4;
                const INS_READ_BINARY: u8 = 0xB0;
                const P1_SELECT_BY_NAME: u8 = 0x04;
                const FID_MF: u16 = 0x3F00;
                const FID_PKCS15_DF: u16 = 0x5015;
                const FID_AUTH: u16 = 0x4331;
                const FID_ISSUING_CA: u16 = 0x4336;
                const FID_ROOT_CA: u16 = 0x4334;
                const CHUNK_LIMIT: usize = 256;
                const SW_INS_NOT_SUPPORTED: u16 = 0x6D00;

                let raw = command.as_bytes();
                let ins = raw.get(1).copied().unwrap_or(0);
                let p1 = raw.get(2).copied().unwrap_or(0);
                let p2 = raw.get(3).copied().unwrap_or(0);

                if ins == INS_SELECT {
                    if p1 == P1_SELECT_BY_NAME {
                        self.selected_fid = None;
                        return Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                            &[],
                            StatusWord::Success,
                        )));
                    }
                    let lc = usize::from(raw.get(4).copied().unwrap_or(0));
                    let data = raw.get(5..5 + lc).unwrap_or(&[]);
                    if data.len() == 2 {
                        let fid = u16::from_be_bytes([data[0], data[1]]);
                        if fid == FID_ISSUING_CA || fid == FID_ROOT_CA {
                            self.ca_slot_reads = self.ca_slot_reads.saturating_add(1);
                        }
                        if matches!(fid, FID_MF | FID_PKCS15_DF) {
                            self.selected_fid = None;
                            return Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                                &[],
                                StatusWord::Success,
                            )));
                        }
                        if matches!(fid, FID_AUTH | FID_ISSUING_CA | FID_ROOT_CA) {
                            self.selected_fid = Some(fid);
                            return Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                                &[],
                                StatusWord::Success,
                            )));
                        }
                    }
                    self.selected_fid = None;
                    return Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                        &[],
                        StatusWord::FileNotFound,
                    )));
                }
                if ins == INS_READ_BINARY {
                    let file: &[u8] = match self.selected_fid {
                        Some(FID_AUTH) => &self.auth_cert,
                        Some(FID_ISSUING_CA) => &self.issuing_ca,
                        Some(FID_ROOT_CA) => &self.root_ca,
                        _ => {
                            return Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                                &[],
                                StatusWord::FileNotFound,
                            )));
                        }
                    };
                    let offset = usize::from(u16::from_be_bytes([p1, p2]));
                    if offset >= file.len() {
                        return Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                            &[],
                            StatusWord::EndOfFile,
                        )));
                    }
                    let le_byte = raw.get(4).copied().unwrap_or(0);
                    let wanted = if le_byte == 0 {
                        CHUNK_LIMIT
                    } else {
                        usize::from(le_byte)
                    };
                    let end = offset.saturating_add(wanted).min(file.len());
                    let sw = if end == file.len() {
                        StatusWord::EndOfFile
                    } else {
                        StatusWord::Success
                    };
                    return Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                        &file[offset..end],
                        sw,
                    )));
                }
                Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                    &[],
                    StatusWord::Other(SW_INS_NOT_SUPPORTED),
                )))
            }

            fn transmit_credential(
                &mut self,
                _command: refineid_apdu::CredentialCommand,
            ) -> Result<refineid_apdu::TransportOutcome, Self::Error> {
                Err("credentials not used in token discovery test".to_owned())
            }
        }

        let old_ca = OwnedCert::from_der(&old_ca_der).expect("valid old CA");
        let new_ca = OwnedCert::from_der(&new_ca_der).expect("valid new CA");
        let root_ca = OwnedCert::from_der(&root_der).expect("valid root CA");

        // Cache contains the superseded CA (same DN, old key) and the root.
        // The card carries the reissued CA (new key) and the root.
        let mut card = FileCard {
            auth_cert: leaf_der.clone(),
            issuing_ca: new_ca_der.clone(),
            root_ca: root_der.clone(),
            selected_fid: None,
            ca_slot_reads: 0,
        };
        let mut persisted = Vec::new();
        let objects =
            super::build_token_objects_from_card(&mut card, vec![old_ca, root_ca.clone()], |ca| {
                persisted.push(ca.as_der().to_vec())
            })
            .expect("token discovery succeeds");

        assert!(
            card.ca_slot_reads >= 2,
            "stale cached CA with matching DN must not suppress on-card CA reads"
        );
        assert!(objects.object_exists(ObjectKind::Ca(0)));
        assert!(objects.object_exists(ObjectKind::Ca(1)));
        assert!(!objects.object_exists(ObjectKind::Ca(2)));
        assert_eq!(
            objects
                .ca_attribute(ObjectKind::Ca(0), crate::ck::CKA_VALUE)
                .and_then(|attr| attr.as_bytes().map(<[u8]>::to_vec)),
            Some(new_ca.as_der().to_vec())
        );
        assert_eq!(
            objects
                .ca_attribute(ObjectKind::Ca(1), crate::ck::CKA_VALUE)
                .and_then(|attr| attr.as_bytes().map(<[u8]>::to_vec)),
            Some(root_ca.as_der().to_vec())
        );
        assert!(persisted.iter().any(|der| der == new_ca.as_der()));

        // Every emitted CA certificate object keeps CKA_TRUSTED = CK_FALSE.
        for index in 0..2 {
            assert_eq!(
                objects
                    .ca_attribute(ObjectKind::Ca(index), crate::ck::CKA_TRUSTED)
                    .and_then(|attr| attr.as_bytes().map(<[u8]>::to_vec)),
                Some(vec![crate::ck::CK_FALSE]),
                "CA object {index} must never assert CKA_TRUSTED"
            );
        }

        // Once the verified chain is cached, subsequent discovery skips on-card CA reads.
        let mut cached_card = FileCard {
            auth_cert: leaf_der,
            issuing_ca: new_ca_der,
            root_ca: root_der,
            selected_fid: None,
            ca_slot_reads: 0,
        };
        let cached_objects = super::build_token_objects_from_card(
            &mut cached_card,
            vec![new_ca.clone(), root_ca.clone()],
            |_| {},
        )
        .expect("cached token discovery succeeds");
        assert_eq!(
            cached_card.ca_slot_reads, 0,
            "complete verified cached chain must skip on-card CA reads"
        );
        assert!(cached_objects.object_exists(ObjectKind::Ca(0)));
        assert!(cached_objects.object_exists(ObjectKind::Ca(1)));
        assert!(!cached_objects.object_exists(ObjectKind::Ca(2)));
        assert_eq!(
            cached_objects
                .ca_attribute(ObjectKind::Ca(0), crate::ck::CKA_VALUE)
                .and_then(|attr| attr.as_bytes().map(<[u8]>::to_vec)),
            Some(new_ca.as_der().to_vec())
        );
        assert_eq!(
            cached_objects
                .ca_attribute(ObjectKind::Ca(1), crate::ck::CKA_VALUE)
                .and_then(|attr| attr.as_bytes().map(<[u8]>::to_vec)),
            Some(root_ca.as_der().to_vec())
        );
    }

    #[test]
    fn cross_signed_ca_pair_selects_the_ca_that_signed_the_leaf() {
        use refineid_cms::testkit::{self, CertificateSpec, TestCurve, TestKey};

        const FIRST_DAY: u8 = 1;
        const LAST_DAY: u8 = 28;
        const SERIAL_ROOT_A: u8 = 10;
        const SERIAL_ROOT_B: u8 = 11;
        const SERIAL_CA_A: u8 = 12;
        const SERIAL_CA_B: u8 = 13;
        const SERIAL_LEAF: u8 = 14;

        let root_a_key = TestKey::derive(TestCurve::P256, b"issue-388-cross-root-a");
        let root_b_key = TestKey::derive(TestCurve::P256, b"issue-388-cross-root-b");
        let ca_a_key = TestKey::derive(TestCurve::P256, b"issue-388-cross-ca-a");
        let ca_b_key = TestKey::derive(TestCurve::P256, b"issue-388-cross-ca-b");
        let leaf_key = TestKey::derive(TestCurve::P256, b"issue-388-cross-leaf");

        let root_a = OwnedCert::from_der(&testkit::certificate(
            &CertificateSpec {
                serial: SERIAL_ROOT_A,
                subject: "Cross Root A",
                issuer: "Cross Root A",
                not_before: testkit::day(FIRST_DAY),
                not_after: testkit::day(LAST_DAY),
                extensions: testkit::ca_extensions(),
            },
            &root_a_key,
            &root_a_key,
        ))
        .expect("valid root A");
        let root_b = OwnedCert::from_der(&testkit::certificate(
            &CertificateSpec {
                serial: SERIAL_ROOT_B,
                subject: "Cross Root B",
                issuer: "Cross Root B",
                not_before: testkit::day(FIRST_DAY),
                not_after: testkit::day(LAST_DAY),
                extensions: testkit::ca_extensions(),
            },
            &root_b_key,
            &root_b_key,
        ))
        .expect("valid root B");
        let ca_a = OwnedCert::from_der(&testkit::certificate(
            &CertificateSpec {
                serial: SERIAL_CA_A,
                subject: "Shared Intermediate CA",
                issuer: "Cross Root A",
                not_before: testkit::day(FIRST_DAY),
                not_after: testkit::day(LAST_DAY),
                extensions: testkit::ca_extensions(),
            },
            &ca_a_key,
            &root_a_key,
        ))
        .expect("valid CA A");
        let ca_b = OwnedCert::from_der(&testkit::certificate(
            &CertificateSpec {
                serial: SERIAL_CA_B,
                subject: "Shared Intermediate CA",
                issuer: "Cross Root B",
                not_before: testkit::day(FIRST_DAY),
                not_after: testkit::day(LAST_DAY),
                extensions: testkit::ca_extensions(),
            },
            &ca_b_key,
            &root_b_key,
        ))
        .expect("valid CA B");
        let leaf = OwnedCert::from_der(&testkit::certificate(
            &CertificateSpec {
                serial: SERIAL_LEAF,
                subject: "Cross Leaf",
                issuer: "Shared Intermediate CA",
                not_before: testkit::day(FIRST_DAY),
                not_after: testkit::day(LAST_DAY),
                extensions: Vec::new(),
            },
            &leaf_key,
            &ca_b_key,
        ))
        .expect("valid leaf");

        // Even with CA A placed first, signature verification selects CA B -> Root B.
        let chain = super::ca_chain_for_leaf(&leaf, &[ca_a, root_a, ca_b.clone(), root_b.clone()]);
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0].as_der(), ca_b.as_der());
        assert_eq!(chain[1].as_der(), root_b.as_der());
    }

    #[test]
    fn reencoded_semantically_equal_dn_links_to_signing_ca() {
        use refineid_cms::oid::known;
        use refineid_cms::testkit::{self, TestCurve, TestKey};

        const FIRST_DAY: u8 = 1;
        const LAST_DAY: u8 = 28;
        const SERIAL_CA: u8 = 20;
        const SERIAL_LEAF: u8 = 21;

        let ca_key = TestKey::derive(TestCurve::P256, b"issue-388-dn-ca");
        let leaf_key = TestKey::derive(TestCurve::P256, b"issue-388-dn-leaf");

        let ca_subject_utf8 = testkit::name_of(&[
            (known::COUNTRY_NAME, testkit::PRINTABLE_STRING, "FI"),
            (known::COMMON_NAME, testkit::UTF8_STRING, "Reencoded   CA"),
        ]);
        let leaf_issuer_printable = testkit::name_of(&[
            (known::COUNTRY_NAME, testkit::PRINTABLE_STRING, "fi"),
            (
                known::COMMON_NAME,
                testkit::PRINTABLE_STRING,
                " reencoded ca ",
            ),
        ]);
        assert!(ca_subject_utf8 != leaf_issuer_printable);

        let ca_tbs = {
            let mut tbs = testkit::tlv(
                testkit::CONTEXT_0,
                testkit::tlv(testkit::INTEGER, [testkit::X509_VERSION_3]),
            );
            tbs.extend_from_slice(&testkit::positive_integer(&[SERIAL_CA]));
            tbs.extend_from_slice(&ca_key.algorithm_identifier());
            tbs.extend_from_slice(&ca_subject_utf8);
            let mut validity = testkit::utc_time(testkit::day(FIRST_DAY));
            validity.extend_from_slice(&testkit::utc_time(testkit::day(LAST_DAY)));
            tbs.extend_from_slice(&testkit::tlv(testkit::SEQUENCE, validity));
            tbs.extend_from_slice(&ca_subject_utf8);
            tbs.extend_from_slice(&ca_key.spki());
            tbs.extend_from_slice(&testkit::tlv(
                testkit::CONTEXT_3,
                testkit::tlv(testkit::SEQUENCE, testkit::ca_extensions().concat()),
            ));
            testkit::tlv(testkit::SEQUENCE, tbs)
        };
        let ca = OwnedCert::from_der(&testkit::signed(&ca_tbs, &ca_key)).expect("valid CA");

        let leaf_tbs = {
            let mut tbs = testkit::tlv(
                testkit::CONTEXT_0,
                testkit::tlv(testkit::INTEGER, [testkit::X509_VERSION_3]),
            );
            tbs.extend_from_slice(&testkit::positive_integer(&[SERIAL_LEAF]));
            tbs.extend_from_slice(&ca_key.algorithm_identifier());
            tbs.extend_from_slice(&leaf_issuer_printable);
            let mut validity = testkit::utc_time(testkit::day(FIRST_DAY));
            validity.extend_from_slice(&testkit::utc_time(testkit::day(LAST_DAY)));
            tbs.extend_from_slice(&testkit::tlv(testkit::SEQUENCE, validity));
            tbs.extend_from_slice(&testkit::name("Leaf Subject"));
            tbs.extend_from_slice(&leaf_key.spki());
            testkit::tlv(testkit::SEQUENCE, tbs)
        };
        let leaf = OwnedCert::from_der(&testkit::signed(&leaf_tbs, &ca_key)).expect("valid leaf");

        let chain = super::ca_chain_for_leaf(&leaf, std::slice::from_ref(&ca));
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].as_der(), ca.as_der());
    }

    #[test]
    fn all_published_ca_fixtures_assert_ca_basic_constraints() {
        let fixtures: [&[u8]; 6] = [
            include_bytes!("../test-certs/fineid-intermediate-01-citizen-g4e.der"),
            include_bytes!("../test-certs/fineid-intermediate-02-citizen-g4r.der"),
            include_bytes!("../test-certs/fineid-intermediate-00-citizen-g3.der"),
            include_bytes!("../test-certs/fineid-intermediate-03-organisation-g4r.der"),
            include_bytes!("../test-certs/dvv-gov-root-ca-g3-ecc.der"),
            include_bytes!("../test-certs/dvv-gov-root-ca-g3-rsa.der"),
        ];

        for der in fixtures {
            let cert = OwnedCert::from_der(der).expect("valid cert");
            assert!(super::is_ca_cert(&cert));
        }
    }

    #[test]
    fn ca_handle_round_trip_and_bounds() {
        assert_eq!(
            ObjectKind::from_handle(super::OBJ_CA_BASE),
            Some(ObjectKind::Ca(0))
        );
        assert_eq!(
            ObjectKind::from_handle(super::OBJ_CA_BASE + 1),
            Some(ObjectKind::Ca(1))
        );
        assert_eq!(ObjectKind::from_handle(crate::ck::CK_INVALID_HANDLE), None);
        assert_eq!(ObjectKind::Ca(0).handle(), super::OBJ_CA_BASE);
        assert_eq!(ObjectKind::Ca(1).handle(), super::OBJ_CA_BASE + 1);

        const TEST_CA_1_DER: &[u8] =
            include_bytes!("../test-certs/fineid-intermediate-01-citizen-g4e.der");
        let objects =
            super::TokenObjects::from_cert_der(TEST_CA_1_DER.to_vec(), super::KeyGate::Login)
                .expect("token objects from cert der");
        assert!(!objects.object_exists(ObjectKind::Ca(0)));
        const HIGH_OUT_OF_BOUNDS_INDEX: usize = 9999;
        assert!(!objects.object_exists(ObjectKind::Ca(HIGH_OUT_OF_BOUNDS_INDEX)));
    }

    /// NSS finds a certificate's trust record by class, issuer and
    /// serial number, the template of
    /// `nssToken_FindTrustForCertificate`. The record exists exactly
    /// while its certificate object does, answers the certificate's
    /// label and subject, and matches no other certificate's template.
    #[test]
    fn each_ca_certificate_has_one_trust_record_found_by_issuer_and_serial() {
        const CA_1_DER: &[u8] =
            include_bytes!("../test-certs/fineid-intermediate-01-citizen-g4e.der");
        const CA_2_DER: &[u8] = include_bytes!("../test-certs/dvv-gov-root-ca-g3-ecc.der");
        let mut objects =
            super::TokenObjects::from_cert_der(CA_1_DER.to_vec(), super::KeyGate::Login)
                .expect("token objects from cert der");
        assert!(!objects.object_exists(ObjectKind::Trust(0)));
        objects.push_ca_cert(OwnedCert::from_der(CA_1_DER).expect("valid CA 1"));
        objects.push_ca_cert(OwnedCert::from_der(CA_2_DER).expect("valid CA 2"));
        assert_eq!(
            objects.all_object_kinds(),
            vec![
                ObjectKind::Certificate,
                ObjectKind::PublicKey,
                ObjectKind::PrivateKey,
                ObjectKind::Profile,
                ObjectKind::Ca(0),
                ObjectKind::Ca(1),
                ObjectKind::Trust(0),
                ObjectKind::Trust(1),
            ]
        );
        assert!(!objects.object_exists(ObjectKind::Trust(objects.ca_store.len())));
        let bytes = |kind, attr| {
            objects
                .attribute(kind, attr)
                .and_then(|value| value.as_bytes().map(<[u8]>::to_vec))
                .expect("attribute present")
        };
        for (ca, trust) in [
            (ObjectKind::Ca(0), ObjectKind::Trust(0)),
            (ObjectKind::Ca(1), ObjectKind::Trust(1)),
        ] {
            let template = vec![
                (crate::ck::CKA_CLASS, bytes(trust, crate::ck::CKA_CLASS)),
                (crate::ck::CKA_ISSUER, bytes(ca, crate::ck::CKA_ISSUER)),
                (
                    crate::ck::CKA_SERIAL_NUMBER,
                    bytes(ca, crate::ck::CKA_SERIAL_NUMBER),
                ),
            ];
            let found: Vec<ObjectKind> = objects
                .all_object_kinds()
                .into_iter()
                .filter(|kind| objects.matches(*kind, &template))
                .collect();
            assert_eq!(found, vec![trust]);
            assert_eq!(
                bytes(trust, crate::ck::CKA_LABEL),
                bytes(ca, crate::ck::CKA_LABEL)
            );
            assert_eq!(
                bytes(trust, crate::ck::CKA_SUBJECT),
                bytes(ca, crate::ck::CKA_SUBJECT)
            );
        }
    }

    /// A trust record is a public, unmodifiable token object of the
    /// NSS trust class carrying the digests of its certificate's DER
    /// and the card's trust: an anchor for client authentication and
    /// email, nothing asserted for server authentication and code
    /// signing, no step-up. It carries no certificate value or key id
    /// of its own.
    #[test]
    fn a_trust_record_marks_the_ca_for_client_auth_and_email_only() {
        use crate::ck::{
            CK_FALSE, CK_TRUE, CKA_CLASS, CKA_ID, CKA_MODIFIABLE, CKA_NSS_CERT_MD5_HASH,
            CKA_NSS_CERT_SHA1_HASH, CKA_NSS_TRUST_CLIENT_AUTH, CKA_NSS_TRUST_CODE_SIGNING,
            CKA_NSS_TRUST_EMAIL_PROTECTION, CKA_NSS_TRUST_SERVER_AUTH,
            CKA_NSS_TRUST_STEP_UP_APPROVED, CKA_PRIVATE, CKA_TOKEN, CKA_VALUE, CKO_NSS_TRUST,
            CKT_NSS_MUST_VERIFY_TRUST, CKT_NSS_TRUSTED_DELEGATOR,
        };
        const LEAF_DER: &[u8] =
            include_bytes!("../test-certs/fineid-intermediate-01-citizen-g4e.der");
        const ROOT_DER: &[u8] = include_bytes!("../test-certs/dvv-gov-root-ca-g3-ecc.der");
        let mut objects =
            super::TokenObjects::from_cert_der(LEAF_DER.to_vec(), super::KeyGate::Login)
                .expect("token objects from cert der");
        objects.push_ca_cert(OwnedCert::from_der(ROOT_DER).expect("valid root"));
        let trust = ObjectKind::Trust(0);
        let attr = |attr| objects.attribute(trust, attr);
        assert_eq!(attr(CKA_CLASS), Some(super::ulong_attr(CKO_NSS_TRUST)));
        assert_eq!(attr(CKA_TOKEN), Some(super::bool_attr(CK_TRUE)));
        assert_eq!(attr(CKA_PRIVATE), Some(super::bool_attr(CK_FALSE)));
        assert_eq!(attr(CKA_MODIFIABLE), Some(super::bool_attr(CK_FALSE)));
        assert_eq!(
            attr(CKA_NSS_TRUST_STEP_UP_APPROVED),
            Some(super::bool_attr(CK_FALSE))
        );
        assert_eq!(
            attr(CKA_NSS_CERT_SHA1_HASH),
            Some(super::AttrValue::Borrowed(
                refineid_digest::Sha1::of(ROOT_DER).as_bytes()
            ))
        );
        assert_eq!(
            attr(CKA_NSS_CERT_MD5_HASH),
            Some(super::AttrValue::Borrowed(
                refineid_digest::Md5::of(ROOT_DER).as_bytes()
            ))
        );
        assert_eq!(
            attr(CKA_NSS_TRUST_CLIENT_AUTH),
            Some(super::ulong_attr(CKT_NSS_TRUSTED_DELEGATOR))
        );
        assert_eq!(
            attr(CKA_NSS_TRUST_EMAIL_PROTECTION),
            Some(super::ulong_attr(CKT_NSS_TRUSTED_DELEGATOR))
        );
        assert_eq!(
            attr(CKA_NSS_TRUST_SERVER_AUTH),
            Some(super::ulong_attr(CKT_NSS_MUST_VERIFY_TRUST))
        );
        assert_eq!(
            attr(CKA_NSS_TRUST_CODE_SIGNING),
            Some(super::ulong_attr(CKT_NSS_MUST_VERIFY_TRUST))
        );
        assert_eq!(attr(CKA_VALUE), None);
        assert_eq!(attr(CKA_ID), None);
    }

    /// Trust handles follow the certificate handles by index; both
    /// ranges are [`super::MAX_CA_OBJECTS`] wide and end.
    #[test]
    fn trust_handle_round_trip_and_bounds() {
        let last = super::MAX_CA_OBJECTS - 1;
        assert_eq!(
            ObjectKind::Trust(0).handle(),
            super::OBJ_CA_BASE + super::handle_offset(super::MAX_CA_OBJECTS)
        );
        for kind in [
            ObjectKind::Ca(0),
            ObjectKind::Ca(last),
            ObjectKind::Trust(0),
            ObjectKind::Trust(1),
            ObjectKind::Trust(last),
        ] {
            assert_eq!(ObjectKind::from_handle(kind.handle()), Some(kind));
        }
        assert_eq!(
            ObjectKind::from_handle(ObjectKind::Trust(super::MAX_CA_OBJECTS).handle()),
            None
        );
        assert_eq!(
            ObjectKind::from_handle(
                super::OBJ_CA_BASE + super::handle_offset(super::CA_AND_TRUST_HANDLE_OFFSETS)
            ),
            None
        );
    }

    /// The store admits no more certificates than its handle range
    /// carries, so the last admitted certificate and its trust record
    /// are both reachable by handle and nothing beyond them exists.
    #[test]
    fn the_store_admits_no_more_than_its_handle_range() {
        const CA_DER: &[u8] =
            include_bytes!("../test-certs/fineid-intermediate-01-citizen-g4e.der");
        let mut store = super::RefinedTrustStore::default();
        // Distinct DER per variant: the last byte of the signature value
        // differs, which parsing does not check.
        for variant in 0..=super::MAX_CA_OBJECTS {
            let mut der = CA_DER.to_vec();
            *der.last_mut().expect("non-empty DER") =
                u8::try_from(variant).expect("variant count fits a byte");
            store.push_anchor(super::CaObject::new(
                OwnedCert::from_der(&der).expect("variant parses"),
            ));
        }
        assert_eq!(store.len(), super::MAX_CA_OBJECTS);

        let mut objects =
            super::TokenObjects::from_cert_der(CA_DER.to_vec(), super::KeyGate::Login)
                .expect("token objects from cert der");
        objects.ca_store = store;
        let last = super::MAX_CA_OBJECTS - 1;
        assert_eq!(
            objects.kind_of(objects.handle(ObjectKind::Trust(last))),
            Some(ObjectKind::Trust(last))
        );
        assert_eq!(
            objects.kind_of(objects.handle(ObjectKind::Ca(last))),
            Some(ObjectKind::Ca(last))
        );
        assert!(!objects.object_exists(ObjectKind::Trust(super::MAX_CA_OBJECTS)));
        assert!(!objects.object_exists(ObjectKind::Ca(super::MAX_CA_OBJECTS)));
    }

    #[test]
    fn not_after_boundary_inclusivity() {
        const TEST_CA_1_DER: &[u8] =
            include_bytes!("../test-certs/fineid-intermediate-01-citizen-g4e.der");
        let cert = OwnedCert::from_der(TEST_CA_1_DER).expect("valid cert");
        let view = cert.view();
        let not_before = view.not_before.unix_duration();
        let not_after = view.not_after.unix_duration();

        // Boundary assertions per RFC 5280 §4.1.2.5:
        // "The validity period for a certificate is the period of time
        // from notBefore through notAfter, inclusive."
        assert!(super::is_cert_valid_at(&cert, not_before));
        assert!(super::is_cert_valid_at(&cert, not_after));

        let before_not_before = not_before
            .checked_sub(std::time::Duration::from_secs(1))
            .expect("before notBefore");
        assert!(!super::is_cert_valid_at(&cert, before_not_before));

        let past_not_after = not_after + std::time::Duration::from_secs(1);
        assert!(!super::is_cert_valid_at(&cert, past_not_after));
    }

    /// A reader that names itself after a pairing: local, and so never
    /// routed to the remote sign path.
    fn impersonating_local_kind() -> super::SlotKind {
        super::SlotKind::Local {
            reader: refineid_pcsc::ReaderId::new("rapp:0123456789abcdef".to_owned()),
        }
    }

    /// A local reader that cannot be opened fails on the card, never
    /// on a phone.
    #[test]
    fn a_local_reader_naming_itself_a_pairing_never_takes_the_remote_path() {
        let pin_cache = std::sync::Arc::new(std::sync::Mutex::new(
            super::PinSafetyCache::new().expect("pin safety cache"),
        ));
        let digest = refineid_digest::Sha256::of(b"a signature the card is asked for");
        let res = super::card_sign(
            &impersonating_local_kind(),
            &pin_cache,
            crate::sign::Mechanism::Ecdsa,
            digest.as_bytes(),
        );
        assert_eq!(res, Err(crate::ck::CKR_DEVICE_ERROR));
    }

    /// PIN1 state for a local reader is whatever the card says; only a
    /// host-admitted pairing reports a state this computer did not read.
    #[test]
    fn a_local_reader_naming_itself_a_pairing_has_no_remote_pin_state() {
        let res = super::card_pin1_status(&impersonating_local_kind());
        assert_ne!(res, Ok(super::PinStatus::Verified));
    }

    /// `C_Login` succeeds without a card only for a host-admitted
    /// pairing, whose PIN1 the device verified itself.
    #[test]
    fn a_local_reader_naming_itself_a_pairing_does_not_skip_login() {
        let pin_cache = std::sync::Arc::new(std::sync::Mutex::new(
            super::PinSafetyCache::new().expect("pin safety cache"),
        ));
        let pin = crate::pin::PinBytes::try_from(*b"1234").expect("valid PIN1");
        let res = super::card_login(&impersonating_local_kind(), &pin_cache, pin);
        assert_eq!(res, Err(crate::ck::CKR_DEVICE_ERROR));
    }

    /// A source that answers every request with a fixed outcome and
    /// records the request it was handed.
    struct AnsweringSource {
        answer: Result<Vec<u8>, crate::remote::RemoteSignError>,
        seen: std::sync::Mutex<Option<(refineid_remote::SignatureRequest, String)>>,
    }

    impl AnsweringSource {
        fn answering(answer: Result<Vec<u8>, crate::remote::RemoteSignError>) -> Self {
            Self {
                answer,
                seen: std::sync::Mutex::new(None),
            }
        }

        fn seen(&self) -> Option<(refineid_remote::SignatureRequest, String)> {
            self.seen.lock().expect("seen lock").clone()
        }
    }

    impl crate::remote::RemoteTokenSource for AnsweringSource {
        fn offered(&self, _wait: core::time::Duration) -> Option<crate::remote::RemoteOffer> {
            None
        }

        fn sign(
            &self,
            _pair_id: &super::RemoteSlotId,
            request: &refineid_remote::SignatureRequest,
            context: &refineid_remote::DisplayText,
            deadline: core::time::Duration,
        ) -> Result<Vec<u8>, crate::remote::RemoteSignError> {
            assert_eq!(deadline, crate::remote::REMOTE_SIGN_DEADLINE);
            *self.seen.lock().expect("seen lock") =
                Some((request.clone(), context.as_str().to_owned()));
            self.answer.clone()
        }

        fn stop(&self) {}
    }

    fn pair_id() -> super::RemoteSlotId {
        super::RemoteSlotId::parse(&"a5".repeat(crate::slot_kind::PAIR_ID_SIZE))
            .expect("valid pair id")
    }

    fn context() -> refineid_remote::DisplayText {
        refineid_remote::DisplayText::new("alpha-desk".to_owned()).expect("bounded text")
    }

    /// A SHA-384 digest that is not a degenerate sentinel.
    fn sha384_digest() -> Vec<u8> {
        (1_u8..=48_u8).collect()
    }

    #[test]
    fn an_ecdsa_digest_names_its_hash_by_length_and_travels_whole() {
        let signature = vec![7_u8; super::ECDSA_P384_SIGNATURE_BYTES];
        let source = AnsweringSource::answering(Ok(signature.clone()));
        let res = super::remote_card_sign(
            &source,
            &pair_id(),
            super::RemoteKey::EcdsaP384,
            &context(),
            crate::sign::Mechanism::Ecdsa,
            &sha384_digest(),
        );
        assert_eq!(res, Ok(signature));
        let (request, shown) = source.seen().expect("the source was asked");
        assert_eq!(
            request.algorithm(),
            refineid_remote::RemoteSignatureAlgorithm::EcdsaSha384
        );
        assert_eq!(
            request.key_profile(),
            refineid_remote::RemoteKeyProfile::EcdsaP384
        );
        assert_eq!(request.digest(), sha384_digest().as_slice());
        assert_eq!(shown, "alpha-desk");
    }

    #[test]
    fn each_sha2_length_selects_its_ecdsa_algorithm() {
        for (len, algorithm) in [
            (32, refineid_remote::RemoteSignatureAlgorithm::EcdsaSha256),
            (48, refineid_remote::RemoteSignatureAlgorithm::EcdsaSha384),
            (64, refineid_remote::RemoteSignatureAlgorithm::EcdsaSha512),
        ] {
            let digest: Vec<u8> = (1..=len).map(|byte| byte as u8).collect();
            let request = super::remote_signature_request(
                super::RemoteKey::EcdsaP384,
                crate::sign::Mechanism::Ecdsa,
                &digest,
            )
            .expect("a SHA-2 length");
            assert_eq!(request.algorithm(), algorithm);
        }
        let odd: Vec<u8> = (1_u8..=20_u8).collect();
        assert_eq!(
            super::remote_signature_request(
                super::RemoteKey::EcdsaP384,
                crate::sign::Mechanism::Ecdsa,
                &odd,
            ),
            Err(crate::ck::CKR_DATA_LEN_RANGE)
        );
        assert_eq!(
            super::remote_signature_request(
                super::RemoteKey::EcdsaP384,
                crate::sign::Mechanism::Ecdsa,
                &[0_u8; 48],
            ),
            Err(crate::ck::CKR_DATA_INVALID)
        );
    }

    #[test]
    fn each_digest_info_hash_selects_its_rsa_algorithm() {
        for (info, algorithm) in [
            (
                crate::sign::tests::digest_info_sha256_with_null(),
                refineid_remote::RemoteSignatureAlgorithm::RsaPkcs1Sha256,
            ),
            (
                crate::sign::tests::digest_info_sha384_with_null(),
                refineid_remote::RemoteSignatureAlgorithm::RsaPkcs1Sha384,
            ),
            (
                crate::sign::tests::digest_info_sha512_with_null(),
                refineid_remote::RemoteSignatureAlgorithm::RsaPkcs1Sha512,
            ),
        ] {
            let request = super::remote_signature_request(
                super::RemoteKey::Rsa3072,
                crate::sign::Mechanism::RsaPkcs,
                &info,
            )
            .expect("a SHA-2 DigestInfo");
            assert_eq!(request.algorithm(), algorithm);
            assert_eq!(
                request.key_profile(),
                refineid_remote::RemoteKeyProfile::Rsa3072
            );
            assert_eq!(request.digest().len(), algorithm.digest_len());
        }
    }

    /// A `DigestInfo` handed to an ECDSA key, or a raw digest to an
    /// RSA key, is a mechanism that does not fit the key.
    #[test]
    fn a_mechanism_that_does_not_fit_the_key_is_refused() {
        assert_eq!(
            super::remote_signature_request(
                super::RemoteKey::EcdsaP384,
                crate::sign::Mechanism::RsaPkcs,
                &crate::sign::tests::digest_info_sha256_with_null(),
            ),
            Err(crate::ck::CKR_MECHANISM_INVALID)
        );
        assert_eq!(
            super::remote_signature_request(
                super::RemoteKey::Rsa3072,
                crate::sign::Mechanism::Ecdsa,
                &sha384_digest(),
            ),
            Err(crate::ck::CKR_MECHANISM_INVALID)
        );
    }

    #[test]
    fn a_signature_of_the_wrong_length_is_refused() {
        let source = AnsweringSource::answering(Ok(vec![7_u8; 10]));
        let res = super::remote_card_sign(
            &source,
            &pair_id(),
            super::RemoteKey::EcdsaP384,
            &context(),
            crate::sign::Mechanism::Ecdsa,
            &sha384_digest(),
        );
        assert_eq!(res, Err(crate::ck::CKR_DEVICE_ERROR));
    }

    #[test]
    fn the_sources_errors_reach_the_caller_as_the_table_says() {
        for error in crate::remote::RemoteSignError::ALL {
            let source = AnsweringSource::answering(Err(error));
            let res = super::remote_card_sign(
                &source,
                &pair_id(),
                super::RemoteKey::EcdsaP384,
                &context(),
                crate::sign::Mechanism::Ecdsa,
                &sha384_digest(),
            );
            assert_eq!(res, Err(error.ck_rv()), "{error}");
        }
    }

    /// A bad digest never reaches the source.
    #[test]
    fn a_bad_digest_is_refused_before_the_phone_is_asked() {
        let source = AnsweringSource::answering(Ok(vec![7_u8; super::ECDSA_P384_SIGNATURE_BYTES]));
        let res = super::remote_card_sign(
            &source,
            &pair_id(),
            super::RemoteKey::EcdsaP384,
            &context(),
            crate::sign::Mechanism::Ecdsa,
            &[],
        );
        assert_eq!(res, Err(crate::ck::CKR_DATA_LEN_RANGE));
        assert!(source.seen().is_none());
    }

    /// `CKA_PRIVATE` on the private key follows the key gate: private
    /// on a token `C_Login` gates, public on a phone-served token. The
    /// certificate and the public key are public on both.
    #[test]
    fn the_key_gate_decides_whether_the_private_key_is_private() {
        const CERT_DER: &[u8] =
            include_bytes!("../test-certs/fineid-intermediate-01-citizen-g4e.der");
        let card = super::TokenObjects::from_cert_der(CERT_DER.to_vec(), super::KeyGate::Login)
            .expect("parses");
        let phone = super::remote_token_objects(
            &pair_id(),
            &crate::remote::SessionCertificate::new(CERT_DER.to_vec()),
        )
        .expect("served");
        assert_eq!(card.key_gate(), super::KeyGate::Login);
        assert_eq!(phone.key_gate(), super::KeyGate::Device);
        let private = |objects: &super::TokenObjects, kind| {
            objects
                .attribute(kind, crate::ck::CKA_PRIVATE)
                .and_then(|value| value.as_bytes().map(<[u8]>::to_vec))
        };
        let public = Some(vec![crate::ck::CK_FALSE]);
        assert_eq!(
            private(&card, ObjectKind::PrivateKey),
            Some(vec![crate::ck::CK_TRUE])
        );
        assert_eq!(private(&phone, ObjectKind::PrivateKey), public);
        for objects in [&card, &phone] {
            assert_eq!(private(objects, ObjectKind::Certificate), public);
            assert_eq!(private(objects, ObjectKind::PublicKey), public);
        }
    }

    /// The key a phone-served token signs with follows the
    /// certificate's public key: P-384 is served; RSA-4096 and P-256
    /// are not FINEID authentication keys and are refused at token
    /// discovery.
    #[test]
    fn the_remote_key_follows_the_certificate() {
        const EC_DER: &[u8] =
            include_bytes!("../test-certs/fineid-intermediate-01-citizen-g4e.der");
        const RSA_4096_DER: &[u8] =
            include_bytes!("../test-certs/fineid-intermediate-02-citizen-g4r.der");
        const P256_DER: &[u8] = include_bytes!("../test-certs/p256-alpha.der");
        let ec = super::TokenObjects::from_cert_der(EC_DER.to_vec(), super::KeyGate::Device)
            .expect("parses");
        assert_eq!(ec.remote_key(), Ok(super::RemoteKey::EcdsaP384));
        let rsa = super::TokenObjects::from_cert_der(RSA_4096_DER.to_vec(), super::KeyGate::Device)
            .expect("parses");
        assert_eq!(rsa.remote_key(), Err(crate::ck::CKR_DEVICE_ERROR));
        assert_eq!(
            super::TokenObjects::from_cert_der(P256_DER.to_vec(), super::KeyGate::Device)
                .map(|_| ()),
            Err(crate::ck::CKR_DEVICE_ERROR)
        );
        for refused in [RSA_4096_DER, P256_DER] {
            let certificate = crate::remote::SessionCertificate::new(refused.to_vec());
            assert_eq!(
                super::remote_token_objects(&pair_id(), &certificate).map(|_| ()),
                Err(crate::ck::CKR_DEVICE_ERROR)
            );
        }
        let certificate = crate::remote::SessionCertificate::new(EC_DER.to_vec());
        let objects = super::remote_token_objects(&pair_id(), &certificate).expect("served");
        assert_eq!(objects.token_serial(), "REMOTE-a5a5a5a5");
    }

    /// Retry count of a pristine FINEID PIN.
    const RETRIES_PRISTINE: u8 = 5;
    /// Retry count after one refused presentation.
    const RETRIES_ONE_SPENT: u8 = 4;
    /// Lowest retry count at which an attempt is served with the last try spared.
    const RETRIES_FLOOR: u8 = 2;
    /// Highest retry count refused by the retry floor (the last try).
    const RETRIES_BELOW_FLOOR: u8 = 1;
    /// Lowest non-zero retry count refused by the retry floor.
    const RETRIES_LOCKDOWN_IMMINENT: u8 = 1;
    const DECIMAL_DIGIT_RADIX: u8 = 10;
    /// Universal DER SEQUENCE tag (constructed, X.690 s8.9).
    const DER_TAG_SEQUENCE: u8 = 0x30;
    /// Chunk size requested by `read_binary_der_object` for `EF.TokenInfo`.
    const TOKEN_INFO_READ_CHUNK: u8 = 0xDF;
    /// Repeated signature checkouts exercised after a settled login.
    const REPEATED_SIGN_USES: usize = 3;
    /// A synthetic card serial for the login settlement tests.
    const LOGIN_CARD_SERIAL: &str = "CARD-LOGIN-FULL-SERIAL";

    fn login_cache() -> super::PinSafetyCache {
        super::PinSafetyCache::new().expect("operating system random source is available")
    }

    fn held_login_cache() -> super::PinSafetyCache {
        let mut cache = login_cache();
        cache
            .store_pin1(
                login_serial(),
                LOGIN_READER_EVENTS,
                refineid_auth::PinReferenceScheme::Citizen,
                random_pin(),
            )
            .expect("fresh random PIN1 is accepted into the cache");
        cache
    }

    /// The reader's card-event count across a login and its use.
    const LOGIN_READER_EVENTS: u32 = 0;

    fn login_serial() -> super::TokenSerial {
        super::TokenSerial::new(LOGIN_CARD_SERIAL.to_owned())
    }

    fn random_digits() -> Vec<u8> {
        let mut digits = vec![0_u8; crate::pin::PinBytes::MAX_LENGTH];
        getrandom::fill(&mut digits).expect("operating system random source is available");
        for digit in &mut digits {
            *digit = b'0' + (*digit % DECIMAL_DIGIT_RADIX);
        }
        digits
    }

    fn pin_from(digits: &[u8]) -> crate::pin::PinBytes {
        crate::pin::PinBytes::new(digits.to_vec()).expect("random digits satisfy the PIN policy")
    }

    fn random_pin() -> crate::pin::PinBytes {
        pin_from(&random_digits())
    }

    fn retries(count: u8) -> PinRetries {
        PinRetries::from_nibble(count).expect("test retry count fits the status-word nibble")
    }

    fn remaining(count: u8) -> PinStatus {
        PinStatus::Remaining(retries(count))
    }

    /// Take the settled value out for one accepted VERIFY and one
    /// completed operation, as a signature does.
    fn use_once(cache: &mut super::PinSafetyCache) {
        let checkout = cache
            .checkout_pin1(
                &login_serial(),
                LOGIN_READER_EVENTS,
                refineid_auth::PinReferenceScheme::Citizen,
                remaining(RETRIES_PRISTINE),
            )
            .expect("the settled value is checked out");
        let accepted: Result<super::VerifyOutcome, refineid_auth::AuthError<String>> =
            Ok(super::VerifyOutcome::Ok);
        let accepted = checkout
            .settle_verify(cache, &accepted)
            .expect("an accepted VERIFY leads to the operation");
        accepted.settle_operation::<String>(cache, None);
    }

    #[test]
    fn settle_login_holds_an_accepted_pin1_for_reuse() {
        let mut cache = login_cache();
        let res = super::settle_login(
            &mut cache,
            login_serial(),
            LOGIN_READER_EVENTS,
            refineid_auth::PinReferenceScheme::Citizen,
            random_pin(),
            super::VerifyOutcome::Ok,
        );
        assert_eq!(res, Ok(()));
        assert!(cache.holds_pin1());
        for _ in 0..REPEATED_SIGN_USES {
            use_once(&mut cache);
            assert!(cache.holds_pin1());
        }
        assert!(
            cache
                .checkout_pin1(
                    &login_serial(),
                    LOGIN_READER_EVENTS,
                    refineid_auth::PinReferenceScheme::Citizen,
                    remaining(RETRIES_PRISTINE),
                )
                .is_some()
        );
    }

    #[test]
    fn settle_login_remembers_a_refused_pin1() {
        let mut cache = held_login_cache();
        let digits = random_digits();
        let pin = pin_from(&digits);
        let res = super::settle_login(
            &mut cache,
            login_serial(),
            LOGIN_READER_EVENTS,
            refineid_auth::PinReferenceScheme::Citizen,
            pin_from(&digits),
            super::VerifyOutcome::WrongPin {
                retries_left: retries(RETRIES_ONE_SPENT),
            },
        );
        assert_eq!(res, Err(crate::ck::CKR_PIN_INCORRECT));
        assert!(cache.is_rejected(&login_serial(), &pin));
        assert!(!cache.holds_pin1());
    }

    #[test]
    fn settle_login_maps_locked_and_other_and_clears_held_pin1() {
        for (outcome, expected) in [
            (super::VerifyOutcome::Locked, CKR_PIN_LOCKED),
            (
                super::VerifyOutcome::Other(StatusWord::SecurityNotSatisfied),
                CKR_DEVICE_ERROR,
            ),
        ] {
            let mut cache = held_login_cache();
            let res = super::settle_login(
                &mut cache,
                login_serial(),
                LOGIN_READER_EVENTS,
                refineid_auth::PinReferenceScheme::Citizen,
                random_pin(),
                outcome,
            );
            assert_eq!(res, Err(expected));
            assert!(!cache.holds_pin1());
        }
    }

    fn apdu_response(body: &[u8], sw: StatusWord) -> refineid_apdu::ResponseApdu {
        let [sw1, sw2] = sw.as_u16().to_be_bytes();
        refineid_apdu::ResponseApdu {
            body: body.to_vec(),
            sw1,
            sw2,
        }
    }

    fn select_pkcs15_wire() -> Vec<u8> {
        let aid = refineid_apdu::Aid::from_slice(refineid_pkcs15::PKCS15_AID)
            .expect("published PKCS#15 AID length is valid");
        refineid_apdu::iso7816::SelectByAidNoFci { aid }
            .into_apdu()
            .as_bytes()
            .to_vec()
    }

    fn select_token_info_wire() -> Vec<u8> {
        refineid_apdu::iso7816::SelectEfNoFci {
            fid: refineid_pkcs15::EF_TOKEN_INFO_FID,
        }
        .into_apdu()
        .as_bytes()
        .to_vec()
    }

    fn read_token_info_wire() -> Vec<u8> {
        let offset = refineid_apdu::iso7816::DirectOffset15::try_new(0)
            .expect("zero offset fits DirectOffset15");
        refineid_apdu::iso7816::ReadBinary {
            class: refineid_apdu::ApduClass::Plain,
            offset: refineid_apdu::iso7816::ReadBinaryOffset::Direct(offset),
            le: TOKEN_INFO_READ_CHUNK,
        }
        .into_apdu()
        .as_bytes()
        .to_vec()
    }

    fn pin1_probe_wire() -> Vec<u8> {
        refineid_apdu::CommandApdu::case_1(refineid_apdu::CommandHeader {
            class: refineid_apdu::ApduClass::Plain,
            instruction: refineid_auth::verify::VERIFY_INS,
            p1: refineid_auth::verify::VERIFY_P1,
            p2: refineid_auth::PIN1_REFERENCE,
        })
        .as_bytes()
        .to_vec()
    }

    fn token_info_der_fixture() -> Vec<u8> {
        let version = der_integer(&[1]);
        let serial = der_octet_string(LOGIN_CARD_SERIAL.as_bytes());
        let content_len = version.len().saturating_add(serial.len());
        let mut out = Vec::with_capacity(content_len.saturating_add(2));
        out.push(DER_TAG_SEQUENCE);
        super::push_der_len(&mut out, content_len);
        out.extend_from_slice(&version);
        out.extend_from_slice(&serial);
        out
    }

    struct ScriptedLoginCard {
        plain_steps: Vec<(Vec<u8>, Result<refineid_apdu::ResponseApdu, String>)>,
        cursor: usize,
        credential_outcome: Option<Result<StatusWord, String>>,
        credentials_sent: usize,
        last_credential_wire: Option<Vec<u8>>,
        on_credential: Option<Box<dyn FnMut()>>,
    }

    impl ScriptedLoginCard {
        fn new(
            plain_steps: Vec<(Vec<u8>, Result<refineid_apdu::ResponseApdu, String>)>,
            credential_outcome: Option<Result<StatusWord, String>>,
        ) -> Self {
            Self {
                plain_steps,
                cursor: 0,
                credential_outcome,
                credentials_sent: 0,
                last_credential_wire: None,
                on_credential: None,
            }
        }

        fn with_credential_hook(mut self, hook: impl FnMut() + 'static) -> Self {
            self.on_credential = Some(Box::new(hook));
            self
        }

        fn assert_drained(&self) {
            assert_eq!(
                self.cursor,
                self.plain_steps.len(),
                "all scripted plain commands must be consumed"
            );
        }
    }

    impl super::CardTransport for ScriptedLoginCard {
        type Error = String;

        fn transmit(
            &mut self,
            command: &refineid_apdu::CommandApdu,
        ) -> Result<refineid_apdu::TransportOutcome, Self::Error> {
            let (expected, scripted) = self
                .plain_steps
                .get(self.cursor)
                .ok_or_else(|| format!("plain script exhausted at step {}", self.cursor))?;
            assert_eq!(
                expected,
                command.as_bytes(),
                // codeql[rust/cleartext-logging]: Unit-test assertion on a non-credential plain APDU.
                "unexpected plain APDU at step {}",
                self.cursor
            );
            self.cursor += 1;
            let reply = scripted.clone()?;
            Ok(refineid_apdu::TransportOutcome::Response(reply))
        }

        fn transmit_credential(
            &mut self,
            command: refineid_apdu::CredentialCommand,
        ) -> Result<refineid_apdu::TransportOutcome, Self::Error> {
            self.credentials_sent += 1;
            command.expose_wire(|wire| {
                self.last_credential_wire = Some(wire.to_vec());
            });
            if let Some(hook) = &mut self.on_credential {
                hook();
            }
            let outcome = self
                .credential_outcome
                .take()
                .ok_or_else(|| "unexpected credential command".to_owned())??;
            Ok(refineid_apdu::TransportOutcome::Response(apdu_response(
                &[],
                outcome,
            )))
        }
    }

    fn probe_only_steps(
        probe_reply: Result<refineid_apdu::ResponseApdu, String>,
    ) -> Vec<(Vec<u8>, Result<refineid_apdu::ResponseApdu, String>)> {
        vec![
            (
                select_pkcs15_wire(),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (pin1_probe_wire(), probe_reply),
        ]
    }

    fn pre_verify_steps_with_probe(
        probe_reply: Result<refineid_apdu::ResponseApdu, String>,
    ) -> Vec<(Vec<u8>, Result<refineid_apdu::ResponseApdu, String>)> {
        let token_info = token_info_der_fixture();
        vec![
            (
                select_pkcs15_wire(),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (pin1_probe_wire(), probe_reply),
            (
                select_pkcs15_wire(),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                select_token_info_wire(),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                read_token_info_wire(),
                Ok(apdu_response(&token_info, StatusWord::Success)),
            ),
        ]
    }

    #[test]
    fn run_card_login_holds_accepted_pin1_across_allowed_pre_verify_states() {
        for pre_verify_sw in [
            StatusWord::PinIncorrect {
                retries: retries(RETRIES_PRISTINE),
            },
            StatusWord::Success,
            StatusWord::PinIncorrect {
                retries: retries(RETRIES_ONE_SPENT),
            },
            StatusWord::PinIncorrect {
                retries: retries(RETRIES_FLOOR),
            },
        ] {
            let mut steps = pre_verify_steps_with_probe(Ok(apdu_response(&[], pre_verify_sw)));
            steps.push((pin1_probe_wire(), Ok(apdu_response(&[], pre_verify_sw))));
            let mut card = ScriptedLoginCard::new(steps, Some(Ok(StatusWord::Success)));
            let pin_cache = std::sync::Arc::new(std::sync::Mutex::new(login_cache()));

            let res = super::run_card_login(
                &mut card,
                || Ok(LOGIN_READER_EVENTS),
                &pin_cache,
                random_pin(),
            );
            assert_eq!(res, Ok(()));
            card.assert_drained();
            assert_eq!(card.credentials_sent, 1);

            let mut cache = pin_cache.lock().expect("cache mutex is unpoisoned");
            assert!(cache.holds_pin1());
            for _ in 0..REPEATED_SIGN_USES {
                use_once(&mut cache);
                assert!(
                    cache.holds_pin1(),
                    "card-confirmed login must hold PIN1 for reuse without a one-use bridge"
                );
            }
        }
    }

    #[test]
    fn run_card_login_clears_held_pin1_when_card_events_read_fails() {
        let steps = pre_verify_steps_with_probe(Ok(apdu_response(
            &[],
            StatusWord::PinIncorrect {
                retries: retries(RETRIES_PRISTINE),
            },
        )));
        let mut card = ScriptedLoginCard::new(steps, None);
        let pin_cache = std::sync::Arc::new(std::sync::Mutex::new(held_login_cache()));

        let res = super::run_card_login(
            &mut card,
            || Err(CKR_DEVICE_ERROR),
            &pin_cache,
            random_pin(),
        );
        assert_eq!(res, Err(CKR_DEVICE_ERROR));
        card.assert_drained();
        assert_eq!(card.credentials_sent, 0);
        assert!(
            !pin_cache
                .lock()
                .expect("cache mutex is unpoisoned")
                .holds_pin1()
        );
    }

    #[test]
    fn run_card_login_clears_held_pin1_on_pre_verify_and_verify_failures() {
        let select_failed = vec![(
            select_pkcs15_wire(),
            Ok(apdu_response(&[], StatusWord::FileNotFound)),
        )];
        let token_info_failed = vec![
            (
                select_pkcs15_wire(),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                pin1_probe_wire(),
                Ok(apdu_response(
                    &[],
                    StatusWord::PinIncorrect {
                        retries: retries(RETRIES_PRISTINE),
                    },
                )),
            ),
            (
                select_pkcs15_wire(),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                select_token_info_wire(),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                read_token_info_wire(),
                Ok(apdu_response(&[], StatusWord::FileNotFound)),
            ),
        ];
        let probe_transport_failed = probe_only_steps(Err("probe fault".to_owned()));
        let floor_one_left = probe_only_steps(Ok(apdu_response(
            &[],
            StatusWord::PinIncorrect {
                retries: retries(RETRIES_LOCKDOWN_IMMINENT),
            },
        )));
        let floor_unreadable =
            probe_only_steps(Ok(apdu_response(&[], StatusWord::AuthenticationFailed)));
        let mut verify_probe_floor_failed = pre_verify_steps_with_probe(Ok(apdu_response(
            &[],
            StatusWord::PinIncorrect {
                retries: retries(RETRIES_FLOOR),
            },
        )));
        verify_probe_floor_failed.push((
            pin1_probe_wire(),
            Ok(apdu_response(
                &[],
                StatusWord::PinIncorrect {
                    retries: retries(RETRIES_BELOW_FLOOR),
                },
            )),
        ));
        let mut verify_transport_failed = pre_verify_steps_with_probe(Ok(apdu_response(
            &[],
            StatusWord::PinIncorrect {
                retries: retries(RETRIES_PRISTINE),
            },
        )));
        verify_transport_failed.push((
            pin1_probe_wire(),
            Ok(apdu_response(
                &[],
                StatusWord::PinIncorrect {
                    retries: retries(RETRIES_PRISTINE),
                },
            )),
        ));

        for (steps, credential_outcome, expected_rv, expected_credentials) in [
            (select_failed, None, CKR_DEVICE_ERROR, 0),
            (token_info_failed, None, CKR_DEVICE_ERROR, 0),
            (probe_transport_failed, None, CKR_DEVICE_ERROR, 0),
            (floor_one_left, None, CKR_PIN_LOCKED, 0),
            (floor_unreadable, None, CKR_DEVICE_ERROR, 0),
            (verify_probe_floor_failed, None, CKR_PIN_LOCKED, 0),
            (
                verify_transport_failed,
                Some(Err("verify fault".to_owned())),
                CKR_DEVICE_ERROR,
                1,
            ),
        ] {
            let mut card = ScriptedLoginCard::new(steps, credential_outcome);
            let pin_cache = std::sync::Arc::new(std::sync::Mutex::new(held_login_cache()));
            let res = super::run_card_login(
                &mut card,
                || Ok(LOGIN_READER_EVENTS),
                &pin_cache,
                random_pin(),
            );
            assert_eq!(res, Err(expected_rv));
            card.assert_drained();
            assert_eq!(card.credentials_sent, expected_credentials);
            assert!(
                !pin_cache
                    .lock()
                    .expect("cache mutex is unpoisoned")
                    .holds_pin1()
            );
        }
    }

    #[test]
    fn run_card_login_destroys_prior_held_pin1_before_verify_under_spent_counter() {
        for (pre_verify_sw, verify_sw, expected_res, expected_held_after) in [
            (
                StatusWord::PinIncorrect {
                    retries: retries(RETRIES_ONE_SPENT),
                },
                StatusWord::Success,
                Ok(()),
                true,
            ),
            (
                StatusWord::PinIncorrect {
                    retries: retries(RETRIES_FLOOR),
                },
                StatusWord::Success,
                Ok(()),
                true,
            ),
            (
                StatusWord::AuthenticationBlocked,
                StatusWord::AuthenticationBlocked,
                Err(CKR_PIN_LOCKED),
                false,
            ),
        ] {
            let mut steps = pre_verify_steps_with_probe(Ok(apdu_response(&[], pre_verify_sw)));
            steps.push((pin1_probe_wire(), Ok(apdu_response(&[], pre_verify_sw))));
            let pin_cache = std::sync::Arc::new(std::sync::Mutex::new(held_login_cache()));
            let cache_in_flight = std::sync::Arc::clone(&pin_cache);
            let saw_cleared_in_flight =
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let recorded_flag = std::sync::Arc::clone(&saw_cleared_in_flight);
            let mut card = ScriptedLoginCard::new(steps, Some(Ok(verify_sw))).with_credential_hook(
                move || {
                    let held = cache_in_flight
                        .lock()
                        .expect("cache mutex is unpoisoned")
                        .holds_pin1();
                    recorded_flag.store(!held, std::sync::atomic::Ordering::SeqCst);
                },
            );

            let res = super::run_card_login(
                &mut card,
                || Ok(LOGIN_READER_EVENTS),
                &pin_cache,
                random_pin(),
            );
            assert_eq!(res, expected_res);
            card.assert_drained();
            assert_eq!(card.credentials_sent, 1);
            assert!(
                saw_cleared_in_flight.load(std::sync::atomic::Ordering::SeqCst),
                "disqualifying pre-VERIFY probe must clear prior held PIN1 before VERIFY runs"
            );
            assert_eq!(
                pin_cache
                    .lock()
                    .expect("cache mutex is unpoisoned")
                    .holds_pin1(),
                expected_held_after
            );
        }
    }

    #[test]
    fn session_open_failures_clear_held_pin1_across_sign_and_login() {
        let digest = refineid_digest::Sha256::of(b"sign input when reader open fails");
        let sign_cache = std::sync::Arc::new(std::sync::Mutex::new(held_login_cache()));
        let sign_res = super::card_sign(
            &impersonating_local_kind(),
            &sign_cache,
            crate::sign::Mechanism::Ecdsa,
            digest.as_bytes(),
        );
        assert_eq!(sign_res, Err(CKR_DEVICE_ERROR));
        assert!(
            !sign_cache
                .lock()
                .expect("cache mutex is unpoisoned")
                .holds_pin1()
        );

        let login_cache_arc = std::sync::Arc::new(std::sync::Mutex::new(held_login_cache()));
        let login_res =
            super::card_login(&impersonating_local_kind(), &login_cache_arc, random_pin());
        assert_eq!(login_res, Err(CKR_DEVICE_ERROR));
        assert!(
            !login_cache_arc
                .lock()
                .expect("cache mutex is unpoisoned")
                .holds_pin1()
        );
    }

    #[test]
    fn run_card_sign_clears_held_pin1_on_disqualifying_or_failed_probes() {
        let digest = refineid_digest::Sha256::of(b"sign input under disqualifying probe");

        for (steps, read_events_res, expected_rv) in [
            (
                vec![(
                    select_pkcs15_wire(),
                    Ok(apdu_response(&[], StatusWord::FileNotFound)),
                )],
                Ok(LOGIN_READER_EVENTS),
                CKR_DEVICE_ERROR,
            ),
            (
                probe_only_steps(Err("probe fault".to_owned())),
                Ok(LOGIN_READER_EVENTS),
                CKR_DEVICE_ERROR,
            ),
            (
                pre_verify_steps_with_probe(Ok(apdu_response(
                    &[],
                    StatusWord::PinIncorrect {
                        retries: retries(RETRIES_PRISTINE),
                    },
                ))),
                Err(CKR_DEVICE_ERROR),
                CKR_DEVICE_ERROR,
            ),
            (
                pre_verify_steps_with_probe(Ok(apdu_response(
                    &[],
                    StatusWord::PinIncorrect {
                        retries: retries(RETRIES_ONE_SPENT),
                    },
                ))),
                Ok(LOGIN_READER_EVENTS),
                crate::ck::CKR_USER_NOT_LOGGED_IN,
            ),
            (
                pre_verify_steps_with_probe(Ok(apdu_response(
                    &[],
                    StatusWord::PinIncorrect {
                        retries: retries(RETRIES_FLOOR),
                    },
                ))),
                Ok(LOGIN_READER_EVENTS),
                crate::ck::CKR_USER_NOT_LOGGED_IN,
            ),
            (
                probe_only_steps(Ok(apdu_response(
                    &[],
                    StatusWord::PinIncorrect {
                        retries: retries(RETRIES_BELOW_FLOOR),
                    },
                ))),
                Ok(LOGIN_READER_EVENTS),
                CKR_PIN_LOCKED,
            ),
            (
                pre_verify_steps_with_probe(Ok(apdu_response(
                    &[],
                    StatusWord::AuthenticationBlocked,
                ))),
                Ok(LOGIN_READER_EVENTS),
                CKR_PIN_LOCKED,
            ),
            (
                probe_only_steps(Ok(apdu_response(&[], StatusWord::AuthenticationFailed))),
                Ok(LOGIN_READER_EVENTS),
                CKR_DEVICE_ERROR,
            ),
        ] {
            let mut card = ScriptedLoginCard::new(steps, None);
            let pin_cache = std::sync::Arc::new(std::sync::Mutex::new(held_login_cache()));
            let request =
                crate::sign::CardSignInput::parse(crate::sign::Mechanism::Ecdsa, digest.as_bytes())
                    .expect("non-degenerate SHA-256 ECDSA digest parses");
            let res = super::run_card_sign(&mut card, || read_events_res, &pin_cache, request);
            assert_eq!(res, Err(expected_rv));
            card.assert_drained();
            assert_eq!(card.credentials_sent, 0);
            assert!(
                !pin_cache
                    .lock()
                    .expect("cache mutex is unpoisoned")
                    .holds_pin1()
            );
        }
    }

    #[test]
    fn run_card_sign_settles_accepted_wrong_locked_and_floor_outcomes() {
        const SIGNATURE_FILL: u8 = 0x5A;
        let digest = refineid_digest::Sha384::of(b"ecdsa p384 sign settlement test");
        let signature = vec![SIGNATURE_FILL; super::ECDSA_P384_SIGNATURE_BYTES];
        let mse_wire = refineid_sign::commands::MseSet {
            alg_ref: refineid_sign::commands::SignatureAlgRef::SHA384_ECDSA,
            key_ref: refineid_sign::KeyRef::Auth
                .reference(refineid_sign::SignScheme::Citizen)
                .expect("citizen auth key has a reference"),
        }
        .into_apdu()
        .expect("MSE:Set encodes")
        .as_bytes()
        .to_vec();
        let hash_wire = refineid_sign::commands::PsoHashExternal {
            hash: refineid_sign::commands::ExternalHashValue::Sha384(*digest.as_bytes()),
        }
        .into_apdu()
        .expect("PSO:HASH encodes")
        .as_bytes()
        .to_vec();
        let cds_le = refineid_sign::commands::expected_length_le(super::ECDSA_P384_SIGNATURE_BYTES);
        let cds_wire = refineid_sign::commands::PsoComputeDigitalSignature
            .into_apdu(cds_le)
            .as_bytes()
            .to_vec();

        let sign_cache = std::sync::Arc::new(std::sync::Mutex::new(held_login_cache()));
        for _ in 0..REPEATED_SIGN_USES {
            let mut steps = pre_verify_steps_with_probe(Ok(apdu_response(
                &[],
                StatusWord::PinIncorrect {
                    retries: retries(RETRIES_PRISTINE),
                },
            )));
            steps.push((
                pin1_probe_wire(),
                Ok(apdu_response(
                    &[],
                    StatusWord::PinIncorrect {
                        retries: retries(RETRIES_PRISTINE),
                    },
                )),
            ));
            steps.push((
                mse_wire.clone(),
                Ok(apdu_response(&[], StatusWord::Success)),
            ));
            steps.push((
                hash_wire.clone(),
                Ok(apdu_response(&[], StatusWord::Success)),
            ));
            steps.push((
                cds_wire.clone(),
                Ok(apdu_response(&signature, StatusWord::Success)),
            ));
            let mut card = ScriptedLoginCard::new(steps, Some(Ok(StatusWord::Success)));
            let request =
                crate::sign::CardSignInput::parse(crate::sign::Mechanism::Ecdsa, digest.as_bytes())
                    .expect("SHA-384 ECDSA digest parses");
            let res =
                super::run_card_sign(&mut card, || Ok(LOGIN_READER_EVENTS), &sign_cache, request);
            assert_eq!(res, Ok(signature.clone()));
            card.assert_drained();
            assert_eq!(card.credentials_sent, 1);
            assert!(
                sign_cache
                    .lock()
                    .expect("cache mutex is unpoisoned")
                    .holds_pin1()
            );
        }

        let wrong_digits = random_digits();
        let mut wrong_cache_inner = login_cache();
        wrong_cache_inner
            .store_pin1(
                login_serial(),
                LOGIN_READER_EVENTS,
                refineid_auth::PinReferenceScheme::Citizen,
                pin_from(&wrong_digits),
            )
            .expect("fresh random PIN1 stores cleanly");
        let wrong_cache = std::sync::Arc::new(std::sync::Mutex::new(wrong_cache_inner));
        let mut wrong_steps = pre_verify_steps_with_probe(Ok(apdu_response(
            &[],
            StatusWord::PinIncorrect {
                retries: retries(RETRIES_PRISTINE),
            },
        )));
        wrong_steps.push((
            pin1_probe_wire(),
            Ok(apdu_response(
                &[],
                StatusWord::PinIncorrect {
                    retries: retries(RETRIES_PRISTINE),
                },
            )),
        ));
        let mut wrong_card = ScriptedLoginCard::new(
            wrong_steps,
            Some(Ok(StatusWord::PinIncorrect {
                retries: retries(RETRIES_ONE_SPENT),
            })),
        );
        let wrong_req =
            crate::sign::CardSignInput::parse(crate::sign::Mechanism::Ecdsa, digest.as_bytes())
                .expect("SHA-384 ECDSA digest parses");
        assert_eq!(
            super::run_card_sign(
                &mut wrong_card,
                || Ok(LOGIN_READER_EVENTS),
                &wrong_cache,
                wrong_req
            ),
            Err(crate::ck::CKR_PIN_INCORRECT)
        );
        wrong_card.assert_drained();
        let wrong_guard = wrong_cache.lock().expect("cache mutex is unpoisoned");
        assert!(!wrong_guard.holds_pin1());
        assert!(wrong_guard.is_rejected(&login_serial(), &pin_from(&wrong_digits)));
        drop(wrong_guard);

        for (second_probe_sw, cred_outcome, expected_rv, expected_creds) in [
            (
                StatusWord::PinIncorrect {
                    retries: retries(RETRIES_PRISTINE),
                },
                Some(Ok(StatusWord::AuthenticationBlocked)),
                CKR_PIN_LOCKED,
                1,
            ),
            (
                StatusWord::PinIncorrect {
                    retries: retries(RETRIES_BELOW_FLOOR),
                },
                None,
                CKR_PIN_LOCKED,
                0,
            ),
        ] {
            let mut steps = pre_verify_steps_with_probe(Ok(apdu_response(
                &[],
                StatusWord::PinIncorrect {
                    retries: retries(RETRIES_PRISTINE),
                },
            )));
            steps.push((pin1_probe_wire(), Ok(apdu_response(&[], second_probe_sw))));
            let mut card = ScriptedLoginCard::new(steps, cred_outcome);
            let cache = std::sync::Arc::new(std::sync::Mutex::new(held_login_cache()));
            let req =
                crate::sign::CardSignInput::parse(crate::sign::Mechanism::Ecdsa, digest.as_bytes())
                    .expect("SHA-384 ECDSA digest parses");
            assert_eq!(
                super::run_card_sign(&mut card, || Ok(LOGIN_READER_EVENTS), &cache, req),
                Err(expected_rv)
            );
            card.assert_drained();
            assert_eq!(card.credentials_sent, expected_creds);
            assert!(
                !cache
                    .lock()
                    .expect("cache mutex is unpoisoned")
                    .holds_pin1()
            );
        }
    }

    #[test]
    fn clear_positive_destroys_held_pin1_through_a_poisoned_mutex() {
        let pin_cache = std::sync::Arc::new(std::sync::Mutex::new(held_login_cache()));
        let poison_ref = std::sync::Arc::clone(&pin_cache);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _guard = poison_ref.lock().expect("cache mutex starts unpoisoned");
            panic!("poison cache mutex");
        }));
        assert!(pin_cache.is_poisoned());
        super::clear_positive(&pin_cache);
        let recovered = pin_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(!recovered.holds_pin1());
    }

    fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(value.len().saturating_add(4));
        out.push(tag);
        super::push_der_len(&mut out, value.len());
        out.extend_from_slice(value);
        out
    }

    fn build_aod_record(
        auth_id: u8,
        pin_ref: u8,
        min_len: u8,
        stored_len: u8,
        max_len: u8,
        pad: Option<u8>,
    ) -> Vec<u8> {
        let mut attrs = Vec::new();
        // pwdFlags BIT STRING: needs-padding (bit 5 = 0x04 in octet 0, 2 unused bits)
        attrs.extend_from_slice(&[0x03, 0x02, 0x02, 0x04]);
        // pwdType ENUMERATED ascii-numeric (1)
        attrs.extend_from_slice(&[0x0A, 0x01, 0x01]);
        // minLength, storedLength, maxLength
        attrs.extend_from_slice(&[0x02, 0x01, min_len]);
        attrs.extend_from_slice(&[0x02, 0x01, stored_len]);
        attrs.extend_from_slice(&[0x02, 0x01, max_len]);
        // [0] IMPLICIT INTEGER pwdReference (unsigned DER integer)
        if pin_ref >= 0x80 {
            attrs.extend_from_slice(&[0x80, 0x02, 0x00, pin_ref]);
        } else {
            attrs.extend_from_slice(&[0x80, 0x01, pin_ref]);
        }
        // padChar
        if let Some(pad_byte) = pad {
            attrs.extend_from_slice(&[0x04, 0x01, pad_byte]);
        }
        let mut body = Vec::new();
        body.extend_from_slice(&der_tlv(0x30, &der_tlv(0x0C, b"PIN1")));
        body.extend_from_slice(&der_tlv(0x30, &der_tlv(0x04, &[auth_id])));
        body.extend_from_slice(&der_tlv(0xA1, &der_tlv(0x30, &attrs)));
        der_tlv(0x30, &body)
    }

    fn select_aid_wire(aid: &[u8]) -> Vec<u8> {
        refineid_apdu::iso7816::SelectByAidNoFci {
            aid: refineid_apdu::Aid::from_slice(aid).expect("valid AID"),
        }
        .into_apdu()
        .as_bytes()
        .to_vec()
    }

    fn select_mf_wire() -> Vec<u8> {
        refineid_apdu::iso7816::SelectFile {
            class: refineid_apdu::ApduClass::Plain,
            target: refineid_apdu::iso7816::SelectFileTarget::AnyByFileId(Some(
                refineid_apdu::FileId::MF,
            )),
            response_mode: refineid_apdu::iso7816::SelectFileResponseMode::None,
        }
        .into_apdu()
        .as_bytes()
        .to_vec()
    }

    fn select_any_fid_wire(fid: refineid_apdu::FileId) -> Vec<u8> {
        refineid_apdu::iso7816::SelectFile {
            class: refineid_apdu::ApduClass::Plain,
            target: refineid_apdu::iso7816::SelectFileTarget::AnyByFileId(Some(fid)),
            response_mode: refineid_apdu::iso7816::SelectFileResponseMode::None,
        }
        .into_apdu()
        .as_bytes()
        .to_vec()
    }

    /// Build a [`super::DirectoryAuthProfile`] purely through the
    /// ISO/IEC 7816-15 parsers (`ObjectDirectory::of`,
    /// `PrivateKeyDirectory::of`, `AuthenticationObjects::parse`),
    /// honoring the border invariant that no raw constructors exist.
    fn parsed_directory_profile(
        aid: &[u8],
        aod_fid: refineid_apdu::FileId,
        key_ref: u8,
        auth_id: u8,
        aod_bytes: &[u8],
        pin_ref: u8,
    ) -> super::DirectoryAuthProfile {
        let mut odf_raw_path = Vec::new();
        odf_raw_path.extend_from_slice(refineid_apdu::FileId::MF.as_bytes());
        odf_raw_path.extend_from_slice(aod_fid.as_bytes());
        let odf_bytes = der_tlv(0xA8, &der_tlv(0x30, &der_tlv(0x04, &odf_raw_path)));
        let refineid_pkcs15::ObjectDirectoryRead::Parsed(odf) =
            refineid_pkcs15::ObjectDirectory::of(refineid_pkcs15::FileContent::from_read(
                odf_bytes,
                refineid_pkcs15::FileEnd::Confirmed,
            ))
        else {
            panic!("synthetic EF.ODF parses");
        };
        let aod_path = odf
            .plain_file_paths(refineid_pkcs15::ObjectClass::AuthObjects)
            .expect("EF.AOD path present")[0]
            .clone();

        let mut prkdf_coa = Vec::new();
        prkdf_coa.extend_from_slice(&der_tlv(0x0C, b"Auth Key"));
        prkdf_coa.extend_from_slice(&der_tlv(0x04, &[auth_id]));
        let mut prkdf_cka = Vec::new();
        prkdf_cka.extend_from_slice(&der_tlv(0x04, &[0x01]));
        prkdf_cka.extend_from_slice(&[0x03, 0x02, 0x05, 0x20]);
        prkdf_cka.extend_from_slice(&[0x02, 0x01, key_ref]);
        let mut prkdf_body = Vec::new();
        prkdf_body.extend_from_slice(&der_tlv(0x30, &prkdf_coa));
        prkdf_body.extend_from_slice(&der_tlv(0x30, &prkdf_cka));
        prkdf_body.extend_from_slice(&der_tlv(
            0xA1,
            &der_tlv(0x30, &der_tlv(0x30, &der_tlv(0x04, &[]))),
        ));
        let prkdf_bytes = der_tlv(0xA0, &prkdf_body);
        let refineid_pkcs15::PrivateKeyDirectoryRead::Parsed(prkdf) =
            refineid_pkcs15::PrivateKeyDirectory::of(refineid_pkcs15::FileContent::from_read(
                prkdf_bytes,
                refineid_pkcs15::FileEnd::Confirmed,
            ))
        else {
            panic!("synthetic EF.PrKDF parses");
        };
        let key_entry = &prkdf.entries()[0];
        let parsed_key_ref = key_entry.key_reference().expect("key reference present");
        let parsed_auth_id = key_entry.auth_id().expect("authId present").clone();

        let parsed_aod = refineid_pkcs15::AuthenticationObjects::parse(aod_bytes)
            .expect("synthetic EF.AOD parses");
        let pin1_params = refineid_auth::CardPinParameters::from_aod(
            refineid_auth::PinReferenceScheme::Estonian,
            parsed_aod
                .unique_by_reference(pin_ref)
                .expect("PIN1 object present"),
        )
        .expect("synthetic EF.AOD parameters valid");

        super::DirectoryAuthProfile::new(
            refineid_apdu::Aid::from_slice(aid).expect("valid AID"),
            parsed_key_ref,
            aod_path,
            parsed_auth_id,
            pin1_params,
        )
    }

    fn select_ef_wire(fid: refineid_apdu::FileId) -> Vec<u8> {
        refineid_apdu::iso7816::SelectEfNoFci { fid }
            .into_apdu()
            .as_bytes()
            .to_vec()
    }

    fn select_abs_path_no_fci_wire(fids: &[refineid_apdu::FileId]) -> Vec<u8> {
        let path = refineid_apdu::iso7816::AbsolutePath::new(fids.to_vec()).expect("valid path");
        refineid_apdu::iso7816::SelectFile {
            class: refineid_apdu::ApduClass::Plain,
            target: refineid_apdu::iso7816::SelectFileTarget::AbsolutePath(path),
            response_mode: refineid_apdu::iso7816::SelectFileResponseMode::None,
        }
        .into_apdu()
        .as_bytes()
        .to_vec()
    }

    fn read_binary_wire(offset: u16) -> Vec<u8> {
        let direct = refineid_apdu::iso7816::DirectOffset15::try_new(offset).expect("valid offset");
        refineid_apdu::iso7816::ReadBinary {
            class: refineid_apdu::ApduClass::Plain,
            offset: refineid_apdu::iso7816::ReadBinaryOffset::Direct(direct),
            le: TOKEN_INFO_READ_CHUNK,
        }
        .into_apdu()
        .as_bytes()
        .to_vec()
    }

    fn probe_ref_wire(reference: u8) -> Vec<u8> {
        refineid_apdu::CommandApdu::case_1(refineid_apdu::CommandHeader {
            class: refineid_apdu::ApduClass::Plain,
            instruction: refineid_auth::verify::VERIFY_INS,
            p1: refineid_auth::verify::VERIFY_P1,
            p2: reference,
        })
        .as_bytes()
        .to_vec()
    }

    #[test]
    fn directory_discovery_login_and_sign_honor_custom_aid_path_key_ref_and_aod_parameters() {
        const CUSTOM_AID: &[u8] = &[0xD2, 0x33, 0x00, 0x00, 0x00, 0x45, 0x45, 0x32];
        const CUSTOM_CERT_DF: refineid_apdu::FileId = refineid_apdu::FileId::from_u16(0xDF22);
        const CUSTOM_CERT_EF: refineid_apdu::FileId = refineid_apdu::FileId::from_u16(0x4411);
        const CUSTOM_CDF_EF: refineid_apdu::FileId = refineid_apdu::FileId::from_u16(0x5201);
        const CUSTOM_PRKDF_EF: refineid_apdu::FileId = refineid_apdu::FileId::from_u16(0x5202);
        const CUSTOM_AOD_EF: refineid_apdu::FileId = refineid_apdu::FileId::from_u16(0x5203);
        const CUSTOM_KEY_REF: u8 = 0x03;
        const CUSTOM_PIN1_REF: u8 = 0x84;
        const CUSTOM_MIN: u8 = 5;
        const CUSTOM_STORED: u8 = 8;
        const CUSTOM_MAX: u8 = 8;
        const CUSTOM_PAD: u8 = 0xFF;
        const SIGNATURE_FILL: u8 = 0x5A;
        const AUTH_CERT_DER: &[u8] =
            include_bytes!("../test-certs/fineid-intermediate-01-citizen-g4e.der");

        // Build synthetic EF.DIR -> EF.ODF -> EF.CDF / EF.PrKDF / EF.AOD.
        let mut dir_entry_body = Vec::new();
        dir_entry_body.extend_from_slice(&der_tlv(0x4F, CUSTOM_AID));
        dir_entry_body.extend_from_slice(&der_tlv(
            0x50,
            refineid_pkcs15::ESTONIAN_EID_APPLICATION_LABEL.as_bytes(),
        ));
        let ef_dir = der_tlv(0x61, &dir_entry_body);

        let odf_entry = |tag: u8, path: &[u8]| der_tlv(tag, &der_tlv(0x30, &der_tlv(0x04, path)));
        let mut ef_odf = Vec::new();
        ef_odf.extend_from_slice(&odf_entry(0xA0, &[0x3F, 0x00, 0x52, 0x02]));
        ef_odf.extend_from_slice(&odf_entry(0xA4, &[0x3F, 0x00, 0x52, 0x01]));
        ef_odf.extend_from_slice(&odf_entry(0xA8, &[0x3F, 0x00, 0x52, 0x03]));

        // EF.CDF: single X.509 cert entry with id=[0x01], path=3F00/DF22/4411.
        let mut cdf_body = Vec::new();
        cdf_body.extend_from_slice(&der_tlv(0x30, &der_tlv(0x0C, b"Auth Cert")));
        cdf_body.extend_from_slice(&der_tlv(0x30, &der_tlv(0x04, &[0x01])));
        let cert_type_attrs = der_tlv(
            0x30,
            &der_tlv(0x30, &der_tlv(0x04, &[0x3F, 0x00, 0xDF, 0x22, 0x44, 0x11])),
        );
        cdf_body.extend_from_slice(&der_tlv(0xA1, &cert_type_attrs));
        let ef_cdf = der_tlv(0x30, &cdf_body);

        // EF.PrKDF: single auth private key (sign=1, nonRepudiation=0), id=[0x01],
        // authId=[0x11], keyReference=0x03.
        let mut prkdf_coa = Vec::new();
        prkdf_coa.extend_from_slice(&der_tlv(0x0C, b"Auth Key"));
        prkdf_coa.extend_from_slice(&der_tlv(0x04, &[0x11]));
        let mut prkdf_cka = Vec::new();
        prkdf_cka.extend_from_slice(&der_tlv(0x04, &[0x01]));
        // usage BIT STRING: bit 2 (sign) = 0x20, 5 unused bits
        prkdf_cka.extend_from_slice(&[0x03, 0x02, 0x05, 0x20]);
        prkdf_cka.extend_from_slice(&[0x02, 0x01, CUSTOM_KEY_REF]);
        let mut prkdf_body = Vec::new();
        prkdf_body.extend_from_slice(&der_tlv(0x30, &prkdf_coa));
        prkdf_body.extend_from_slice(&der_tlv(0x30, &prkdf_cka));
        prkdf_body.extend_from_slice(&der_tlv(
            0xA1,
            &der_tlv(0x30, &der_tlv(0x30, &der_tlv(0x04, &[]))),
        ));
        let ef_prkdf = der_tlv(0xA0, &prkdf_body);

        let ef_aod = build_aod_record(
            0x11,
            CUSTOM_PIN1_REF,
            CUSTOM_MIN,
            CUSTOM_STORED,
            CUSTOM_MAX,
            Some(CUSTOM_PAD),
        );

        let token_info = token_info_der_fixture();

        // 1. Token discovery via `build_token_objects_from_card`.
        let doc_path = refineid_apdu::iso7816::AbsolutePath::new(vec![
            refineid_pkcs15::DF_ESTONIAN_PERSONAL_DATA_FID,
            refineid_pkcs15::EF_ESTONIAN_DOCUMENT_NUMBER_FID,
        ])
        .expect("DF.DD / EF.5007 absolute path is valid");
        let select_doc_wire = refineid_apdu::iso7816::SelectFile {
            class: refineid_apdu::ApduClass::Plain,
            target: refineid_apdu::iso7816::SelectFileTarget::AbsolutePath(doc_path),
            response_mode: refineid_apdu::iso7816::SelectFileResponseMode::Fcp,
        }
        .into_apdu()
        .as_bytes()
        .to_vec();
        let mut discovery_steps: Vec<(Vec<u8>, Result<refineid_apdu::ResponseApdu, String>)> = vec![
            // FINEID probe fails (card does not publish standard PKCS15_AID).
            (
                select_pkcs15_wire(),
                Ok(apdu_response(&[], StatusWord::FileNotFound)),
            ),
            // EF.DIR discovery.
            (
                select_mf_wire(),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                select_ef_wire(refineid_pkcs15::EF_DIR_FID),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                read_binary_wire(0),
                Ok(apdu_response(&ef_dir, StatusWord::EndOfFile)),
            ),
            // EF.ODF under custom AID.
            (
                select_aid_wire(CUSTOM_AID),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                select_ef_wire(refineid_pkcs15::EF_ODF_FID),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                read_binary_wire(0),
                Ok(apdu_response(&ef_odf, StatusWord::EndOfFile)),
            ),
            // EF.CDF at 3F00/5201.
            (
                select_abs_path_no_fci_wire(&[CUSTOM_CDF_EF]),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                read_binary_wire(0),
                Ok(apdu_response(&ef_cdf, StatusWord::EndOfFile)),
            ),
            // EF.PrKDF at 3F00/5202.
            (
                select_abs_path_no_fci_wire(&[CUSTOM_PRKDF_EF]),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                read_binary_wire(0),
                Ok(apdu_response(&ef_prkdf, StatusWord::EndOfFile)),
            ),
            // EF.AOD at 3F00/5203.
            (
                select_abs_path_no_fci_wire(&[CUSTOM_AOD_EF]),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                read_binary_wire(0),
                Ok(apdu_response(&ef_aod, StatusWord::EndOfFile)),
            ),
            // Re-select custom AID at end of discover_authentication_profile.
            (
                select_aid_wire(CUSTOM_AID),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            // Read certificate at 3F00/DF22/4411 in chunked READ BINARY.
            (
                select_abs_path_no_fci_wire(&[CUSTOM_CERT_DF, CUSTOM_CERT_EF]),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
        ];
        let mut cert_offset = 0_usize;
        while cert_offset < AUTH_CERT_DER.len() {
            let chunk_end = cert_offset
                .saturating_add(usize::from(TOKEN_INFO_READ_CHUNK))
                .min(AUTH_CERT_DER.len());
            let sw = if chunk_end == AUTH_CERT_DER.len() {
                StatusWord::EndOfFile
            } else {
                StatusWord::Success
            };
            discovery_steps.push((
                read_binary_wire(u16::try_from(cert_offset).expect("offset fits u16")),
                Ok(apdu_response(&AUTH_CERT_DER[cert_offset..chunk_end], sw)),
            ));
            cert_offset = chunk_end;
        }
        // Document number absent (DF.DD/5007 + legacy MF/D003) -> fallback to EF.TokenInfo under custom AID.
        discovery_steps.push((
            select_doc_wire,
            Ok(apdu_response(&[], StatusWord::FileNotFound)),
        ));
        discovery_steps.push((
            select_mf_wire(),
            Ok(apdu_response(&[], StatusWord::Success)),
        ));
        discovery_steps.push((
            select_ef_wire(refineid_pkcs15::EF_ESTONIAN_DOCUMENT_NUMBER_LEGACY_FID),
            Ok(apdu_response(&[], StatusWord::FileNotFound)),
        ));
        discovery_steps.push((
            select_any_fid_wire(refineid_pkcs15::EF_ESTONIAN_DOCUMENT_NUMBER_LEGACY_FID),
            Ok(apdu_response(&[], StatusWord::FileNotFound)),
        ));
        discovery_steps.push((
            select_aid_wire(CUSTOM_AID),
            Ok(apdu_response(&[], StatusWord::Success)),
        ));
        discovery_steps.push((
            select_token_info_wire(),
            Ok(apdu_response(&[], StatusWord::Success)),
        ));
        discovery_steps.push((
            read_token_info_wire(),
            Ok(apdu_response(&token_info, StatusWord::Success)),
        ));

        let mut discovery_card = ScriptedLoginCard::new(discovery_steps, None);
        let objects = super::build_token_objects_from_card(&mut discovery_card, Vec::new(), |_| {})
            .expect("directory-driven discovery builds Estonian TokenObjects");
        discovery_card.assert_drained();
        assert_eq!(
            objects.pin_scheme(),
            Some(refineid_auth::PinReferenceScheme::Estonian)
        );
        assert_eq!(
            objects.pin1_length_range(),
            Some(refineid_auth::PasswordLengthRange::new(CUSTOM_MIN, CUSTOM_MAX).expect("range"))
        );
        let profile = objects.session_profile().clone();

        // 2. Login confirms live EF.AOD and verifies with custom P2=0x84, storedLength=8, padChar=0xFF.
        let pristine = refineid_auth::PinReferenceScheme::Estonian.pin_retry_limit();
        let probe_ok = Ok(apdu_response(
            &[],
            StatusWord::PinIncorrect {
                retries: retries(pristine),
            },
        ));
        let login_steps = vec![
            (
                select_abs_path_no_fci_wire(&[CUSTOM_AOD_EF]),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                read_binary_wire(0),
                Ok(apdu_response(&ef_aod, StatusWord::EndOfFile)),
            ),
            (
                select_aid_wire(CUSTOM_AID),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (probe_ref_wire(CUSTOM_PIN1_REF), probe_ok.clone()),
            (
                select_aid_wire(CUSTOM_AID),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                select_token_info_wire(),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                read_token_info_wire(),
                Ok(apdu_response(&token_info, StatusWord::Success)),
            ),
            (probe_ref_wire(CUSTOM_PIN1_REF), probe_ok.clone()),
        ];
        let mut login_card = ScriptedLoginCard::new(login_steps, Some(Ok(StatusWord::Success)));
        let pin_cache = std::sync::Arc::new(std::sync::Mutex::new(login_cache()));
        let pin_digits = *b"54321";
        let pin = crate::pin::PinBytes::try_from(pin_digits).expect("5-digit PIN fits 5..=8");
        super::run_card_login_with_profile(
            &mut login_card,
            || Ok(LOGIN_READER_EVENTS),
            &pin_cache,
            pin,
            &profile,
        )
        .expect("directory login succeeds with live-confirmed EF.AOD parameters");
        login_card.assert_drained();
        let verify_wire = login_card
            .last_credential_wire
            .as_ref()
            .expect("VERIFY wire recorded");
        assert_eq!(verify_wire[3], CUSTOM_PIN1_REF);
        assert_eq!(verify_wire[4], CUSTOM_STORED);
        assert_eq!(
            &verify_wire[5..],
            &[
                b'5', b'4', b'3', b'2', b'1', CUSTOM_PAD, CUSTOM_PAD, CUSTOM_PAD
            ]
        );

        // 3. Sign re-confirms live EF.AOD, checks out bound PIN1, verifies with custom P2/pad,
        //    and issues MSE:Set with re-keyed EF.PrKDF key reference 0x03.
        let digest = refineid_digest::Sha384::of(b"directory re-keyed estonian sign test");
        let signature = vec![SIGNATURE_FILL; super::ECDSA_P384_SIGNATURE_BYTES];
        let mse_wire = refineid_sign::commands::MseSet {
            alg_ref: refineid_sign::commands::SignatureAlgRef::SHA384_ECDSA,
            key_ref: CUSTOM_KEY_REF,
        }
        .into_apdu()
        .expect("MSE:Set encodes")
        .as_bytes()
        .to_vec();
        let hash_wire = refineid_sign::commands::PsoHashExternal {
            hash: refineid_sign::commands::ExternalHashValue::Sha384(*digest.as_bytes()),
        }
        .into_apdu()
        .expect("PSO:HASH encodes")
        .as_bytes()
        .to_vec();
        let cds_le = refineid_sign::commands::expected_length_le(super::ECDSA_P384_SIGNATURE_BYTES);
        let cds_wire = refineid_sign::commands::PsoComputeDigitalSignature
            .into_apdu(cds_le)
            .as_bytes()
            .to_vec();
        let sign_steps = vec![
            (
                select_abs_path_no_fci_wire(&[CUSTOM_AOD_EF]),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                read_binary_wire(0),
                Ok(apdu_response(&ef_aod, StatusWord::EndOfFile)),
            ),
            (
                select_aid_wire(CUSTOM_AID),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (probe_ref_wire(CUSTOM_PIN1_REF), probe_ok.clone()),
            (
                select_aid_wire(CUSTOM_AID),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                select_token_info_wire(),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                read_token_info_wire(),
                Ok(apdu_response(&token_info, StatusWord::Success)),
            ),
            (probe_ref_wire(CUSTOM_PIN1_REF), probe_ok),
            (mse_wire, Ok(apdu_response(&[], StatusWord::Success))),
            (hash_wire, Ok(apdu_response(&[], StatusWord::Success))),
            (cds_wire, Ok(apdu_response(&signature, StatusWord::Success))),
        ];
        let mut sign_card = ScriptedLoginCard::new(sign_steps, Some(Ok(StatusWord::Success)));
        let request =
            crate::sign::CardSignInput::parse(crate::sign::Mechanism::Ecdsa, digest.as_bytes())
                .expect("SHA-384 ECDSA digest parses");
        let signed = super::run_card_sign_with_profile(
            &mut sign_card,
            || Ok(LOGIN_READER_EVENTS),
            &pin_cache,
            &profile,
            request,
        )
        .expect("directory sign checks out bound PIN1 and uses EF.PrKDF key ref");
        assert_eq!(signed, signature);
        sign_card.assert_drained();
        assert_eq!(sign_card.credentials_sent, 1);
        assert!(
            pin_cache
                .lock()
                .expect("cache mutex is unpoisoned")
                .holds_pin1()
        );
    }

    #[test]
    fn directory_login_and_sign_fail_closed_with_zero_credentials_when_live_aod_drifts_or_omits_pad()
     {
        const CUSTOM_AID: &[u8] = &[0xD2, 0x33, 0x00, 0x00, 0x00, 0x45, 0x45, 0x32];
        const CUSTOM_AOD_EF: refineid_apdu::FileId = refineid_apdu::FileId::from_u16(0x5203);
        let original_aod = build_aod_record(0x11, 0x84, 4, 12, 12, Some(0x00));
        let profile = super::CardSessionProfile::Directory(parsed_directory_profile(
            CUSTOM_AID,
            CUSTOM_AOD_EF,
            0x01,
            0x11,
            &original_aod,
            0x84,
        ));

        let drifted_pad = build_aod_record(0x11, 0x84, 4, 12, 12, Some(0xFF));
        let omitted_pad = build_aod_record(0x11, 0x84, 4, 12, 12, None);
        let digest = refineid_digest::Sha384::of(b"drifted aod sign must send zero credentials");

        for bad_aod in [drifted_pad, omitted_pad] {
            let login_steps = vec![
                (
                    select_abs_path_no_fci_wire(&[CUSTOM_AOD_EF]),
                    Ok(apdu_response(&[], StatusWord::Success)),
                ),
                (
                    read_binary_wire(0),
                    Ok(apdu_response(&bad_aod, StatusWord::EndOfFile)),
                ),
            ];
            let mut login_card = ScriptedLoginCard::new(login_steps.clone(), None);
            let login_cache_arc = std::sync::Arc::new(std::sync::Mutex::new(held_login_cache()));
            let login_res = super::run_card_login_with_profile(
                &mut login_card,
                || Ok(LOGIN_READER_EVENTS),
                &login_cache_arc,
                random_pin(),
                &profile,
            );
            assert_eq!(login_res, Err(CKR_DEVICE_ERROR));
            login_card.assert_drained();
            assert_eq!(login_card.credentials_sent, 0);
            assert!(
                !login_cache_arc
                    .lock()
                    .expect("cache mutex is unpoisoned")
                    .holds_pin1()
            );

            let mut sign_card = ScriptedLoginCard::new(login_steps, None);
            let sign_cache = std::sync::Arc::new(std::sync::Mutex::new(held_login_cache()));
            let request =
                crate::sign::CardSignInput::parse(crate::sign::Mechanism::Ecdsa, digest.as_bytes())
                    .expect("SHA-384 ECDSA digest parses");
            let sign_res = super::run_card_sign_with_profile(
                &mut sign_card,
                || Ok(LOGIN_READER_EVENTS),
                &sign_cache,
                &profile,
                request,
            );
            assert_eq!(sign_res, Err(CKR_DEVICE_ERROR));
            sign_card.assert_drained();
            assert_eq!(sign_card.credentials_sent, 0);
            assert!(
                !sign_cache
                    .lock()
                    .expect("cache mutex is unpoisoned")
                    .holds_pin1()
            );
        }
    }

    #[test]
    fn estonian_auto_detected_login_falls_back_to_document_number_when_token_info_is_absent() {
        const DOC_NUMBER_TEXT: &str = "AA0000000";
        let scheme = refineid_auth::PinReferenceScheme::Estonian;
        let pristine = scheme.pin_retry_limit();
        let probe_for = |target: refineid_auth::PinReferenceScheme| {
            probe_ref_wire(target.reference(refineid_auth::PinSlot::Pin1))
        };
        let doc_path = refineid_apdu::iso7816::AbsolutePath::new(vec![
            refineid_pkcs15::DF_ESTONIAN_PERSONAL_DATA_FID,
            refineid_pkcs15::EF_ESTONIAN_DOCUMENT_NUMBER_FID,
        ])
        .expect("DF.DD / EF.5007 absolute path is valid");
        let select_doc_wire = refineid_apdu::iso7816::SelectFile {
            class: refineid_apdu::ApduClass::Plain,
            target: refineid_apdu::iso7816::SelectFileTarget::AbsolutePath(doc_path),
            response_mode: refineid_apdu::iso7816::SelectFileResponseMode::Fcp,
        }
        .into_apdu()
        .as_bytes()
        .to_vec();
        let probe_cap = u8::try_from(refineid_pkcs15::DOCUMENT_NUMBER_CHARS + 1)
            .expect("document-number probe cap fits u8");
        let read_doc_wire = refineid_apdu::iso7816::ReadBinary {
            class: refineid_apdu::ApduClass::Plain,
            offset: refineid_apdu::iso7816::ReadBinaryOffset::Direct(
                refineid_apdu::iso7816::DirectOffset15::try_new(0).expect("offset zero is valid"),
            ),
            le: probe_cap,
        }
        .into_apdu()
        .as_bytes()
        .to_vec();
        let probe_ok = Ok(apdu_response(
            &[],
            StatusWord::PinIncorrect {
                retries: retries(pristine),
            },
        ));
        let steps = vec![
            (
                select_pkcs15_wire(),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                probe_for(refineid_auth::PinReferenceScheme::Citizen),
                Ok(apdu_response(&[], StatusWord::ReferenceDataNotFound)),
            ),
            (
                probe_for(refineid_auth::PinReferenceScheme::Organizational),
                Ok(apdu_response(&[], StatusWord::ReferenceDataNotFound)),
            ),
            (probe_for(scheme), probe_ok.clone()),
            (
                select_pkcs15_wire(),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                select_token_info_wire(),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                read_token_info_wire(),
                Ok(apdu_response(&[], StatusWord::FileNotFound)),
            ),
            (select_doc_wire, Ok(apdu_response(&[], StatusWord::Success))),
            (
                read_doc_wire,
                Ok(apdu_response(
                    DOC_NUMBER_TEXT.as_bytes(),
                    StatusWord::Success,
                )),
            ),
            (
                select_pkcs15_wire(),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (probe_for(scheme), probe_ok),
        ];
        let mut card = ScriptedLoginCard::new(steps, Some(Ok(StatusWord::Success)));
        let pin_cache = std::sync::Arc::new(std::sync::Mutex::new(login_cache()));
        super::run_card_login_with_profile(
            &mut card,
            || Ok(LOGIN_READER_EVENTS),
            &pin_cache,
            random_pin(),
            &super::CardSessionProfile::Fineid,
        )
        .expect("auto-detected Estonian login falls back to document number when EF.TokenInfo is absent");
        card.assert_drained();
        let mut guard = pin_cache.lock().expect("cache mutex is unpoisoned");
        let expected_serial = refineid_pkcs15::TokenSerial::new(DOC_NUMBER_TEXT.to_owned());
        assert!(
            guard
                .checkout_pin1(
                    &expected_serial,
                    LOGIN_READER_EVENTS,
                    scheme,
                    PinStatus::Remaining(retries(pristine)),
                )
                .is_some(),
            "held PIN1 must bind to the fallback document number and Estonian scheme"
        );
    }

    #[test]
    fn estonian_login_does_not_fall_back_to_document_number_on_token_info_transport_error() {
        let scheme = refineid_auth::PinReferenceScheme::Estonian;
        let pristine = scheme.pin_retry_limit();
        let probe_for = |target: refineid_auth::PinReferenceScheme| {
            probe_ref_wire(target.reference(refineid_auth::PinSlot::Pin1))
        };
        let steps = vec![
            (
                select_pkcs15_wire(),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                probe_for(refineid_auth::PinReferenceScheme::Citizen),
                Ok(apdu_response(&[], StatusWord::ReferenceDataNotFound)),
            ),
            (
                probe_for(refineid_auth::PinReferenceScheme::Organizational),
                Ok(apdu_response(&[], StatusWord::ReferenceDataNotFound)),
            ),
            (
                probe_for(scheme),
                Ok(apdu_response(
                    &[],
                    StatusWord::PinIncorrect {
                        retries: retries(pristine),
                    },
                )),
            ),
            (
                select_pkcs15_wire(),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                select_token_info_wire(),
                Err("token info transport fault".to_owned()),
            ),
        ];
        let mut card = ScriptedLoginCard::new(steps, None);
        let pin_cache = std::sync::Arc::new(std::sync::Mutex::new(held_login_cache()));
        let res = super::run_card_login_with_profile(
            &mut card,
            || Ok(LOGIN_READER_EVENTS),
            &pin_cache,
            random_pin(),
            &super::CardSessionProfile::Fineid,
        );
        assert_eq!(res, Err(CKR_DEVICE_ERROR));
        card.assert_drained();
        assert!(
            !pin_cache
                .lock()
                .expect("cache mutex is unpoisoned")
                .holds_pin1()
        );
    }

    #[cfg(feature = "pin-change")]
    #[test]
    fn directory_change_pin1_honors_live_aod_parameters_and_fails_closed_on_drift() {
        const CUSTOM_AID: &[u8] = &[0xD2, 0x33, 0x00, 0x00, 0x00, 0x45, 0x45, 0x32];
        const CUSTOM_AOD_EF: refineid_apdu::FileId = refineid_apdu::FileId::from_u16(0x5203);
        const CUSTOM_PIN1_REF: u8 = 0x84;
        const CUSTOM_STORED: u8 = 8;
        const CUSTOM_PAD: u8 = 0xFF;

        let ef_aod = build_aod_record(0x11, CUSTOM_PIN1_REF, 5, CUSTOM_STORED, 8, Some(CUSTOM_PAD));
        let profile = super::CardSessionProfile::Directory(parsed_directory_profile(
            CUSTOM_AID,
            CUSTOM_AOD_EF,
            0x01,
            0x11,
            &ef_aod,
            CUSTOM_PIN1_REF,
        ));
        let pristine = refineid_auth::PinReferenceScheme::Estonian.pin_retry_limit();
        let steps = vec![
            (
                select_abs_path_no_fci_wire(&[CUSTOM_AOD_EF]),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                read_binary_wire(0),
                Ok(apdu_response(&ef_aod, StatusWord::EndOfFile)),
            ),
            (
                select_aid_wire(CUSTOM_AID),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                probe_ref_wire(CUSTOM_PIN1_REF),
                Ok(apdu_response(
                    &[],
                    StatusWord::PinIncorrect {
                        retries: retries(pristine),
                    },
                )),
            ),
        ];
        let mut card = ScriptedLoginCard::new(steps, Some(Ok(StatusWord::Success)));
        let current = crate::pin::PinBytes::try_from(*b"54321").expect("current PIN1");
        let next = crate::pin::PinBytes::try_from(*b"67890").expect("new PIN1");
        super::run_card_change_pin1_with_profile(&mut card, current, next, &profile)
            .expect("directory PIN1 change succeeds");
        card.assert_drained();
        let wire = card
            .last_credential_wire
            .as_ref()
            .expect("CHANGE REFERENCE DATA wire recorded");
        assert_eq!(wire[1], refineid_auth::manage::CHANGE_REFERENCE_DATA_INS);
        assert_eq!(wire[3], CUSTOM_PIN1_REF);
        assert_eq!(wire[4], CUSTOM_STORED * 2);
        assert_eq!(
            &wire[5..],
            &[
                b'5', b'4', b'3', b'2', b'1', CUSTOM_PAD, CUSTOM_PAD, CUSTOM_PAD, b'6', b'7', b'8',
                b'9', b'0', CUSTOM_PAD, CUSTOM_PAD, CUSTOM_PAD,
            ]
        );
    }
}
