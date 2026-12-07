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
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Mandatory Noise construction and transcript-bound hashes.

use std::collections::BTreeMap;

use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce, Tag, aead::AeadInPlace};
use curve25519_dalek::{montgomery::MontgomeryPoint, traits::Identity};
use sha2::{Digest, Sha256, Sha512};
use snow::{
    Builder, HandshakeState, TransportState,
    params::{CipherChoice, DHChoice, HashChoice, NoiseParams},
    resolvers::CryptoResolver,
    types::{Cipher, Dh, Hash, Random},
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Byte length of a ChaCha20-Poly1305 cipher key (RFC 8439 §2.4).
const CHACHA20_KEY_SIZE: usize = 32;
/// Byte length of a ChaCha20-Poly1305 nonce (RFC 8439 §2.4).
const CHACHA20_NONCE_SIZE: usize = 12;
/// Leading zero bytes in a Noise ChaChaPoly nonce (Noise rev 34 §12.3).
const NOISE_NONCE_ZERO_PREFIX_LEN: usize = 4;
/// SHA-512 block length in bytes (FIPS 180-4 §6.4).
const SHA512_BLOCK_LEN: usize = 128;
/// SHA-512 digest length in bytes (FIPS 180-4 §6.4).
const SHA512_HASH_LEN: usize = 64;

use super::{
    BinaryFrame, CPACE_KC2_SUITE, Envelope, FrameError, GRANTS_HASH_SIZE, GrantsHash,
    MANDATORY_PAIRING_SUITE, MANDATORY_SESSION_SUITE, MAX_FRAME_PLAINTEXT, MAX_FRAME_SIZE,
    MessageType, NOISE_TAG_SIZE, PAIR_ID_SIZE, PairId, PairingSecret, ProfileName, SESSION_ID_SIZE,
    SequenceGuard, SessionId, WIRE_VERSION, WireError, WireValue, X25519_KEY_SIZE,
    encode_deterministic_cbor,
    noise::{KkHandshakeState, NoiseTransport},
};

/// Local endpoint role in the fixed RAPP Noise patterns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeRole {
    /// Noise initiator. RAPP fixes this as the requester.
    Initiator,
    /// Noise responder. RAPP fixes this as the authorization proxy.
    Responder,
}

/// Fresh pair-specific X25519 key material.
#[derive(ZeroizeOnDrop)]
pub struct PairKeyMaterial {
    private_key: [u8; X25519_KEY_SIZE],
    public_key: [u8; X25519_KEY_SIZE],
}

impl PairKeyMaterial {
    /// Reconstruct bytes obtained from a device-only platform key store.
    #[must_use]
    pub const fn reconstruct(
        private_key: [u8; X25519_KEY_SIZE],
        public_key: [u8; X25519_KEY_SIZE],
    ) -> Self {
        Self {
            private_key,
            public_key,
        }
    }

    /// Pair-specific public key.
    #[must_use]
    pub const fn public_key(&self) -> &[u8; X25519_KEY_SIZE] {
        &self.public_key
    }

    /// Give a platform key-store adapter a scoped view of private bytes.
    ///
    /// The adapter must store them device-only, excluded from backup and
    /// synchronization, and must not retain the borrowed slice.
    pub fn with_private_key<R>(&self, use_key: impl FnOnce(&[u8; X25519_KEY_SIZE]) -> R) -> R {
        use_key(&self.private_key)
    }
}

impl core::fmt::Debug for PairKeyMaterial {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("PairKeyMaterial")
            .field("private_key", &"[redacted]")
            .field("public_key", &self.public_key)
            .finish()
    }
}

/// Pairing-handshake transcript parameters known before Noise starts.
pub struct PairingHandshakeParameters<'a> {
    /// Fixed local Noise role.
    pub role: HandshakeRole,
    /// Fresh pair-specific local static key.
    pub local_keys: &'a PairKeyMaterial,
    /// Pairing pre-shared key from CPace, mixed as `psk3`.
    pub pairing_secret: &'a PairingSecret,
    /// Hash of the canonical pairing offer.
    pub offer_hash: [u8; 32],
    /// Selected registered transport profile.
    pub transport_profile: &'a str,
}

/// Session-handshake transcript parameters known before Noise starts.
pub struct SessionHandshakeParameters<'a> {
    /// Fixed local Noise role.
    pub role: HandshakeRole,
    /// Stored pair-specific local key.
    pub local_keys: &'a PairKeyMaterial,
    /// Stored public key of the paired peer.
    pub remote_public_key: &'a [u8; X25519_KEY_SIZE],
    /// Pair identifier derived during pairing.
    pub pair_id: PairId,
    /// Hash of the mutually confirmed grant set.
    pub grants_hash: GrantsHash,
    /// Selected registered transport profile.
    pub transport_profile: &'a str,
}

impl core::fmt::Debug for PairingHandshakeParameters<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PairingHandshakeParameters")
            .field("role", &self.role)
            .field("transport_profile", &self.transport_profile)
            .finish_non_exhaustive()
    }
}

impl core::fmt::Debug for SessionHandshakeParameters<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SessionHandshakeParameters")
            .field("role", &self.role)
            .field("pair_id", &self.pair_id)
            .field("transport_profile", &self.transport_profile)
            .finish_non_exhaustive()
    }
}

enum HandshakeChannelState {
    Snow(Box<HandshakeState>),
    Kk(Box<KkHandshakeState>),
}

/// Noise handshake plus the values derived on completion.
pub struct HandshakeChannel {
    state: HandshakeChannelState,
    derive_pair: bool,
}

impl core::fmt::Debug for HandshakeChannel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HandshakeChannel")
            .field("derive_pair", &self.derive_pair)
            .finish_non_exhaustive()
    }
}

/// Result of a completed Noise handshake.
pub struct HandshakeCompletion {
    /// Encrypted transport channel with fresh directional sequences.
    pub secure_channel: SecureChannel,
    /// Identifier derived from this fresh authenticated handshake.
    pub session_id: SessionId,
    /// Pairing-only identifier derived from the transcript.
    pub pair_id: Option<PairId>,
    /// Authenticated remote pair-specific static key.
    pub remote_static_key: [u8; X25519_KEY_SIZE],
}

impl core::fmt::Debug for HandshakeCompletion {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HandshakeCompletion")
            .field("session_id", &self.session_id)
            .field("pair_id", &self.pair_id)
            .finish_non_exhaustive()
    }
}

enum TransportMode {
    Snow(Box<TransportState>),
    Native(NoiseTransport),
}

/// Mutually authenticated encrypted RAPP transport channel.
pub struct SecureChannel {
    transport: TransportMode,
    sequence: SequenceGuard,
}

impl core::fmt::Debug for SecureChannel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecureChannel")
            .field("sequence", &self.sequence)
            .finish_non_exhaustive()
    }
}

/// Cryptographic construction failure before or during authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// Mandatory suite could not be configured.
    Configuration,
    /// Resolver returned unexpected key material.
    InvalidKeyLength,
    /// Noise handshake processing failed.
    NoiseHandshake,
    /// A handshake message carried forbidden payload data.
    NonEmptyHandshakePayload,
    /// Transport conversion was requested too early.
    HandshakeIncomplete,
    /// Completed handshake did not expose the authenticated remote static key.
    MissingRemoteStatic,
    /// Frame crossed a named resource limit.
    Frame(FrameError),
    /// Transcript or outgoing envelope was not valid RAPP CBOR.
    Wire(WireError),
}

impl From<WireError> for CryptoError {
    fn from(error: WireError) -> Self {
        Self::Wire(error)
    }
}

/// Failure while opening a post-handshake frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    /// Not attributable to the peer: close only this session.
    SessionIntegrityFailure,
    /// Successfully decrypted nonconforming traffic: revoke the pairing.
    AuthenticatedProtocolViolation(WireError),
}

/// Noise crypto resolver backed solely by the workspace primitives for the
/// mandatory RAPP suite (`25519`, `ChaChaPoly`, `SHA512`, OS RNG).
struct RappCryptoResolver;

impl CryptoResolver for RappCryptoResolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        Some(Box::new(OsRandom))
    }

    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        match *choice {
            DHChoice::Curve25519 => Some(Box::<Dh25519>::default()),
            _ => None,
        }
    }

    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        match *choice {
            HashChoice::SHA512 => Some(Box::<HashSha512>::default()),
            _ => None,
        }
    }

    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        match *choice {
            CipherChoice::ChaChaPoly => Some(Box::<CipherChaChaPoly>::default()),
            _ => None,
        }
    }
}

struct OsRandom;

impl Random for OsRandom {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), snow::Error> {
        getrandom::fill(dest).map_err(|_| snow::Error::Rng)
    }
}

#[derive(Default, ZeroizeOnDrop)]
struct Dh25519 {
    privkey: [u8; X25519_KEY_SIZE],
    pubkey: [u8; X25519_KEY_SIZE],
}

impl Dh25519 {
    fn derive_pubkey(&mut self) {
        self.pubkey = MontgomeryPoint::mul_base_clamped(self.privkey).to_bytes();
    }
}

impl Dh for Dh25519 {
    fn name(&self) -> &'static str {
        "25519"
    }

    fn pub_len(&self) -> usize {
        X25519_KEY_SIZE
    }

    fn priv_len(&self) -> usize {
        X25519_KEY_SIZE
    }

    fn set(&mut self, privkey: &[u8]) {
        assert_eq!(
            privkey.len(),
            X25519_KEY_SIZE,
            "X25519 private key must match X25519_KEY_SIZE"
        );
        self.privkey.copy_from_slice(privkey);
        self.derive_pubkey();
    }

    fn generate(&mut self, rng: &mut dyn Random) -> Result<(), snow::Error> {
        let mut bytes = Zeroizing::new([0_u8; X25519_KEY_SIZE]);
        rng.try_fill_bytes(bytes.as_mut())?;
        self.privkey.copy_from_slice(bytes.as_ref());
        self.derive_pubkey();
        Ok(())
    }

    fn pubkey(&self) -> &[u8] {
        &self.pubkey
    }

    fn privkey(&self) -> &[u8] {
        &self.privkey
    }

    fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), snow::Error> {
        let peer_bytes: [u8; X25519_KEY_SIZE] = pubkey
            .get(..X25519_KEY_SIZE)
            .and_then(|slice| slice.try_into().ok())
            .ok_or(snow::Error::Dh)?;
        let Some(dest) = out.get_mut(..X25519_KEY_SIZE) else {
            return Err(snow::Error::Dh);
        };
        let shared = Zeroizing::new(MontgomeryPoint(peer_bytes).mul_clamped(self.privkey));
        if *shared == MontgomeryPoint::identity() {
            return Err(snow::Error::Dh);
        }
        dest.copy_from_slice(shared.as_bytes());
        Ok(())
    }
}

#[derive(Default, ZeroizeOnDrop)]
struct CipherChaChaPoly {
    key: [u8; CHACHA20_KEY_SIZE],
}

impl Cipher for CipherChaChaPoly {
    fn name(&self) -> &'static str {
        "ChaChaPoly"
    }

    fn set(&mut self, key: &[u8; CHACHA20_KEY_SIZE]) {
        self.key.copy_from_slice(key);
    }

    fn encrypt(&self, nonce: u64, authtext: &[u8], plaintext: &[u8], out: &mut [u8]) -> usize {
        let mut nonce_bytes = [0_u8; CHACHA20_NONCE_SIZE];
        nonce_bytes[NOISE_NONCE_ZERO_PREFIX_LEN..].copy_from_slice(&nonce.to_le_bytes());

        let total_len = plaintext
            .len()
            .checked_add(NOISE_TAG_SIZE)
            .expect("Noise plaintext length plus tag cannot overflow");
        let (ciphertext_out, tag_out) = out[..total_len].split_at_mut(plaintext.len());
        ciphertext_out.copy_from_slice(plaintext);
        let tag = ChaCha20Poly1305::new((&self.key).into())
            .encrypt_in_place_detached(Nonce::from_slice(&nonce_bytes), authtext, ciphertext_out)
            .expect("ChaCha20-Poly1305 encryption cannot fail within Noise frame limits");
        tag_out.copy_from_slice(tag.as_slice());

        total_len
    }

    fn decrypt(
        &self,
        nonce: u64,
        authtext: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, snow::Error> {
        let Some(message_len) = ciphertext.len().checked_sub(NOISE_TAG_SIZE) else {
            return Err(snow::Error::Decrypt);
        };
        let Some(out_plain) = out.get_mut(..message_len) else {
            return Err(snow::Error::Decrypt);
        };

        let mut nonce_bytes = [0_u8; CHACHA20_NONCE_SIZE];
        nonce_bytes[NOISE_NONCE_ZERO_PREFIX_LEN..].copy_from_slice(&nonce.to_le_bytes());

        out_plain.copy_from_slice(&ciphertext[..message_len]);
        if ChaCha20Poly1305::new((&self.key).into())
            .decrypt_in_place_detached(
                Nonce::from_slice(&nonce_bytes),
                authtext,
                out_plain,
                Tag::from_slice(&ciphertext[message_len..]),
            )
            .is_err()
        {
            out_plain.zeroize();
            return Err(snow::Error::Decrypt);
        }

        Ok(message_len)
    }
}

#[derive(Default, ZeroizeOnDrop)]
struct HashSha512 {
    hasher: Sha512,
}

impl Hash for HashSha512 {
    fn name(&self) -> &'static str {
        "SHA512"
    }

    fn block_len(&self) -> usize {
        SHA512_BLOCK_LEN
    }

    fn hash_len(&self) -> usize {
        SHA512_HASH_LEN
    }

    fn reset(&mut self) {
        self.hasher = Sha512::new();
    }

    fn input(&mut self, data: &[u8]) {
        self.hasher.update(data);
    }

    fn result(&mut self, out: &mut [u8]) {
        let mut digest = self.hasher.finalize_reset();
        out[..SHA512_HASH_LEN].copy_from_slice(&digest);
        digest.as_mut_slice().zeroize();
    }
}

fn noise_builder<'a>(params: NoiseParams) -> Builder<'a> {
    Builder::with_resolver(params, Box::new(RappCryptoResolver))
}

/// Construct a `snow` builder wired to the workspace's RAPP crypto resolver.
///
/// Exposed only under the test-only `test-vectors` feature so integration tests
/// can cross-check fixed Noise transcripts against `snow`.
#[cfg(feature = "test-vectors")]
#[must_use]
pub fn snow_builder_for_testing<'a>(params: NoiseParams) -> Builder<'a> {
    noise_builder(params)
}

/// Generate a fresh pair-specific X25519 key pair using the Noise resolver.
///
/// # Errors
/// [`CryptoError`] when the mandatory suite or resolver key generation fails.
pub fn generate_pair_key_material() -> Result<PairKeyMaterial, CryptoError> {
    let params: NoiseParams = MANDATORY_PAIRING_SUITE
        .parse()
        .map_err(|_| CryptoError::Configuration)?;
    let keypair = noise_builder(params)
        .generate_keypair()
        .map_err(|_| CryptoError::Configuration)?;
    let private_vec = Zeroizing::new(keypair.private);
    let private_key: [u8; X25519_KEY_SIZE] = private_vec
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength)?;
    let public_key: [u8; X25519_KEY_SIZE] = keypair
        .public
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength)?;
    Ok(PairKeyMaterial::reconstruct(private_key, public_key))
}

impl HandshakeChannel {
    /// Begin the mandatory `XXpsk3` pairing handshake.
    ///
    /// # Errors
    /// [`CryptoError`] when the suite, keys, or prologue cannot be
    /// configured.
    pub fn pairing(parameters: &PairingHandshakeParameters<'_>) -> Result<Self, CryptoError> {
        let prologue = pairing_prologue(parameters.offer_hash, parameters.transport_profile)?;
        let params: NoiseParams = MANDATORY_PAIRING_SUITE
            .parse()
            .map_err(|_| CryptoError::Configuration)?;
        let builder = noise_builder(params)
            .local_private_key(&parameters.local_keys.private_key)
            .map_err(|_| CryptoError::Configuration)?
            .psk(3, parameters.pairing_secret.expose())
            .map_err(|_| CryptoError::Configuration)?
            .prologue(&prologue)
            .map_err(|_| CryptoError::Configuration)?;
        Ok(Self {
            state: HandshakeChannelState::Snow(Box::new(build(builder, parameters.role)?)),
            derive_pair: true,
        })
    }

    /// Begin the mandatory pair-specific `Noise_KK` session handshake.
    ///
    /// # Errors
    /// [`CryptoError`] when the suite, keys, or prologue cannot be
    /// configured.
    pub fn session(parameters: &SessionHandshakeParameters<'_>) -> Result<Self, CryptoError> {
        let prologue = session_prologue(
            parameters.pair_id,
            parameters.grants_hash,
            parameters.transport_profile,
        )?;
        let state = KkHandshakeState::new(
            parameters.role,
            &parameters.local_keys.private_key,
            parameters.remote_public_key,
            &prologue,
        )?;
        Ok(Self {
            state: HandshakeChannelState::Kk(Box::new(state)),
            derive_pair: false,
        })
    }

    /// Produce one Noise handshake frame with the required empty payload.
    ///
    /// # Errors
    /// [`CryptoError`] when Noise refuses the message or the frame crosses a
    /// resource limit.
    pub fn write_message(&mut self) -> Result<BinaryFrame, CryptoError> {
        let mut output = vec![0_u8; MAX_FRAME_SIZE];
        let length = match &mut self.state {
            HandshakeChannelState::Snow(state) => state
                .write_message(&[], &mut output)
                .map_err(|_| CryptoError::NoiseHandshake)?,
            HandshakeChannelState::Kk(state) => state
                .write_message(&[], &mut output)
                .map_err(|_| CryptoError::NoiseHandshake)?,
        };
        output.truncate(length);
        BinaryFrame::reconstruct(output).map_err(CryptoError::Frame)
    }

    /// Consume one Noise handshake frame and require an empty payload.
    ///
    /// # Errors
    /// [`CryptoError`] on a failed handshake message or a non-empty payload.
    pub fn read_message(&mut self, frame: &BinaryFrame) -> Result<(), CryptoError> {
        let mut payload = vec![0_u8; MAX_FRAME_SIZE];
        let length = match &mut self.state {
            HandshakeChannelState::Snow(state) => state
                .read_message(frame.as_bytes(), &mut payload)
                .map_err(|_| CryptoError::NoiseHandshake)?,
            HandshakeChannelState::Kk(state) => state
                .read_message(frame.as_bytes(), &mut payload)
                .map_err(|_| CryptoError::NoiseHandshake)?,
        };
        if length != 0 {
            return Err(CryptoError::NonEmptyHandshakePayload);
        }
        Ok(())
    }

    /// Whether the role-specific handshake pattern has completed.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        match &self.state {
            HandshakeChannelState::Snow(state) => state.is_handshake_finished(),
            HandshakeChannelState::Kk(state) => state.is_finished(),
        }
    }

    /// Derive identifiers and enter Noise transport mode.
    ///
    /// # Errors
    /// [`CryptoError`] when the handshake is incomplete or exposes no
    /// authenticated remote static key.
    pub fn complete(self) -> Result<HandshakeCompletion, CryptoError> {
        if !self.is_complete() {
            return Err(CryptoError::HandshakeIncomplete);
        }
        match self.state {
            HandshakeChannelState::Snow(state) => {
                let session_id = derive_session_id(state.get_handshake_hash());
                let pair_id = self
                    .derive_pair
                    .then(|| derive_pair_id(state.get_handshake_hash()));
                let remote_static: [u8; X25519_KEY_SIZE] = state
                    .get_remote_static()
                    .ok_or(CryptoError::MissingRemoteStatic)?
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKeyLength)?;
                let noise = state
                    .into_transport_mode()
                    .map_err(|_| CryptoError::NoiseHandshake)?;
                Ok(HandshakeCompletion {
                    secure_channel: SecureChannel {
                        transport: TransportMode::Snow(Box::new(noise)),
                        sequence: SequenceGuard::new(session_id),
                    },
                    session_id,
                    pair_id,
                    remote_static_key: remote_static,
                })
            }
            HandshakeChannelState::Kk(state) => {
                let handshake_hash = state.handshake_hash();
                let session_id = derive_session_id(&handshake_hash);
                let remote_static = state.remote_static();
                let transport = state.into_transport()?;
                Ok(HandshakeCompletion {
                    secure_channel: SecureChannel {
                        transport: TransportMode::Native(transport),
                        sequence: SequenceGuard::new(session_id),
                    },
                    session_id,
                    pair_id: None,
                    remote_static_key: remote_static,
                })
            }
        }
    }
}

impl SecureChannel {
    /// Encrypt one validated envelope. The send sequence advances only once
    /// the envelope has encoded within one frame and encrypted, so a refused
    /// body or a failed encryption leaves the sequence equal to the Noise
    /// nonce (section 7.2 item 3).
    ///
    /// # Errors
    /// [`CryptoError`] on an invalid body, a body that does not fit one
    /// frame, sequence exhaustion, or an encryption failure.
    pub fn seal(
        &mut self,
        message_type: MessageType,
        body: BTreeMap<String, WireValue>,
    ) -> Result<BinaryFrame, CryptoError> {
        let transport = &mut self.transport;
        let output = self.sequence.seal_next(message_type, body, |plaintext| {
            let mut output = vec![0_u8; plaintext.len() + NOISE_TAG_SIZE];
            let length = match transport {
                TransportMode::Snow(s) => s
                    .write_message(plaintext, &mut output)
                    .map_err(|_| CryptoError::NoiseHandshake)?,
                TransportMode::Native(n) => n
                    .write_message(plaintext, &mut output)
                    .map_err(|_| CryptoError::NoiseHandshake)?,
            };
            output.truncate(length);
            Ok::<_, CryptoError>(output)
        })?;
        BinaryFrame::reconstruct(output).map_err(CryptoError::Frame)
    }

    /// Authenticate, decrypt, parse, and sequence-check one frame.
    ///
    /// # Errors
    /// [`OpenError`] separating unattributable decryption failures from
    /// authenticated protocol violations.
    pub fn open(&mut self, frame: &BinaryFrame) -> Result<Envelope, OpenError> {
        let maximum_plaintext = frame.as_bytes().len().saturating_sub(NOISE_TAG_SIZE);
        let mut plaintext = vec![0_u8; maximum_plaintext.min(MAX_FRAME_PLAINTEXT)];
        let length = match &mut self.transport {
            TransportMode::Snow(s) => s
                .read_message(frame.as_bytes(), &mut plaintext)
                .map_err(|_| OpenError::SessionIntegrityFailure)?,
            TransportMode::Native(n) => n
                .read_message(frame.as_bytes(), &mut plaintext)
                .map_err(|_| OpenError::SessionIntegrityFailure)?,
        };
        plaintext.truncate(length);
        let envelope =
            Envelope::decode(&plaintext).map_err(OpenError::AuthenticatedProtocolViolation)?;
        self.sequence
            .accept_incoming(&envelope)
            .map_err(OpenError::AuthenticatedProtocolViolation)?;
        Ok(envelope)
    }
}

fn build(builder: Builder<'_>, role: HandshakeRole) -> Result<HandshakeState, CryptoError> {
    match role {
        HandshakeRole::Initiator => builder.build_initiator(),
        HandshakeRole::Responder => builder.build_responder(),
    }
    .map_err(|_| CryptoError::Configuration)
}

/// Derive a session identifier from a completed Noise transcript.
#[must_use]
pub fn derive_session_id(handshake_hash: &[u8]) -> SessionId {
    let mut bytes = [0_u8; SESSION_ID_SIZE];
    let digest = Sha512::new()
        .chain_update(b"rapp-session-id")
        .chain_update(handshake_hash)
        .finalize();
    bytes.copy_from_slice(&digest[..SESSION_ID_SIZE]);
    SessionId::from_array(bytes)
}

/// Derive a permanent pair identifier from a completed pairing transcript.
#[must_use]
pub fn derive_pair_id(handshake_hash: &[u8]) -> PairId {
    let mut bytes = [0_u8; PAIR_ID_SIZE];
    let digest = Sha512::new()
        .chain_update(b"rapp-pair-id")
        .chain_update(handshake_hash)
        .finalize();
    bytes.copy_from_slice(&digest[..PAIR_ID_SIZE]);
    PairId::from_array(bytes)
}

/// Hash the lexicographically sorted granted-profile registry names.
///
/// # Errors
/// [`CryptoError::Wire`] when deterministic encoding fails.
pub fn compute_grants_hash(profiles: &[ProfileName]) -> Result<GrantsHash, CryptoError> {
    let mut names = profiles
        .iter()
        .map(|profile| profile.as_str())
        .collect::<Vec<_>>();
    names.sort_unstable_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
    names.dedup();
    let value = WireValue::Array(
        names
            .into_iter()
            .map(|name| WireValue::Text(name.to_owned()))
            .collect(),
    );
    let encoded = encode_deterministic_cbor(&value).map_err(CryptoError::Wire)?;
    let digest = Sha256::digest(encoded);
    let mut bytes = [0_u8; GRANTS_HASH_SIZE];
    bytes.copy_from_slice(&digest);
    Ok(GrantsHash::from_array(bytes))
}

fn pairing_prologue(offer_hash: [u8; 32], transport_profile: &str) -> Result<Vec<u8>, CryptoError> {
    encode_deterministic_cbor(&WireValue::Array(vec![
        WireValue::Text("rapp-pairing".to_owned()),
        version_value(),
        WireValue::Text(CPACE_KC2_SUITE.to_owned()),
        WireValue::Bytes(offer_hash.to_vec()),
        WireValue::Text(transport_profile.to_owned()),
    ]))
    .map_err(CryptoError::Wire)
}

fn session_prologue(
    pair_id: PairId,
    grants_hash: GrantsHash,
    transport_profile: &str,
) -> Result<Vec<u8>, CryptoError> {
    encode_deterministic_cbor(&WireValue::Array(vec![
        WireValue::Text("rapp-session".to_owned()),
        version_value(),
        WireValue::Text(MANDATORY_SESSION_SUITE.to_owned()),
        WireValue::Bytes(pair_id.as_bytes().to_vec()),
        WireValue::Bytes(grants_hash.as_bytes().to_vec()),
        WireValue::Text(transport_profile.to_owned()),
    ]))
    .map_err(CryptoError::Wire)
}

fn version_value() -> WireValue {
    WireValue::Array(vec![
        WireValue::Unsigned(u64::from(WIRE_VERSION.0)),
        WireValue::Unsigned(u64::from(WIRE_VERSION.1)),
        WireValue::Unsigned(u64::from(WIRE_VERSION.2)),
    ])
}

#[cfg(test)]
mod tests {
    use snow::{
        params::{CipherChoice, DHChoice, HashChoice},
        resolvers::CryptoResolver,
        types::Cipher,
    };

    use super::{
        CHACHA20_KEY_SIZE, CipherChaChaPoly, Dh25519, NOISE_TAG_SIZE, RappCryptoResolver,
        SHA512_HASH_LEN, X25519_KEY_SIZE,
    };

    /// RAPP v26.11.8 section 4.3 item 1: the pairing prologue on BLE is 145 bytes.
    #[test]
    fn pairing_prologue_matches_the_specified_length() {
        const BLE_PAIRING_PROLOGUE_LENGTH: usize = 145;
        let prologue = super::pairing_prologue([0xaa; 32], "fi.refineid.rapp.ble")
            .expect("pairing prologue encodes");
        assert_eq!(prologue.len(), BLE_PAIRING_PROLOGUE_LENGTH);
    }

    #[test]
    fn resolver_admits_only_mandatory_rapp_primitives() {
        let resolver = RappCryptoResolver;
        assert!(resolver.resolve_rng().is_some());
        assert!(resolver.resolve_dh(&DHChoice::Curve25519).is_some());
        assert!(resolver.resolve_dh(&DHChoice::Curve448).is_none());
        assert!(resolver.resolve_cipher(&CipherChoice::ChaChaPoly).is_some());
        assert!(resolver.resolve_cipher(&CipherChoice::AESGCM).is_none());
        assert!(resolver.resolve_hash(&HashChoice::SHA512).is_some());
        assert!(resolver.resolve_hash(&HashChoice::SHA256).is_none());
        assert!(resolver.resolve_hash(&HashChoice::Blake2s).is_none());
        assert!(resolver.resolve_hash(&HashChoice::Blake2b).is_none());
    }

    #[test]
    fn resolver_dh_rejects_low_order_and_short_buffers() {
        let mut dh = Dh25519::default();
        snow::types::Dh::set(&mut dh, &[0x11_u8; X25519_KEY_SIZE]);

        let mut out = [0_u8; X25519_KEY_SIZE];
        let low_order = [0_u8; X25519_KEY_SIZE];
        assert!(snow::types::Dh::dh(&dh, &low_order, &mut out).is_err());

        let short_pub = [0x22_u8; X25519_KEY_SIZE - 1];
        assert!(snow::types::Dh::dh(&dh, &short_pub, &mut out).is_err());

        let mut short_out = [0_u8; X25519_KEY_SIZE - 1];
        let valid_pub = crate::noise::x25519_public_key(&[0x22_u8; X25519_KEY_SIZE]);
        assert!(snow::types::Dh::dh(&dh, &valid_pub, &mut short_out).is_err());
    }

    #[test]
    fn resolver_cipher_rejects_tampered_and_short_ciphertext_and_wipes_output() {
        let mut cipher = CipherChaChaPoly::default();
        cipher.set(&[0x33_u8; CHACHA20_KEY_SIZE]);

        let plaintext = b"rapp-resolver-check";
        let mut sealed = vec![0_u8; plaintext.len() + NOISE_TAG_SIZE];
        // codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test nonce counter.
        let sealed_len = cipher.encrypt(0, b"aad", plaintext, &mut sealed);
        assert_eq!(sealed_len, plaintext.len() + NOISE_TAG_SIZE);

        let mut opened = vec![0_u8; plaintext.len()];
        let opened_len = cipher
            // codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test nonce counter.
            .decrypt(0, b"aad", &sealed, &mut opened)
            .expect("valid ciphertext opens");
        assert_eq!(&opened[..opened_len], plaintext);

        let mut tampered = sealed.clone();
        tampered[0] ^= 0x01;
        opened.fill(0xff);
        // codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test nonce counter.
        assert!(cipher.decrypt(0, b"aad", &tampered, &mut opened).is_err());
        assert!(
            opened.iter().all(|&byte| byte == 0),
            "failed decryption wipes destination slice"
        );

        let short_ct = [0_u8; NOISE_TAG_SIZE - 1];
        // codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test nonce counter.
        assert!(cipher.decrypt(0, b"aad", &short_ct, &mut opened).is_err());

        let mut short_out = vec![0_u8; plaintext.len() - 1];
        // codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test nonce counter.
        assert!(cipher.decrypt(0, b"aad", &sealed, &mut short_out).is_err());
    }

    #[test]
    fn resolver_dh_matches_rfc7748_kat_with_snow_sized_buffers() {
        // RFC 7748 section 6.1 X25519 test vector.
        let alice_private =
            hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .expect("valid hex");
        let alice_expected_public =
            hex::decode("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
                .expect("valid hex");
        let bob_public =
            hex::decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
                .expect("valid hex");
        let expected_shared =
            hex::decode("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
                .expect("valid hex");

        let mut dh = Dh25519::default();
        snow::types::Dh::set(&mut dh, &alice_private);
        assert_eq!(
            snow::types::Dh::pubkey(&dh),
            alice_expected_public.as_slice()
        );

        // snow allocates MAXDHLEN = 56 byte scratch buffers for peer keys and output.
        const SNOW_MAX_DH_LEN: usize = 56;
        const SENTINEL: u8 = 0xa5;
        let mut padded_peer = [0xee_u8; SNOW_MAX_DH_LEN];
        padded_peer[..X25519_KEY_SIZE].copy_from_slice(&bob_public);
        let mut out = [SENTINEL; SNOW_MAX_DH_LEN];

        snow::types::Dh::dh(&dh, &padded_peer, &mut out).expect("RFC 7748 DH succeeds");
        assert_eq!(&out[..X25519_KEY_SIZE], expected_shared.as_slice());
        assert!(
            out[X25519_KEY_SIZE..].iter().all(|&byte| byte == SENTINEL),
            "trailing bytes beyond X25519_KEY_SIZE must stay untouched"
        );

        // RFC 7748 section 5: the most significant bit of u-coordinate byte 31 is masked.
        padded_peer[X25519_KEY_SIZE - 1] |= 0x80;
        let mut masked_out = [0_u8; X25519_KEY_SIZE];
        snow::types::Dh::dh(&dh, &padded_peer, &mut masked_out)
            .expect("masked high-bit DH succeeds");
        assert_eq!(masked_out.as_slice(), expected_shared.as_slice());
    }

    #[test]
    fn resolver_dh_generate_preserves_existing_key_on_rng_failure() {
        struct FailingRng;
        impl snow::types::Random for FailingRng {
            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), snow::Error> {
                if let Some(first) = dest.first_mut() {
                    *first = 0xff;
                }
                Err(snow::Error::Rng)
            }
        }

        let initial_private = [0x11_u8; X25519_KEY_SIZE];
        let mut dh = Dh25519::default();
        snow::types::Dh::set(&mut dh, &initial_private);
        let initial_public = snow::types::Dh::pubkey(&dh).to_vec();

        assert!(snow::types::Dh::generate(&mut dh, &mut FailingRng).is_err());
        assert_eq!(snow::types::Dh::privkey(&dh), initial_private.as_slice());
        assert_eq!(snow::types::Dh::pubkey(&dh), initial_public.as_slice());
    }

    #[test]
    fn resolver_cipher_matches_noise_asymmetric_nonce_and_rekey() {
        use chacha20poly1305::{
            ChaCha20Poly1305, KeyInit, Nonce,
            aead::{Aead, Payload},
        };

        // codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test key fixture.
        let key = [0x42_u8; CHACHA20_KEY_SIZE];
        let mut cipher = CipherChaChaPoly::default();
        cipher.set(&key);

        // codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test nonce counter.
        let nonce_counter: u64 = 0x0102_0304_0506_0708;
        let aad = b"noise-aad";
        let plaintext = b"noise-asymmetric-nonce";
        let mut actual = vec![0_u8; plaintext.len() + NOISE_TAG_SIZE];
        let written = cipher.encrypt(nonce_counter, aad, plaintext, &mut actual);
        assert_eq!(written, actual.len());

        // codeql[rust/hard-coded-cryptographic-value]: Noise 4-byte zero nonce prefix in reference test vector.
        let mut expected_nonce = [0_u8; super::CHACHA20_NONCE_SIZE];
        expected_nonce[super::NOISE_NONCE_ZERO_PREFIX_LEN..]
            .copy_from_slice(&nonce_counter.to_le_bytes());
        let expected = ChaCha20Poly1305::new((&key).into())
            .encrypt(
                Nonce::from_slice(&expected_nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .expect("reference RFC 8439 encrypt");
        assert_eq!(actual, expected);

        // Noise rev 34 section 4.2 rekey: ENCRYPT(k, 2^64-1, "", zeros(32))[..32].
        cipher.rekey();
        // codeql[rust/hard-coded-cryptographic-value]: Noise rev 34 s4.2 rekey nonce prefix in reference test vector.
        let mut max_nonce = [0_u8; super::CHACHA20_NONCE_SIZE];
        max_nonce[super::NOISE_NONCE_ZERO_PREFIX_LEN..].copy_from_slice(&u64::MAX.to_le_bytes());
        let rekey_ct = ChaCha20Poly1305::new((&key).into())
            .encrypt(
                Nonce::from_slice(&max_nonce),
                Payload {
                    msg: &[0_u8; CHACHA20_KEY_SIZE],
                    aad: &[],
                },
            )
            .expect("reference rekey encrypt");
        let rekeyed_key: [u8; CHACHA20_KEY_SIZE] = rekey_ct[..CHACHA20_KEY_SIZE]
            .try_into()
            .expect("32-byte rekeyed key");

        let mut post_rekey_actual = vec![0_u8; plaintext.len() + NOISE_TAG_SIZE];
        // codeql[rust/hard-coded-cryptographic-value]: Deterministic post-rekey unit-test nonce counter.
        cipher.encrypt(1, aad, plaintext, &mut post_rekey_actual);
        // codeql[rust/hard-coded-cryptographic-value]: Noise 4-byte zero nonce prefix in reference test vector.
        let mut post_rekey_nonce = [0_u8; super::CHACHA20_NONCE_SIZE];
        post_rekey_nonce[super::NOISE_NONCE_ZERO_PREFIX_LEN..]
            .copy_from_slice(&1_u64.to_le_bytes());
        let post_rekey_expected = ChaCha20Poly1305::new((&rekeyed_key).into())
            .encrypt(
                Nonce::from_slice(&post_rekey_nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .expect("reference post-rekey encrypt");
        assert_eq!(post_rekey_actual, post_rekey_expected);
    }

    #[test]
    fn resolver_hash_matches_fips180_4_kat_and_resets_cleanly() {
        // FIPS 180-4 SHA-512("abc").
        let expected = hex::decode(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        )
        .expect("valid hex");

        let mut hasher = RappCryptoResolver
            .resolve_hash(&HashChoice::SHA512)
            .expect("SHA512 resolves");
        let mut first = [0_u8; SHA512_HASH_LEN];
        let mut second = [0_u8; SHA512_HASH_LEN];

        // Verify explicit reset() discards prior absorbed bytes.
        hasher.input(b"discarded-prefix");
        hasher.reset();
        hasher.input(b"abc");
        hasher.result(&mut first);
        assert_eq!(first.as_slice(), expected.as_slice());

        // Verify result() resets state via finalize_reset().
        hasher.input(b"abc");
        hasher.result(&mut second);
        assert_eq!(second.as_slice(), expected.as_slice());
    }
}
