use crate::{Error, Result};
use chacha20poly1305::aead::{Aead, AeadInPlace, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};
use std::sync::RwLock;
use x25519_dalek::{PublicKey as XPublic, StaticSecret as XSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const AEAD_TAG_LEN: usize = 16;
pub const PSK_LEN: usize = 32;
/// Symmetric forward-secret key ratchet interval: rotate cipher key every `65,536` packets (`seq >> 16`).
pub const EPOCH_SHIFT: u32 = 16;
/// Max future epoch jump allowed on incoming packets (prevents DoS from spoofed high sequence numbers).
const MAX_EPOCH_LOOKAHEAD: u32 = 2;

const DIR_C2S: u8 = 0x01;
const DIR_S2C: u8 = 0x02;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SessionKeys {
    pub c2s: [u8; 32],
    pub s2c: [u8; 32],
}

/// Hardened v2 session root keys with per-direction RFC 8446-style 96-bit nonce salts
/// and deterministic one-way BLAKE3 hash-chain epoch ratcheting for continuous forward secrecy.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SessionKeysV2 {
    pub c2s_root: [u8; 32],
    pub s2c_root: [u8; 32],
    pub c2s_salt: [u8; 12],
    pub s2c_salt: [u8; 12],
    pub has_psk: bool,
}

/// Full v2 handshake transcript parameters authenticated under Ed25519 + BLAKE3 KDF.
/// Prevents parameter-downgrade, unknown-key-share, and flag-tampering attacks.
pub struct HandshakeParamsV2<'a> {
    pub server_pubkey: &'a [u8; 32],
    pub session_id: u32,
    pub client_ephem: &'a [u8; 32],
    pub server_ephem: &'a [u8; 32],
    pub client_nonce: &'a [u8; 8],
    pub server_nonce: &'a [u8; 8],
    pub hello_max_down: u16,
    pub hello_flags: u8,
    pub ack_max_up: u16,
    pub ack_max_down: u16,
    pub ack_flags: u8,
    pub psk: Option<&'a [u8; 32]>,
}

pub fn generate_server_identity() -> SigningKey {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let key = SigningKey::from_bytes(&seed);
    seed.zeroize();
    key
}

pub fn generate_psk() -> [u8; 32] {
    let mut psk = [0u8; 32];
    OsRng.fill_bytes(&mut psk);
    psk
}

pub fn parse_server_pubkey(bytes: &[u8]) -> Result<VerifyingKey> {
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| Error::Crypto("ed25519 public key must be 32 bytes"))?;
    VerifyingKey::from_bytes(&arr).map_err(|_| Error::Crypto("invalid ed25519 public key"))
}

pub fn generate_x25519_keypair() -> (XSecret, [u8; 32]) {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    let secret = XSecret::from(raw);
    let public = XPublic::from(&secret).to_bytes();
    raw.zeroize();
    (secret, public)
}

/// Computes the 4-byte keyed BLAKE3 authentication tag embedded in `Hello.client_nonce[4..8]`
/// when a 256-bit Pre-Shared Key is configured (0 extra bytes on the wire -> fits QNAME=101!).
fn compute_hello_psk_tag(
    psk: &[u8; 32],
    session_id: u32,
    client_ephem: &[u8; 32],
    rand4: &[u8; 4],
    max_down: u16,
    flags: u8,
) -> [u8; 4] {
    let mut h = blake3::Hasher::new_keyed(psk);
    h.update(b"reidns-v2-hello-psk-tag");
    h.update(&session_id.to_be_bytes());
    h.update(client_ephem);
    h.update(rand4);
    h.update(&max_down.to_be_bytes());
    h.update(&[flags]);
    let full = h.finalize();
    let mut tag = [0u8; 4];
    tag.copy_from_slice(&full.as_bytes()[..4]);
    tag
}

/// Builds an 8-byte `Hello.client_nonce` carrying 32 bits of randomness + 32-bit keyed PSK MAC.
pub fn stamp_hello_psk_nonce(
    psk: &[u8; 32],
    session_id: u32,
    client_ephem: &[u8; 32],
    max_down: u16,
    flags: u8,
) -> [u8; 8] {
    let mut rand4 = [0u8; 4];
    OsRng.fill_bytes(&mut rand4);
    let tag = compute_hello_psk_tag(psk, session_id, client_ephem, &rand4, max_down, flags);
    let mut nonce = [0u8; 8];
    nonce[..4].copy_from_slice(&rand4);
    nonce[4..8].copy_from_slice(&tag);
    nonce
}

/// Constant-time verification of the 4-byte PSK MAC inside `Hello.client_nonce[4..8]`.
/// Rejects unauthorized active scanners before session allocation or X25519/Ed25519 work.
pub fn verify_hello_psk_nonce(
    psk: &[u8; 32],
    session_id: u32,
    client_ephem: &[u8; 32],
    client_nonce: &[u8; 8],
    max_down: u16,
    flags: u8,
) -> bool {
    let mut rand4 = [0u8; 4];
    rand4.copy_from_slice(&client_nonce[..4]);
    let expected = compute_hello_psk_tag(psk, session_id, client_ephem, &rand4, max_down, flags);
    ct_eq(&client_nonce[4..8], &expected)
}

pub fn handshake_transcript_hash(
    session_id: u32,
    client_ephem: &[u8; 32],
    server_ephem: &[u8; 32],
    client_nonce: &[u8; 8],
    server_nonce: &[u8; 8],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"reidns-v1-handshake-transcript");
    h.update(&session_id.to_be_bytes());
    h.update(client_ephem);
    h.update(server_ephem);
    h.update(client_nonce);
    h.update(server_nonce);
    *h.finalize().as_bytes()
}

pub fn handshake_transcript_hash_v2(p: &HandshakeParamsV2<'_>) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"reidns-v2-handshake-transcript");
    h.update(p.server_pubkey);
    h.update(&p.session_id.to_be_bytes());
    h.update(p.client_ephem);
    h.update(p.server_ephem);
    h.update(p.client_nonce);
    h.update(p.server_nonce);
    h.update(&p.hello_max_down.to_be_bytes());
    h.update(&[p.hello_flags]);
    h.update(&p.ack_max_up.to_be_bytes());
    h.update(&p.ack_max_down.to_be_bytes());
    h.update(&[p.ack_flags]);
    if let Some(psk) = p.psk {
        h.update(&[1u8]);
        let mut ph = blake3::Hasher::new_keyed(psk);
        ph.update(b"reidns-v2-psk-commitment");
        ph.update(p.server_pubkey);
        ph.update(p.client_nonce);
        ph.update(p.server_nonce);
        h.update(ph.finalize().as_bytes());
        ph.reset();
    } else {
        h.update(&[0u8]);
    }
    let out = *h.finalize().as_bytes();
    h.reset();
    out
}

pub fn sign_handshake(
    identity: &SigningKey,
    session_id: u32,
    client_ephem: &[u8; 32],
    server_ephem: &[u8; 32],
    client_nonce: &[u8; 8],
    server_nonce: &[u8; 8],
) -> [u8; 64] {
    let digest = handshake_transcript_hash(
        session_id,
        client_ephem,
        server_ephem,
        client_nonce,
        server_nonce,
    );
    identity.sign(&digest).to_bytes()
}

pub fn sign_handshake_v2(identity: &SigningKey, params: &HandshakeParamsV2<'_>) -> [u8; 64] {
    let digest = handshake_transcript_hash_v2(params);
    identity.sign(&digest).to_bytes()
}

/// Constant-time slice equality check (avoids timing side-channels on tags/hashes).
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn verify_handshake(
    server_pub: &VerifyingKey,
    sig_bytes: &[u8; 64],
    session_id: u32,
    client_ephem: &[u8; 32],
    server_ephem: &[u8; 32],
    client_nonce: &[u8; 8],
    server_nonce: &[u8; 8],
) -> Result<()> {
    let digest = handshake_transcript_hash(
        session_id,
        client_ephem,
        server_ephem,
        client_nonce,
        server_nonce,
    );
    let sig = Signature::from_bytes(sig_bytes);
    server_pub
        .verify_strict(&digest, &sig)
        .map_err(|_| Error::Crypto("handshake signature verification failed"))
}

pub fn verify_handshake_v2(
    server_pub: &VerifyingKey,
    sig_bytes: &[u8; 64],
    params: &HandshakeParamsV2<'_>,
) -> Result<()> {
    let digest = handshake_transcript_hash_v2(params);
    let sig = Signature::from_bytes(sig_bytes);
    server_pub
        .verify_strict(&digest, &sig)
        .map_err(|_| Error::Crypto("v2 handshake signature verification failed"))
}

pub fn derive_session_keys(
    my_secret: &XSecret,
    peer_pub_bytes: &[u8; 32],
    session_id: u32,
    client_ephem: &[u8; 32],
    server_ephem: &[u8; 32],
    client_nonce: &[u8; 8],
    server_nonce: &[u8; 8],
) -> Result<SessionKeys> {
    let shared = my_secret.diffie_hellman(&XPublic::from(*peer_pub_bytes));
    // Reject low-order / all-zero Diffie-Hellman outputs per RFC 7748 Section 6.1.
    if !shared.was_contributory() {
        return Err(Error::Crypto("non-contributory X25519 peer public key"));
    }
    let transcript = handshake_transcript_hash(
        session_id,
        client_ephem,
        server_ephem,
        client_nonce,
        server_nonce,
    );

    let mut c2s_h = blake3::Hasher::new_derive_key("reidns-v1-key-c2s");
    c2s_h.update(shared.as_bytes());
    c2s_h.update(&transcript);
    let c2s = *c2s_h.finalize().as_bytes();
    c2s_h.reset();

    let mut s2c_h = blake3::Hasher::new_derive_key("reidns-v1-key-s2c");
    s2c_h.update(shared.as_bytes());
    s2c_h.update(&transcript);
    let s2c = *s2c_h.finalize().as_bytes();
    s2c_h.reset();

    Ok(SessionKeys { c2s, s2c })
}

/// Derives hardened v2 session root keys + 96-bit per-direction nonce salts using domain-separated
/// BLAKE3 KDF combining X25519 ephemeral DH, full v2 handshake transcript, and optional 256-bit PSK
/// (delivering 128-bit Grover post-quantum confidentiality when PSK is enabled).
pub fn derive_session_keys_v2(
    my_secret: &XSecret,
    peer_pub_bytes: &[u8; 32],
    params: &HandshakeParamsV2<'_>,
) -> Result<SessionKeysV2> {
    let shared = my_secret.diffie_hellman(&XPublic::from(*peer_pub_bytes));
    if !shared.was_contributory() {
        return Err(Error::Crypto("non-contributory X25519 peer public key"));
    }
    let transcript = handshake_transcript_hash_v2(params);

    let mut mh = blake3::Hasher::new_derive_key("reidns-v2-master-secret");
    mh.update(shared.as_bytes());
    if let Some(psk) = params.psk {
        mh.update(&[1u8]);
        mh.update(psk);
    } else {
        mh.update(&[0u8]);
    }
    mh.update(&transcript);
    let mut master = *mh.finalize().as_bytes();
    mh.reset();

    let derive_32 = |ctx: &str| -> [u8; 32] {
        let mut h = blake3::Hasher::new_derive_key(ctx);
        h.update(&master);
        h.update(&transcript);
        let out = *h.finalize().as_bytes();
        h.reset();
        out
    };

    let c2s_root = derive_32("reidns-v2-root-c2s");
    let s2c_root = derive_32("reidns-v2-root-s2c");
    let mut c2s_salt_full = derive_32("reidns-v2-salt-c2s");
    let mut s2c_salt_full = derive_32("reidns-v2-salt-s2c");

    let mut c2s_salt = [0u8; 12];
    let mut s2c_salt = [0u8; 12];
    c2s_salt.copy_from_slice(&c2s_salt_full[..12]);
    s2c_salt.copy_from_slice(&s2c_salt_full[..12]);

    c2s_salt_full.zeroize();
    s2c_salt_full.zeroize();
    master.zeroize();

    Ok(SessionKeysV2 {
        c2s_root,
        s2c_root,
        c2s_salt,
        s2c_salt,
        has_psk: params.psk.is_some(),
    })
}

#[inline]
fn make_nonce(is_client_to_server: bool, seq: u32) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0] = if is_client_to_server { DIR_C2S } else { DIR_S2C };
    n[8..12].copy_from_slice(&seq.to_be_bytes());
    n
}

#[inline]
fn make_nonce_v2(salt: &[u8; 12], is_client_to_server: bool, seq: u32) -> [u8; 12] {
    let mut n = *salt;
    n[0] ^= if is_client_to_server { DIR_C2S } else { DIR_S2C };
    let sb = seq.to_be_bytes();
    n[8] ^= sb[0];
    n[9] ^= sb[1];
    n[10] ^= sb[2];
    n[11] ^= sb[3];
    n
}

/// One-way BLAKE3 hash-chain step: derives `(epoch_cipher, next_chain_key)` and zeroizes intermediates.
fn ratchet_step(chain_key: &[u8; 32], epoch: u32) -> (ChaCha20Poly1305, [u8; 32]) {
    let mut mh = blake3::Hasher::new_derive_key("reidns-v2-epoch-msg-key");
    mh.update(chain_key);
    mh.update(&epoch.to_be_bytes());
    let mut msg_key = *mh.finalize().as_bytes();
    mh.reset();
    let cipher = ChaCha20Poly1305::new((&msg_key).into());
    msg_key.zeroize();

    let mut ch = blake3::Hasher::new_derive_key("reidns-v2-epoch-chain-next");
    ch.update(chain_key);
    ch.update(&epoch.to_be_bytes());
    let next_chain = *ch.finalize().as_bytes();
    ch.reset();
    (cipher, next_chain)
}

enum DirInner {
    V1 {
        is_c2s: bool,
        cipher: ChaCha20Poly1305,
    },
    V2 {
        is_c2s: bool,
        salt: [u8; 12],
        /// Next unused chain key (`chain_{cur_epoch + 1}`); older chain keys are zeroized immediately!
        next_chain_key: [u8; 32],
        cur_epoch: u32,
        cur_cipher: ChaCha20Poly1305,
        prev_epoch: Option<u32>,
        prev_cipher: Option<ChaCha20Poly1305>,
    },
}

impl Drop for DirInner {
    fn drop(&mut self) {
        if let DirInner::V2 {
            salt,
            next_chain_key,
            ..
        } = self
        {
            salt.zeroize();
            next_chain_key.zeroize();
        }
    }
}

/// High-speed cached single-direction AEAD cipher with automatic forward-secret epoch ratcheting
/// (v2) or cached legacy v1 cipher. Eliminates per-packet key schedule setup and double heap copies.
/// Safe to share across multi-threaded server UDP workers (`RwLock` read fast-path for 65,536 pkts/epoch).
pub struct DirCipher {
    inner: RwLock<DirInner>,
}

impl DirCipher {
    pub fn new_v1(key: &[u8; 32], is_c2s: bool) -> Self {
        Self {
            inner: RwLock::new(DirInner::V1 {
                is_c2s,
                cipher: ChaCha20Poly1305::new(key.into()),
            }),
        }
    }

    pub fn new_v2(root_key: &[u8; 32], salt: [u8; 12], is_c2s: bool) -> Self {
        let (cur_cipher, next_chain_key) = ratchet_step(root_key, 0);
        Self {
            inner: RwLock::new(DirInner::V2 {
                is_c2s,
                salt,
                next_chain_key,
                cur_epoch: 0,
                cur_cipher,
                prev_epoch: None,
                prev_cipher: None,
            }),
        }
    }

    pub fn current_epoch(&self) -> u32 {
        let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
        match &*g {
            DirInner::V1 { .. } => 0,
            DirInner::V2 { cur_epoch, .. } => *cur_epoch,
        }
    }

    /// Seals `(hdr || plaintext)` into a single `Vec<u8>` (`hdr || ciphertext || tag16`) in place!
    pub fn seal_packet(&self, seq: u32, hdr: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let epoch = seq >> EPOCH_SHIFT;
        let mut out = Vec::with_capacity(hdr.len() + plaintext.len() + AEAD_TAG_LEN);
        out.extend_from_slice(hdr);
        out.extend_from_slice(plaintext);

        // Fast read-lock path (hits 65,535 of every 65,536 packets with zero contention!).
        {
            let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
            match &*g {
                DirInner::V1 { is_c2s, cipher } => {
                    let nonce = make_nonce(*is_c2s, seq);
                    let tag = cipher
                        .encrypt_in_place_detached(
                            Nonce::from_slice(&nonce),
                            hdr,
                            &mut out[hdr.len()..],
                        )
                        .map_err(|_| Error::Crypto("encrypt failed"))?;
                    out.extend_from_slice(tag.as_slice());
                    return Ok(out);
                }
                DirInner::V2 {
                    is_c2s,
                    salt,
                    cur_epoch,
                    cur_cipher,
                    prev_epoch,
                    prev_cipher,
                    ..
                } => {
                    let nonce = make_nonce_v2(salt, *is_c2s, seq);
                    if epoch == *cur_epoch {
                        let tag = cur_cipher
                            .encrypt_in_place_detached(
                                Nonce::from_slice(&nonce),
                                hdr,
                                &mut out[hdr.len()..],
                            )
                            .map_err(|_| Error::Crypto("encrypt failed"))?;
                        out.extend_from_slice(tag.as_slice());
                        return Ok(out);
                    }
                    if *prev_epoch == Some(epoch) {
                        if let Some(pc) = prev_cipher.as_ref() {
                            let tag = pc
                                .encrypt_in_place_detached(
                                    Nonce::from_slice(&nonce),
                                    hdr,
                                    &mut out[hdr.len()..],
                                )
                                .map_err(|_| Error::Crypto("encrypt failed"))?;
                            out.extend_from_slice(tag.as_slice());
                            return Ok(out);
                        }
                    }
                }
            }
        }

        // Slow write-lock path: advance forward-secret ratchet once every 65,536 packets.
        let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
        match &mut *g {
            DirInner::V1 { is_c2s, cipher } => {
                let nonce = make_nonce(*is_c2s, seq);
                let tag = cipher
                    .encrypt_in_place_detached(
                        Nonce::from_slice(&nonce),
                        hdr,
                        &mut out[hdr.len()..],
                    )
                    .map_err(|_| Error::Crypto("encrypt failed"))?;
                out.extend_from_slice(tag.as_slice());
                Ok(out)
            }
            DirInner::V2 {
                is_c2s,
                salt,
                next_chain_key,
                cur_epoch,
                cur_cipher,
                prev_epoch,
                prev_cipher,
            } => {
                if epoch > *cur_epoch {
                    if epoch - *cur_epoch > MAX_EPOCH_LOOKAHEAD {
                        return Err(Error::Crypto("outbound epoch jump too large"));
                    }
                    while *cur_epoch < epoch {
                        let next_ep = *cur_epoch + 1;
                        let (new_cipher, mut new_next) = ratchet_step(next_chain_key, next_ep);
                        next_chain_key.zeroize();
                        *next_chain_key = new_next;
                        new_next.zeroize();
                        let old_cipher = std::mem::replace(cur_cipher, new_cipher);
                        *prev_epoch = Some(*cur_epoch);
                        *prev_cipher = Some(old_cipher);
                        *cur_epoch = next_ep;
                    }
                }
                let nonce = make_nonce_v2(salt, *is_c2s, seq);
                let cipher_ref = if epoch == *cur_epoch {
                    &*cur_cipher
                } else if *prev_epoch == Some(epoch) {
                    prev_cipher
                        .as_ref()
                        .ok_or(Error::Crypto("missing prev epoch cipher"))?
                } else {
                    return Err(Error::Crypto("stale outbound epoch"));
                };
                let tag = cipher_ref
                    .encrypt_in_place_detached(
                        Nonce::from_slice(&nonce),
                        hdr,
                        &mut out[hdr.len()..],
                    )
                    .map_err(|_| Error::Crypto("encrypt failed"))?;
                out.extend_from_slice(tag.as_slice());
                Ok(out)
            }
        }
    }

    /// Decrypts & authenticates `ciphertext` (`body || tag16`) in place without mutating ratchet
    /// state until Poly1305 authentication succeeds (immune to spoofed-seq epoch DoS!).
    pub fn open_packet(&self, seq: u32, hdr: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() < AEAD_TAG_LEN {
            return Err(Error::Crypto("ciphertext shorter than AEAD tag"));
        }
        let body_len = ciphertext.len() - AEAD_TAG_LEN;
        let tag = Tag::from_slice(&ciphertext[body_len..]);
        let epoch = seq >> EPOCH_SHIFT;

        let mut buf = Vec::with_capacity(body_len);
        buf.extend_from_slice(&ciphertext[..body_len]);

        // Fast read-lock path (handles current epoch, previous epoch, AND verifies future lookahead
        // WITHOUT holding a write lock or mutating ratchet state before Poly1305 passes!).
        let verified_advance;
        {
            let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
            match &*g {
                DirInner::V1 { is_c2s, cipher } => {
                    let nonce = make_nonce(*is_c2s, seq);
                    cipher
                        .decrypt_in_place_detached(Nonce::from_slice(&nonce), hdr, &mut buf, tag)
                        .map_err(|_| Error::Crypto("decrypt/auth failed"))?;
                    return Ok(buf);
                }
                DirInner::V2 {
                    is_c2s,
                    salt,
                    next_chain_key,
                    cur_epoch,
                    cur_cipher,
                    prev_epoch,
                    prev_cipher,
                } => {
                    let nonce = make_nonce_v2(salt, *is_c2s, seq);
                    if epoch == *cur_epoch {
                        cur_cipher
                            .decrypt_in_place_detached(
                                Nonce::from_slice(&nonce),
                                hdr,
                                &mut buf,
                                tag,
                            )
                            .map_err(|_| Error::Crypto("decrypt/auth failed"))?;
                        return Ok(buf);
                    }
                    if *prev_epoch == Some(epoch) {
                        let pc = prev_cipher
                            .as_ref()
                            .ok_or(Error::Crypto("missing prev epoch cipher"))?;
                        pc.decrypt_in_place_detached(
                            Nonce::from_slice(&nonce),
                            hdr,
                            &mut buf,
                            tag,
                        )
                        .map_err(|_| Error::Crypto("decrypt/auth failed"))?;
                        return Ok(buf);
                    }
                    if epoch < *cur_epoch || epoch - *cur_epoch > MAX_EPOCH_LOOKAHEAD {
                        return Err(Error::Crypto("packet epoch outside ratchet window"));
                    }
                    // Speculatively step chain on stack; commit ONLY if Poly1305 verifies!
                    let mut tmp_chain = *next_chain_key;
                    let mut ep = *cur_epoch;
                    let mut last_prev: Option<(u32, ChaCha20Poly1305)> = None;
                    let mut cand_cipher: Option<ChaCha20Poly1305> = None;
                    while ep < epoch {
                        let next_ep = ep + 1;
                        let (c, mut nck) = ratchet_step(&tmp_chain, next_ep);
                        tmp_chain.zeroize();
                        tmp_chain = nck;
                        nck.zeroize();
                        if let Some(prev_c) = cand_cipher.replace(c) {
                            last_prev = Some((ep, prev_c));
                        }
                        ep = next_ep;
                    }
                    let c = cand_cipher.unwrap();
                    if c.decrypt_in_place_detached(Nonce::from_slice(&nonce), hdr, &mut buf, tag)
                        .is_err()
                    {
                        tmp_chain.zeroize();
                        return Err(Error::Crypto("decrypt/auth failed"));
                    }
                    verified_advance = (epoch, c, tmp_chain, last_prev);
                }
            }
        }

        // AEAD succeeded on a new epoch! Commit forward-secret ratchet and erase old chain key.
        {
            let (new_ep, new_cipher, mut new_next_chain, maybe_prev) = verified_advance;
            let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
            if let DirInner::V2 {
                next_chain_key,
                cur_epoch,
                cur_cipher,
                prev_epoch,
                prev_cipher,
                ..
            } = &mut *g
            {
                if new_ep > *cur_epoch {
                    let old_ep = *cur_epoch;
                    let old_cipher = std::mem::replace(cur_cipher, new_cipher);
                    if let Some((pe, pc)) = maybe_prev {
                        *prev_epoch = Some(pe);
                        *prev_cipher = Some(pc);
                    } else {
                        *prev_epoch = Some(old_ep);
                        *prev_cipher = Some(old_cipher);
                    }
                    *cur_epoch = new_ep;
                    next_chain_key.zeroize();
                    *next_chain_key = new_next_chain;
                }
            }
            new_next_chain.zeroize();
        }
        Ok(buf)
    }
}

/// Full bidirectional session cipher pair (`c2s` + `s2c`) supporting both v2 forward-secret
/// ratcheting and backward-compatible v1 sessions.
pub struct SessionCipher {
    pub c2s: DirCipher,
    pub s2c: DirCipher,
    pub is_v2: bool,
    pub has_psk: bool,
}

impl SessionCipher {
    pub fn from_v1(keys: &SessionKeys) -> Self {
        Self {
            c2s: DirCipher::new_v1(&keys.c2s, true),
            s2c: DirCipher::new_v1(&keys.s2c, false),
            is_v2: false,
            has_psk: false,
        }
    }

    pub fn from_v2(keys: &SessionKeysV2) -> Self {
        Self {
            c2s: DirCipher::new_v2(&keys.c2s_root, keys.c2s_salt, true),
            s2c: DirCipher::new_v2(&keys.s2c_root, keys.s2c_salt, false),
            is_v2: true,
            has_psk: keys.has_psk,
        }
    }

    pub fn suite_name(&self) -> &'static str {
        match (self.is_v2, self.has_psk) {
            (true, true) => "v2-pq-psk",
            (true, false) => "v2-ratchet",
            (false, _) => "v1-legacy",
        }
    }

    pub fn max_epoch(&self) -> u32 {
        self.c2s.current_epoch().max(self.s2c.current_epoch())
    }
}

pub fn aead_seal(
    key: &[u8; 32],
    is_client_to_server: bool,
    seq: u32,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = make_nonce(is_client_to_server, seq);
    cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::Crypto("encrypt failed"))
}

pub fn aead_open(
    key: &[u8; 32],
    is_client_to_server: bool,
    seq: u32,
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    if ciphertext.len() < AEAD_TAG_LEN {
        return Err(Error::Crypto("ciphertext shorter than AEAD tag"));
    }
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = make_nonce(is_client_to_server, seq);
    cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| Error::Crypto("decrypt/auth failed"))
}

/// 1024-packet sliding anti-replay window rejecting duplicate or too-old sequence numbers.
/// Supports high-speed 256-packet windows with 4x reordering headroom across DNS threads.
/// Split `would_accept()` + `record()` ensures state mutates ONLY after AEAD verifies.
#[derive(Debug, Clone)]
pub struct ReplayWindow {
    max_seq: u32,
    words: [u64; 16],
    initialized: bool,
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self {
            max_seq: 0,
            words: [0u64; 16],
            initialized: false,
        }
    }
}

impl ReplayWindow {
    pub const WINDOW_BITS: u32 = 1024;

    #[inline]
    pub fn would_accept(&self, seq: u32) -> bool {
        if seq == 0 {
            return false;
        }
        if !self.initialized || seq > self.max_seq {
            return true;
        }
        let diff = self.max_seq - seq;
        if diff >= Self::WINDOW_BITS {
            return false;
        }
        let word = (diff / 64) as usize;
        let bit = diff % 64;
        (self.words[word] & (1u64 << bit)) == 0
    }

    pub fn record(&mut self, seq: u32) {
        if seq == 0 {
            return;
        }
        if !self.initialized {
            self.initialized = true;
            self.max_seq = seq;
            self.words = [0u64; 16];
            self.words[0] = 1;
            return;
        }
        if seq > self.max_seq {
            let shift = seq - self.max_seq;
            if shift >= Self::WINDOW_BITS {
                self.words = [0u64; 16];
            } else {
                let wshift = (shift / 64) as usize;
                let bshift = shift % 64;
                let mut next = [0u64; 16];
                for i in wshift..16 {
                    let mut v = self.words[i - wshift] << bshift;
                    if bshift > 0 && i > wshift {
                        v |= self.words[i - wshift - 1] >> (64 - bshift);
                    }
                    next[i] = v;
                }
                self.words = next;
            }
            self.words[0] |= 1;
            self.max_seq = seq;
            return;
        }
        let diff = self.max_seq - seq;
        if diff < Self::WINDOW_BITS {
            let word = (diff / 64) as usize;
            let bit = diff % 64;
            self.words[word] |= 1u64 << bit;
        }
    }

    pub fn check_and_record(&mut self, seq: u32) -> bool {
        if !self.would_accept(seq) {
            return false;
        }
        self.record(seq);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_and_aead_roundtrip() {
        let id = generate_server_identity();
        let (cs, cp) = generate_x25519_keypair();
        let (ss, sp) = generate_x25519_keypair();
        let cn = [1u8; 8];
        let sn = [2u8; 8];
        let sig = sign_handshake(&id, 42, &cp, &sp, &cn, &sn);
        verify_handshake(&id.verifying_key(), &sig, 42, &cp, &sp, &cn, &sn).unwrap();

        let ck = derive_session_keys(&cs, &sp, 42, &cp, &sp, &cn, &sn).unwrap();
        let sk = derive_session_keys(&ss, &cp, 42, &cp, &sp, &cn, &sn).unwrap();
        assert_eq!(ck.c2s, sk.c2s);
        assert_eq!(ck.s2c, sk.s2c);

        // Low-order / all-zero peer key must be rejected.
        assert!(derive_session_keys(&cs, &[0u8; 32], 42, &cp, &[0u8; 32], &cn, &sn).is_err());

        let ct = aead_seal(&ck.c2s, true, 1, b"hdr", b"secret-dns-payload").unwrap();
        let pt = aead_open(&sk.c2s, true, 1, b"hdr", &ct).unwrap();
        assert_eq!(pt, b"secret-dns-payload");
        assert!(aead_open(&sk.c2s, true, 2, b"hdr", &ct).is_err());
        assert!(ct_eq(b"abcd", b"abcd"));
        assert!(!ct_eq(b"abcd", b"abce"));
    }

    #[test]
    fn v2_handshake_downgrade_protection_psk_and_epoch_ratchet() {
        let id = generate_server_identity();
        let server_pk = id.verifying_key().to_bytes();
        let psk = generate_psk();
        let (cs, cp) = generate_x25519_keypair();
        let (ss, sp) = generate_x25519_keypair();
        let cn = stamp_hello_psk_nonce(&psk, 99, &cp, 1400, 0x1F);
        assert!(verify_hello_psk_nonce(&psk, 99, &cp, &cn, 1400, 0x1F));
        assert!(!verify_hello_psk_nonce(&psk, 99, &cp, &cn, 512, 0x1F));
        assert!(!verify_hello_psk_nonce(&[0x11u8; 32], 99, &cp, &cn, 1400, 0x1F));

        let sn = [7u8; 8];
        let params = HandshakeParamsV2 {
            server_pubkey: &server_pk,
            session_id: 99,
            client_ephem: &cp,
            server_ephem: &sp,
            client_nonce: &cn,
            server_nonce: &sn,
            hello_max_down: 1400,
            hello_flags: 0x1F,
            ack_max_up: 140,
            ack_max_down: 1400,
            ack_flags: 0x1F,
            psk: Some(&psk),
        };
        let sig = sign_handshake_v2(&id, &params);
        verify_handshake_v2(&id.verifying_key(), &sig, &params).unwrap();

        // Any MITM flag downgrade or PSK mismatch must fail strict signature verification!
        let mut tampered = HandshakeParamsV2 {
            ack_flags: 0x07,
            ..params
        };
        assert!(verify_handshake_v2(&id.verifying_key(), &sig, &tampered).is_err());
        tampered.ack_flags = 0x1F;
        tampered.psk = None;
        assert!(verify_handshake_v2(&id.verifying_key(), &sig, &tampered).is_err());

        let ck = derive_session_keys_v2(&cs, &sp, &params).unwrap();
        let sk = derive_session_keys_v2(&ss, &cp, &params).unwrap();
        assert_eq!(ck.c2s_root, sk.c2s_root);
        assert_eq!(ck.s2c_salt, sk.s2c_salt);

        let cli = SessionCipher::from_v2(&ck);
        let srv = SessionCipher::from_v2(&sk);
        assert_eq!(cli.suite_name(), "v2-pq-psk");

        // Encrypt across epoch 0 -> epoch 1 -> epoch 2 with out-of-order crossing epoch boundary!
        let hdr0 = [1u8; 9];
        let p_ep0 = cli.c2s.seal_packet(65535, &hdr0, b"last-of-epoch-0").unwrap();
        let p_ep1 = cli.c2s.seal_packet(65536, &hdr0, b"first-of-epoch-1").unwrap();

        // Spoofed future epoch packet must NOT advance receiver ratchet state!
        assert!(srv.c2s.open_packet(65536 * 10, &hdr0, &p_ep1[9..]).is_err());
        assert!(srv.c2s.open_packet(65536, &hdr0, &vec![0u8; 32]).is_err());
        assert_eq!(srv.c2s.current_epoch(), 0);

        // Epoch 1 arrives BEFORE epoch 0's tail packet -> advances ratchet to epoch 1,
        // while keeping epoch 0 in `prev_cipher` so the out-of-order tail packet still decrypts!
        assert_eq!(
            srv.c2s.open_packet(65536, &hdr0, &p_ep1[9..]).unwrap(),
            b"first-of-epoch-1"
        );
        assert_eq!(srv.c2s.current_epoch(), 1);
        assert_eq!(
            srv.c2s.open_packet(65535, &hdr0, &p_ep0[9..]).unwrap(),
            b"last-of-epoch-0"
        );

        // Advancing to epoch 2 permanently erases epoch 0 (forward secrecy!).
        let p_ep2 = cli.c2s.seal_packet(65536 * 2, &hdr0, b"epoch-2").unwrap();
        assert_eq!(
            srv.c2s.open_packet(65536 * 2, &hdr0, &p_ep2[9..]).unwrap(),
            b"epoch-2"
        );
        assert_eq!(srv.c2s.current_epoch(), 2);
        assert!(srv.c2s.open_packet(65535, &hdr0, &p_ep0[9..]).is_err());
    }

    #[test]
    fn replay_window_handles_512_reorder_dups_and_peek() {
        let mut w = ReplayWindow::default();
        assert!(w.would_accept(5));
        assert!(w.check_and_record(5));
        assert!(!w.check_and_record(5));
        assert!(w.check_and_record(3));
        assert!(!w.check_and_record(3));
        assert!(w.check_and_record(300));
        assert!(!w.check_and_record(5));
        assert!(w.check_and_record(1));
        assert!(!w.check_and_record(1));
        assert!(w.check_and_record(299));
        assert!(w.check_and_record(1500));
        assert!(!w.check_and_record(300));
        assert!(w.check_and_record(600));
    }
}
