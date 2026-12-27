use crate::{Error, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::{OsRng, RngCore};
use x25519_dalek::{PublicKey as XPublic, StaticSecret as XSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const AEAD_TAG_LEN: usize = 16;
const DIR_C2S: u8 = 0x01;
const DIR_S2C: u8 = 0x02;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SessionKeys {
    pub c2s: [u8; 32],
    pub s2c: [u8; 32],
}

pub fn generate_server_identity() -> SigningKey {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let key = SigningKey::from_bytes(&seed);
    seed.zeroize();
    key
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
        .verify(&digest, &sig)
        .map_err(|_| Error::Crypto("handshake signature verification failed"))
}

pub fn derive_session_keys(
    my_secret: &XSecret,
    peer_pub_bytes: &[u8; 32],
    session_id: u32,
    client_ephem: &[u8; 32],
    server_ephem: &[u8; 32],
    client_nonce: &[u8; 8],
    server_nonce: &[u8; 8],
) -> SessionKeys {
    let shared = my_secret.diffie_hellman(&XPublic::from(*peer_pub_bytes));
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

    let mut s2c_h = blake3::Hasher::new_derive_key("reidns-v1-key-s2c");
    s2c_h.update(shared.as_bytes());
    s2c_h.update(&transcript);
    let s2c = *s2c_h.finalize().as_bytes();

    SessionKeys { c2s, s2c }
}

fn make_nonce(is_client_to_server: bool, seq: u32) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0] = if is_client_to_server { DIR_C2S } else { DIR_S2C };
    n[8..12].copy_from_slice(&seq.to_be_bytes());
    n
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

/// 128-packet sliding anti-replay window rejecting duplicate or too-old sequence numbers.
/// Wide window prevents spurious drops during multi-resolver striping across heterogeneous RTTs.
#[derive(Debug, Clone, Default)]
pub struct ReplayWindow {
    max_seq: u32,
    bitmap: u128,
    initialized: bool,
}

impl ReplayWindow {
    pub fn check_and_record(&mut self, seq: u32) -> bool {
        if seq == 0 {
            return false;
        }
        if !self.initialized {
            self.initialized = true;
            self.max_seq = seq;
            self.bitmap = 1;
            return true;
        }
        if seq > self.max_seq {
            let shift = seq - self.max_seq;
            if shift >= 128 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.max_seq = seq;
            return true;
        }
        let diff = self.max_seq - seq;
        if diff >= 128 {
            return false;
        }
        let mask = 1u128 << diff;
        if self.bitmap & mask != 0 {
            return false;
        }
        self.bitmap |= mask;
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

        let ck = derive_session_keys(&cs, &sp, 42, &cp, &sp, &cn, &sn);
        let sk = derive_session_keys(&ss, &cp, 42, &cp, &sp, &cn, &sn);
        assert_eq!(ck.c2s, sk.c2s);
        assert_eq!(ck.s2c, sk.s2c);

        let ct = aead_seal(&ck.c2s, true, 1, b"hdr", b"secret-dns-payload").unwrap();
        let pt = aead_open(&sk.c2s, true, 1, b"hdr", &ct).unwrap();
        assert_eq!(pt, b"secret-dns-payload");
        assert!(aead_open(&sk.c2s, true, 2, b"hdr", &ct).is_err());
    }

    #[test]
    fn replay_window_handles_reorder_and_dups() {
        let mut w = ReplayWindow::default();
        assert!(w.check_and_record(5));
        assert!(!w.check_and_record(5));
        assert!(w.check_and_record(3));
        assert!(!w.check_and_record(3));
        assert!(w.check_and_record(100));
        assert!(!w.check_and_record(5));
        assert!(w.check_and_record(99));
    }
}
