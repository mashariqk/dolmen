// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};

pub const FRAME_PLAINTEXT_SIZE: usize = 65_536;
pub const FRAME_TAG_SIZE: usize = 16;
pub const FRAME_AAD_DOMAIN: &[u8] = b"dlmn.frm.v1";
pub const HEADER_AAD_DOMAIN: &[u8] = b"dlmn.hdr.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum FrameCipher {
    Aes256Gcm = 1,
    XChaCha20Poly1305 = 2,
}

impl TryFrom<u8> for FrameCipher {
    type Error = CryptoError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::Aes256Gcm),
            2 => Ok(Self::XChaCha20Poly1305),
            _ => Err(CryptoError::Unsupported),
        }
    }
}

pub fn frame_aad(epoch: u32, chunk_id: &[u8; 32], index: u32, is_final: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(11 + 4 + 32 + 4 + 1);
    aad.extend_from_slice(FRAME_AAD_DOMAIN);
    aad.extend_from_slice(&epoch.to_le_bytes());
    aad.extend_from_slice(chunk_id);
    aad.extend_from_slice(&index.to_le_bytes());
    aad.push(u8::from(is_final));
    aad
}

fn frame_nonce(cipher: FrameCipher, aad: &[u8]) -> Zeroizing<Vec<u8>> {
    let digest = blake3::derive_key("dolmen.v1.frame-nonce", aad);
    let size = match cipher {
        FrameCipher::Aes256Gcm => 12,
        FrameCipher::XChaCha20Poly1305 => 24,
    };
    Zeroizing::new(digest.get(..size).unwrap_or(&digest).to_vec())
}

pub fn seal_frame(
    cipher: FrameCipher,
    key: &[u8; 32],
    epoch: u32,
    chunk_id: &[u8; 32],
    index: u32,
    is_final: bool,
    plaintext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if plaintext.is_empty() || plaintext.len() > FRAME_PLAINTEXT_SIZE {
        return Err(CryptoError::Limit);
    }
    let aad = frame_aad(epoch, chunk_id, index, is_final);
    let nonce = frame_nonce(cipher, &aad);
    let payload = Payload {
        msg: plaintext,
        aad: &aad,
    };
    let ciphertext = match cipher {
        FrameCipher::Aes256Gcm => {
            let nonce = Nonce::from_slice(nonce.as_slice());
            Aes256Gcm::new_from_slice(key)
                .map_err(|_| CryptoError::Unsupported)?
                .encrypt(nonce, payload)
        }
        FrameCipher::XChaCha20Poly1305 => {
            let nonce = XNonce::from_slice(nonce.as_slice());
            XChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| CryptoError::Unsupported)?
                .encrypt(nonce, payload)
        }
    }
    .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(Zeroizing::new(ciphertext))
}

pub fn open_frame(
    cipher: FrameCipher,
    key: &[u8; 32],
    epoch: u32,
    chunk_id: &[u8; 32],
    index: u32,
    is_final: bool,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if ciphertext.len() <= FRAME_TAG_SIZE
        || ciphertext.len() > FRAME_PLAINTEXT_SIZE + FRAME_TAG_SIZE
    {
        return Err(CryptoError::Format);
    }
    let aad = frame_aad(epoch, chunk_id, index, is_final);
    let nonce = frame_nonce(cipher, &aad);
    let payload = Payload {
        msg: ciphertext,
        aad: &aad,
    };
    let plaintext = match cipher {
        FrameCipher::Aes256Gcm => {
            let nonce = Nonce::from_slice(nonce.as_slice());
            Aes256Gcm::new_from_slice(key)
                .map_err(|_| CryptoError::Unsupported)?
                .decrypt(nonce, payload)
        }
        FrameCipher::XChaCha20Poly1305 => {
            let nonce = XNonce::from_slice(nonce.as_slice());
            XChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| CryptoError::Unsupported)?
                .decrypt(nonce, payload)
        }
    }
    .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(Zeroizing::new(plaintext))
}

pub fn seal_blob(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0_u8; 12];
    getrandom::fill(&mut nonce)?;
    let ciphertext = seal_header_payload(key, &nonce, aad, plaintext)?;
    let mut output = Vec::with_capacity(12 + ciphertext.len());
    output.extend_from_slice(&nonce);
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

pub fn open_blob(key: &[u8; 32], aad: &[u8], encoded: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let nonce: [u8; 12] = encoded
        .get(..12)
        .ok_or(CryptoError::Format)?
        .try_into()
        .map_err(|_| CryptoError::Format)?;
    let ciphertext = encoded.get(12..).ok_or(CryptoError::Format)?;
    open_header_payload(key, &nonce, aad, ciphertext)
}

pub(crate) fn seal_header_payload(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::Unsupported)?;
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::AuthenticationFailed)
}

pub(crate) fn open_header_payload(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::Unsupported)?;
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::AuthenticationFailed)
}
