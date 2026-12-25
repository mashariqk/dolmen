// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::fmt::Write;

use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};
use crate::qr::QrMatrix;

const PAYLOAD_VERSION: u8 = 1;
const PAYLOAD_SIZE: usize = 53;
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

#[derive(Clone)]
pub struct RecoveryPayload {
    sheet_id: [u8; 16],
    masked_key: [u8; 32],
}

impl RecoveryPayload {
    pub fn from_key(sheet_id: [u8; 16], key: &[u8; 32]) -> Self {
        let mask = blake3::derive_key("dolmen.v1.recovery-mask", &sheet_id);
        let mut masked_key = [0_u8; 32];
        for ((output, key), mask) in masked_key.iter_mut().zip(key).zip(mask) {
            *output = key ^ mask;
        }
        Self {
            sheet_id,
            masked_key,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(PAYLOAD_SIZE);
        bytes.push(PAYLOAD_VERSION);
        bytes.extend_from_slice(&self.sheet_id);
        bytes.extend_from_slice(&self.masked_key);
        bytes.extend_from_slice(&crc32fast::hash(&self.masked_key).to_le_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PAYLOAD_SIZE || bytes.first() != Some(&PAYLOAD_VERSION) {
            return Err(CryptoError::Format);
        }
        let sheet_id: [u8; 16] = bytes
            .get(1..17)
            .ok_or(CryptoError::Format)?
            .try_into()
            .map_err(|_| CryptoError::Format)?;
        let masked_key: [u8; 32] = bytes
            .get(17..49)
            .ok_or(CryptoError::Format)?
            .try_into()
            .map_err(|_| CryptoError::Format)?;
        let expected = u32::from_le_bytes(
            bytes
                .get(49..53)
                .ok_or(CryptoError::Format)?
                .try_into()
                .map_err(|_| CryptoError::Format)?,
        );
        if crc32fast::hash(&masked_key) != expected {
            return Err(CryptoError::Format);
        }
        Ok(Self {
            sheet_id,
            masked_key,
        })
    }

    pub fn recovery_key(&self) -> Zeroizing<[u8; 32]> {
        let mask = blake3::derive_key("dolmen.v1.recovery-mask", &self.sheet_id);
        let mut key = Zeroizing::new([0_u8; 32]);
        for ((output, masked), mask) in key.iter_mut().zip(self.masked_key).zip(mask) {
            *output = masked ^ mask;
        }
        key
    }
}

pub struct RecoveryKit {
    payload: RecoveryPayload,
    matrix: QrMatrix,
    grouped_text: String,
}

impl RecoveryKit {
    pub fn generate() -> Result<(Self, Zeroizing<[u8; 32]>)> {
        let mut sheet_id = [0_u8; 16];
        let mut key = Zeroizing::new([0_u8; 32]);
        getrandom::fill(&mut sheet_id)?;
        getrandom::fill(key.as_mut_slice())?;
        Self::from_key(sheet_id, &key).map(|kit| (kit, key))
    }

    pub fn from_key(sheet_id: [u8; 16], key: &[u8; 32]) -> Result<Self> {
        let payload = RecoveryPayload::from_key(sheet_id, key);
        let encoded = payload.encode();
        let matrix = QrMatrix::encode_v4_l(&encoded)?;
        let grouped_text = group_base32(&encode_base32(&encoded)?);
        Ok(Self {
            payload,
            matrix,
            grouped_text,
        })
    }

    pub fn from_input(input: &str) -> Result<Self> {
        if input.contains("<svg") {
            let (_, remainder) = input
                .split_once("<desc id=\"dolmen-recovery-code\">")
                .ok_or(CryptoError::Format)?;
            let (code, _) = remainder.split_once("</desc>").ok_or(CryptoError::Format)?;
            return Self::from_text(code);
        }
        Self::from_text(input)
    }

    pub fn from_text(text: &str) -> Result<Self> {
        let encoded = decode_base32(text)?;
        let payload = RecoveryPayload::decode(&encoded)?;
        let matrix = QrMatrix::encode_v4_l(&encoded)?;
        let grouped_text = group_base32(&encode_base32(&encoded)?);
        Ok(Self {
            payload,
            matrix,
            grouped_text,
        })
    }

    pub fn payload(&self) -> &RecoveryPayload {
        &self.payload
    }

    pub fn matrix(&self) -> &QrMatrix {
        &self.matrix
    }

    pub fn grouped_text(&self) -> &str {
        &self.grouped_text
    }

    pub fn svg(&self) -> Result<String> {
        let mut svg = String::new();
        write!(
            svg,
            "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 600 680\" width=\"600\" height=\"680\" role=\"img\" aria-label=\"Dolmen offline recovery kit\"><desc id=\"dolmen-recovery-code\">{}</desc><title>Dolmen offline recovery kit</title><rect width=\"600\" height=\"680\" fill=\"white\"/><g fill=\"black\" font-family=\"sans-serif\"><text x=\"32\" y=\"42\" font-size=\"25\" font-weight=\"700\">Dolmen recovery kit</text><text x=\"32\" y=\"67\" font-size=\"13\">Store offline. Scan the code or enter the grouped recovery text.</text></g><g transform=\"translate(32 88)\">",
            self.grouped_text
        )
        .map_err(|_| CryptoError::Format)?;
        svg.push_str(&self.matrix.to_svg()?);
        svg.push_str("</g><g fill=\"black\" font-family=\"monospace\" font-size=\"18\">");
        let groups: Vec<&str> = self.grouped_text.split_whitespace().collect();
        for (index, line) in groups.chunks(4).enumerate() {
            let y = 466_u32
                .checked_add(u32::try_from(index).map_err(|_| CryptoError::Limit)? * 28)
                .ok_or(CryptoError::Limit)?;
            write!(svg, "<text x=\"32\" y=\"{y}\">{}</text>", line.join(" "))
                .map_err(|_| CryptoError::Format)?;
        }
        svg.push_str("</g><text x=\"32\" y=\"650\" fill=\"black\" font-family=\"sans-serif\" font-size=\"12\">Keep a separate copy in a safe place. Anyone with this kit can unlock the repository.</text></svg>");
        Ok(svg)
    }

    pub fn recovery_key(&self) -> Zeroizing<[u8; 32]> {
        self.payload.recovery_key()
    }
}

fn encode_base32(bytes: &[u8]) -> Result<String> {
    let mut output = String::new();
    let mut accumulator = 0_u32;
    let mut bit_count = 0_u32;
    for byte in bytes {
        accumulator = (accumulator << 8) | u32::from(*byte);
        bit_count += 8;
        while bit_count >= 5 {
            let shift = bit_count - 5;
            let index =
                usize::try_from((accumulator >> shift) & 31).map_err(|_| CryptoError::Format)?;
            let character = *BASE32.get(index).ok_or(CryptoError::Format)?;
            output.push(char::from(character));
            bit_count -= 5;
            accumulator = residual(accumulator, bit_count)?;
        }
    }
    if bit_count > 0 {
        let index = usize::try_from((accumulator << (5 - bit_count)) & 31)
            .map_err(|_| CryptoError::Format)?;
        output.push(char::from(*BASE32.get(index).ok_or(CryptoError::Format)?));
    }
    Ok(output)
}

fn decode_base32(text: &str) -> Result<Vec<u8>> {
    let mut output = Vec::with_capacity(PAYLOAD_SIZE);
    let mut accumulator = 0_u32;
    let mut bit_count = 0_u32;
    for character in text
        .chars()
        .filter(|character| !character.is_whitespace() && *character != '-')
    {
        let upper = character.to_ascii_uppercase();
        let value = BASE32
            .iter()
            .position(|candidate| char::from(*candidate) == upper)
            .ok_or(CryptoError::Format)?;
        accumulator = (accumulator << 5) | u32::try_from(value).map_err(|_| CryptoError::Format)?;
        bit_count += 5;
        if bit_count >= 8 {
            let shift = bit_count - 8;
            output
                .push(u8::try_from((accumulator >> shift) & 255).map_err(|_| CryptoError::Format)?);
            bit_count -= 8;
            accumulator = residual(accumulator, bit_count)?;
        }
        if output.len() > PAYLOAD_SIZE {
            return Err(CryptoError::Format);
        }
    }
    if output.len() != PAYLOAD_SIZE || bit_count >= 5 || accumulator != 0 {
        return Err(CryptoError::Format);
    }
    Ok(output)
}

fn residual(accumulator: u32, bit_count: u32) -> Result<u32> {
    if bit_count == 0 {
        return Ok(0);
    }
    let mask = 1_u32
        .checked_shl(bit_count)
        .and_then(|value| value.checked_sub(1))
        .ok_or(CryptoError::Format)?;
    Ok(accumulator & mask)
}

fn group_base32(text: &str) -> String {
    let characters: Vec<char> = text.chars().collect();
    characters
        .chunks(5)
        .map(|chunk| chunk.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}
