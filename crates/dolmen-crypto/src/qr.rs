// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::fmt::Write;

use crate::error::{CryptoError, Result};

const VERSION: usize = 4;
const SIZE: usize = VERSION * 4 + 17;
const DATA_CODEWORDS: usize = 80;
const EC_CODEWORDS: usize = 20;
const QUIET_ZONE: usize = 4;

#[derive(Clone)]
pub struct QrMatrix {
    rows: Vec<Vec<bool>>,
    function: Vec<Vec<bool>>,
    mask: u8,
}

impl QrMatrix {
    pub fn encode_v4_l(payload: &[u8]) -> Result<Self> {
        if payload.len() > DATA_CODEWORDS - 2 {
            return Err(CryptoError::Limit);
        }
        let codewords = encode_codewords(payload)?;
        let mut base = Self::blank()?;
        base.draw_function_patterns()?;
        base.place_data(&codewords)?;
        let mut best: Option<(Self, u64)> = None;
        for mask in 0..8_u8 {
            let mut candidate = base.clone();
            candidate.apply_mask(mask)?;
            candidate.draw_format_bits(mask)?;
            let penalty = candidate.penalty()?;
            if best.as_ref().is_none_or(|(_, score)| penalty < *score) {
                best = Some((candidate, penalty));
            }
        }
        best.map(|(matrix, _)| matrix).ok_or(CryptoError::Format)
    }

    pub fn size(&self) -> usize {
        SIZE
    }

    pub fn mask(&self) -> u8 {
        self.mask
    }

    pub fn rows(&self) -> &[Vec<bool>] {
        &self.rows
    }

    pub fn is_dark(&self, x: usize, y: usize) -> Option<bool> {
        self.rows.get(y).and_then(|row| row.get(x)).copied()
    }

    pub fn to_svg(&self) -> Result<String> {
        let dimension = (SIZE + QUIET_ZONE * 2)
            .checked_mul(8)
            .ok_or(CryptoError::Limit)?;
        let mut svg = String::new();
        write!(svg, "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {dimension} {dimension}\" width=\"{dimension}\" height=\"{dimension}\" role=\"img\" aria-label=\"Dolmen recovery code\">")
            .map_err(|_| CryptoError::Format)?;
        write!(
            svg,
            "<rect width=\"{dimension}\" height=\"{dimension}\" fill=\"white\"/>"
        )
        .map_err(|_| CryptoError::Format)?;
        svg.push_str("<g fill=\"black\">");
        for (y, row) in self.rows.iter().enumerate() {
            for (x, dark) in row.iter().enumerate() {
                if *dark {
                    let px = (x + QUIET_ZONE) * 8;
                    let py = (y + QUIET_ZONE) * 8;
                    write!(
                        svg,
                        "<rect x=\"{px}\" y=\"{py}\" width=\"8\" height=\"8\"/>"
                    )
                    .map_err(|_| CryptoError::Format)?;
                }
            }
        }
        svg.push_str("</g></svg>");
        Ok(svg)
    }

    fn blank() -> Result<Self> {
        if SIZE != 33 {
            return Err(CryptoError::Format);
        }
        Ok(Self {
            rows: vec![vec![false; SIZE]; SIZE],
            function: vec![vec![false; SIZE]; SIZE],
            mask: 0,
        })
    }

    fn get(&self, x: usize, y: usize) -> Result<bool> {
        self.is_dark(x, y).ok_or(CryptoError::Format)
    }

    fn is_function(&self, x: usize, y: usize) -> Result<bool> {
        self.function
            .get(y)
            .and_then(|row| row.get(x))
            .copied()
            .ok_or(CryptoError::Format)
    }

    fn set(&mut self, x: usize, y: usize, dark: bool, function: bool) -> Result<()> {
        let cell = self
            .rows
            .get_mut(y)
            .and_then(|row| row.get_mut(x))
            .ok_or(CryptoError::Format)?;
        *cell = dark;
        if function {
            let marker = self
                .function
                .get_mut(y)
                .and_then(|row| row.get_mut(x))
                .ok_or(CryptoError::Format)?;
            *marker = true;
        }
        Ok(())
    }

    fn set_signed(&mut self, x: isize, y: isize, dark: bool) -> Result<()> {
        if x < 0 || y < 0 {
            return Ok(());
        }
        let x = usize::try_from(x).map_err(|_| CryptoError::Format)?;
        let y = usize::try_from(y).map_err(|_| CryptoError::Format)?;
        if x >= SIZE || y >= SIZE {
            return Ok(());
        }
        self.set(x, y, dark, true)
    }

    fn draw_function_patterns(&mut self) -> Result<()> {
        for (x, y) in [(0_isize, 0_isize), (26, 0), (0, 26)] {
            self.draw_finder(x, y)?;
        }
        for index in 8..=24 {
            self.set(index, 6, index % 2 == 0, true)?;
            self.set(6, index, index % 2 == 0, true)?;
        }
        for dy in -2_isize..=2 {
            for dx in -2_isize..=2 {
                let dark = dx.abs() == 2 || dy.abs() == 2 || (dx == 0 && dy == 0);
                self.set_signed(26 + dx, 26 + dy, dark)?;
            }
        }
        self.draw_format_bits(0)
    }

    fn draw_finder(&mut self, x: isize, y: isize) -> Result<()> {
        for dy in -1_isize..=7 {
            for dx in -1_isize..=7 {
                let inside = (0..=6).contains(&dx) && (0..=6).contains(&dy);
                let dark = inside
                    && (dx == 0
                        || dx == 6
                        || dy == 0
                        || dy == 6
                        || ((2..=4).contains(&dx) && (2..=4).contains(&dy)));
                self.set_signed(x + dx, y + dy, dark)?;
            }
        }
        Ok(())
    }

    fn draw_format_bits(&mut self, mask: u8) -> Result<()> {
        self.mask = mask;
        let data = (1_u16 << 3) | u16::from(mask);
        let mut remainder = data;
        for _ in 0..10 {
            remainder = (remainder << 1) ^ ((remainder >> 9) * 0x537);
        }
        let bits = ((data << 10) | remainder) ^ 0x5412;
        let bit = |index: usize| -> Result<bool> {
            if index >= 15 {
                return Err(CryptoError::Format);
            }
            Ok(((bits >> index) & 1) != 0)
        };
        for index in 0..=5 {
            self.set(8, index, bit(index)?, true)?;
        }
        self.set(8, 7, bit(6)?, true)?;
        self.set(8, 8, bit(7)?, true)?;
        self.set(7, 8, bit(8)?, true)?;
        for index in 9..15 {
            self.set(14 - index, 8, bit(index)?, true)?;
        }
        for index in 0..8 {
            self.set(SIZE - 1 - index, 8, bit(index)?, true)?;
        }
        for index in 8..15 {
            self.set(8, SIZE - 15 + index, bit(index)?, true)?;
        }
        self.set(8, SIZE - 8, true, true)
    }

    fn place_data(&mut self, codewords: &[u8]) -> Result<()> {
        let mut bit_index = 0_usize;
        let mut right = SIZE - 1;
        loop {
            if right == 6 {
                right = 5;
            }
            for vertical in 0..SIZE {
                let upward = ((right + 1) & 2) == 0;
                let y = if upward {
                    SIZE - 1 - vertical
                } else {
                    vertical
                };
                for column in 0..2 {
                    let x = right.checked_sub(column).ok_or(CryptoError::Format)?;
                    if self.is_function(x, y)? {
                        continue;
                    }
                    let byte = codewords.get(bit_index / 8).copied().unwrap_or(0);
                    let shift = 7 - (bit_index % 8);
                    let dark = ((byte >> shift) & 1) != 0;
                    self.set(x, y, dark, false)?;
                    bit_index = bit_index.checked_add(1).ok_or(CryptoError::Limit)?;
                }
            }
            if right <= 1 {
                break;
            }
            right -= 2;
        }
        if bit_index != 807 {
            return Err(CryptoError::Format);
        }
        Ok(())
    }

    fn apply_mask(&mut self, mask: u8) -> Result<()> {
        for y in 0..SIZE {
            for x in 0..SIZE {
                if !self.is_function(x, y)? && mask_bit(mask, x, y)? {
                    let dark = self.get(x, y)?;
                    self.set(x, y, !dark, false)?;
                }
            }
        }
        Ok(())
    }

    fn penalty(&self) -> Result<u64> {
        let mut score = 0_u64;
        for y in 0..SIZE {
            score = score
                .checked_add(self.line_penalty((0..SIZE).map(|x| (x, y)).collect())?)
                .ok_or(CryptoError::Limit)?;
        }
        for x in 0..SIZE {
            score = score
                .checked_add(self.line_penalty((0..SIZE).map(|y| (x, y)).collect())?)
                .ok_or(CryptoError::Limit)?;
        }
        for y in 0..SIZE - 1 {
            for x in 0..SIZE - 1 {
                let color = self.get(x, y)?;
                if self.get(x + 1, y)? == color
                    && self.get(x, y + 1)? == color
                    && self.get(x + 1, y + 1)? == color
                {
                    score = score.checked_add(3).ok_or(CryptoError::Limit)?;
                }
            }
        }
        let dark = self.rows.iter().flatten().filter(|value| **value).count() as u64;
        let total = (SIZE * SIZE) as u64;
        let deviation = dark * 20 > total * 10;
        let difference = if deviation {
            dark * 20 - total * 10
        } else {
            total * 10 - dark * 20
        };
        let balance = difference.div_ceil(total).saturating_sub(1);
        score.checked_add(balance * 10).ok_or(CryptoError::Limit)
    }

    fn line_penalty(&self, line: Vec<(usize, usize)>) -> Result<u64> {
        let mut score = 0_u64;
        let (first_x, first_y) = *line.first().ok_or(CryptoError::Format)?;
        let mut run_color = self.get(first_x, first_y)?;
        let mut run = 0_u64;
        for (x, y) in &line {
            let color = self.get(*x, *y)?;
            if color == run_color {
                run += 1;
            } else {
                if run >= 5 {
                    score += run - 2;
                }
                run_color = color;
                run = 1;
            }
        }
        if run >= 5 {
            score += run - 2;
        }
        let pattern_a = [
            true, false, true, true, true, false, true, false, false, false, false,
        ];
        let pattern_b = [
            false, false, false, false, true, false, true, true, true, false, true,
        ];
        for start in 0..=line.len().saturating_sub(11) {
            let end = start.checked_add(11).ok_or(CryptoError::Limit)?;
            let mut values = Vec::with_capacity(11);
            for (x, y) in line.get(start..end).ok_or(CryptoError::Format)? {
                values.push(self.get(*x, *y)?);
            }
            if values == pattern_a || values == pattern_b {
                score += 40;
            }
        }
        Ok(score)
    }
}

fn mask_bit(mask: u8, x: usize, y: usize) -> Result<bool> {
    match mask {
        0 => Ok((x + y).is_multiple_of(2)),
        1 => Ok(y.is_multiple_of(2)),
        2 => Ok(x.is_multiple_of(3)),
        3 => Ok((x + y).is_multiple_of(3)),
        4 => Ok((x / 2 + y / 3).is_multiple_of(2)),
        5 => Ok((x * y) % 2 + (x * y) % 3 == 0),
        6 => Ok(((x * y) % 2 + (x * y) % 3).is_multiple_of(2)),
        7 => Ok(((x + y) % 2 + (x * y) % 3).is_multiple_of(2)),
        _ => Err(CryptoError::Format),
    }
}

fn encode_codewords(payload: &[u8]) -> Result<Vec<u8>> {
    let mut bits = Vec::new();
    append_bits(&mut bits, 0b0100, 4)?;
    append_bits(
        &mut bits,
        u16::try_from(payload.len()).map_err(|_| CryptoError::Limit)?,
        8,
    )?;
    for byte in payload {
        append_bits(&mut bits, u16::from(*byte), 8)?;
    }
    let capacity = DATA_CODEWORDS * 8;
    let terminator = 4.min(capacity.checked_sub(bits.len()).ok_or(CryptoError::Limit)?);
    append_bits(
        &mut bits,
        0,
        u16::try_from(terminator).map_err(|_| CryptoError::Limit)?,
    )?;
    while bits.len() % 8 != 0 {
        bits.push(false);
    }
    let mut data = Vec::with_capacity(DATA_CODEWORDS);
    for chunk in bits.chunks(8) {
        let mut byte = 0_u8;
        for bit in chunk {
            byte = (byte << 1) | u8::from(*bit);
        }
        data.push(byte);
    }
    let mut pad = true;
    while data.len() < DATA_CODEWORDS {
        data.push(if pad { 0xec } else { 0x11 });
        pad = !pad;
    }
    let ecc = reed_solomon(&data)?;
    data.extend_from_slice(&ecc);
    Ok(data)
}

fn append_bits(bits: &mut Vec<bool>, value: u16, count: u16) -> Result<()> {
    if count > 16 {
        return Err(CryptoError::Limit);
    }
    for shift in (0..count).rev() {
        bits.push(((value >> shift) & 1) != 0);
    }
    Ok(())
}

fn gf_mul(mut x: u8, mut y: u8) -> u8 {
    let mut result = 0_u8;
    for _ in 0..8 {
        if y & 1 != 0 {
            result ^= x;
        }
        let high = x & 0x80;
        x <<= 1;
        if high != 0 {
            x ^= 0x1d;
        }
        y >>= 1;
    }
    result
}

fn reed_solomon(data: &[u8]) -> Result<Vec<u8>> {
    let mut generator = vec![1_u8];
    let mut root = 1_u8;
    for _ in 0..EC_CODEWORDS {
        let mut next = vec![0_u8; generator.len() + 1];
        for (index, coefficient) in generator.iter().enumerate() {
            let left = next.get_mut(index).ok_or(CryptoError::Format)?;
            *left ^= coefficient;
            let right = next.get_mut(index + 1).ok_or(CryptoError::Format)?;
            *right ^= gf_mul(*coefficient, root);
        }
        generator = next;
        root = gf_mul(root, 2);
    }
    let mut work = data.to_vec();
    work.resize(data.len() + EC_CODEWORDS, 0);
    for index in 0..data.len() {
        let factor = *work.get(index).ok_or(CryptoError::Format)?;
        if factor == 0 {
            continue;
        }
        for (offset, coefficient) in generator.iter().enumerate() {
            let target = index.checked_add(offset).ok_or(CryptoError::Format)?;
            let cell = work.get_mut(target).ok_or(CryptoError::Format)?;
            *cell ^= gf_mul(*coefficient, factor);
        }
    }
    Ok(work.get(data.len()..).ok_or(CryptoError::Format)?.to_vec())
}
