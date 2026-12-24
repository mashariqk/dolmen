// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use serde::{Deserialize, Serialize};

use crate::chunk::ChunkCodec;
use crate::error::{FormatError, Result};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Extent {
    pub logical_end: u64,
    pub chunk_id: [u8; 32],
    pub pack_path: String,
    pub codec: ChunkCodec,
    pub chunk_length: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtentSlice {
    pub file_offset: u64,
    pub pack_path: String,
    pub chunk_id: [u8; 32],
    pub codec: ChunkCodec,
    pub chunk_offset: u64,
    pub length: u64,
}

#[derive(Debug, Clone)]
pub struct SeekTable {
    file_size: u64,
    extents: Vec<Extent>,
}

impl SeekTable {
    pub fn new(file_size: u64, extents: Vec<Extent>) -> Result<Self> {
        let mut previous = 0_u64;
        for extent in &extents {
            if extent.logical_end <= previous || extent.chunk_length == 0 {
                return Err(FormatError::InvalidEncoding);
            }
            let expected = previous
                .checked_add(extent.chunk_length)
                .ok_or(FormatError::Range)?;
            if expected != extent.logical_end {
                return Err(FormatError::InvalidEncoding);
            }
            previous = extent.logical_end;
        }
        if previous != file_size || (file_size == 0) != extents.is_empty() {
            return Err(FormatError::InvalidEncoding);
        }
        Ok(Self { file_size, extents })
    }

    pub fn file_size(&self) -> u64 {
        self.file_size
    }

    pub fn extents(&self) -> &[Extent] {
        &self.extents
    }

    pub fn locate(&self, offset: u64, length: u64) -> Result<Vec<ExtentSlice>> {
        let end = offset.checked_add(length).ok_or(FormatError::Range)?;
        if end > self.file_size || offset > end {
            return Err(FormatError::Range);
        }
        if length == 0 {
            return Ok(Vec::new());
        }
        let mut index = self
            .extents
            .partition_point(|extent| extent.logical_end <= offset);
        let mut cursor = offset;
        let mut result = Vec::new();
        while cursor < end {
            let extent = self.extents.get(index).ok_or(FormatError::Range)?;
            let extent_start = extent
                .logical_end
                .checked_sub(extent.chunk_length)
                .ok_or(FormatError::InvalidEncoding)?;
            let chunk_offset = cursor.checked_sub(extent_start).ok_or(FormatError::Range)?;
            let available = extent
                .chunk_length
                .checked_sub(chunk_offset)
                .ok_or(FormatError::Range)?;
            let take = available.min(end - cursor);
            result.push(ExtentSlice {
                file_offset: cursor,
                pack_path: extent.pack_path.clone(),
                chunk_id: extent.chunk_id,
                codec: extent.codec,
                chunk_offset,
                length: take,
            });
            cursor = cursor.checked_add(take).ok_or(FormatError::Range)?;
            index = index.checked_add(1).ok_or(FormatError::Range)?;
        }
        Ok(result)
    }
}
