// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
#![forbid(unsafe_code)]

mod aead;
mod error;
mod header;
mod qr;
mod recovery;

pub use aead::{
    FRAME_AAD_DOMAIN, FRAME_PLAINTEXT_SIZE, FRAME_TAG_SIZE, FrameCipher, frame_aad, open_blob,
    open_frame, seal_blob, seal_frame,
};
pub use error::{CryptoError, Result};
pub use header::{
    EpochKeyring, HEADER_SIZE, Header, KdfCosts, MAX_SLOTS, NewSlot, SlotDescriptor, SlotInput,
    SlotKind, UnlockedHeader,
};
pub use qr::QrMatrix;
pub use recovery::{RecoveryKit, RecoveryPayload};
