// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
//! Page-aligned, non-dumpable secret storage.
use std::ptr::NonNull;
use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockError {
    Empty,
    Allocation,
    Lock,
}

impl std::fmt::Display for LockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for LockError {}

pub struct LockedKeyPage {
    ptr: NonNull<u8>,
    len: usize,
    bytes: usize,
}

impl LockedKeyPage {
    pub fn new(secret: &[u8]) -> Result<Self, LockError> {
        if secret.is_empty() {
            return Err(LockError::Empty);
        }
        let page = page_size();
        let pages = secret
            .len()
            .checked_add(page - 1)
            .ok_or(LockError::Allocation)?
            / page;
        let bytes = pages.checked_mul(page).ok_or(LockError::Allocation)?;
        let mut locked = Self {
            ptr: allocate(bytes)?,
            len: secret.len(),
            bytes,
        };
        locked.as_mut_slice().copy_from_slice(secret);
        if let Err(error) = locked.lock() {
            locked.as_mut_slice().zeroize();
            locked.release();
            return Err(error);
        }
        Ok(locked)
    }

    pub fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }

    #[cfg(unix)]
    fn lock(&mut self) -> Result<(), LockError> {
        if unsafe { libc::mlock(self.ptr.as_ptr().cast(), self.bytes) } != 0 {
            return Err(LockError::Lock);
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        unsafe {
            libc::madvise(self.ptr.as_ptr().cast(), self.bytes, libc::MADV_DONTDUMP);
        }
        Ok(())
    }

    #[cfg(windows)]
    fn lock(&mut self) -> Result<(), LockError> {
        let ok = unsafe {
            windows_sys::Win32::System::Memory::VirtualLock(self.ptr.as_ptr().cast(), self.bytes)
        };
        if ok == 0 {
            Err(LockError::Lock)
        } else {
            Ok(())
        }
    }

    #[cfg(unix)]
    fn unlock(&self) {
        unsafe {
            libc::munlock(self.ptr.as_ptr().cast(), self.bytes);
        }
    }

    #[cfg(windows)]
    fn unlock(&self) {
        unsafe {
            windows_sys::Win32::System::Memory::VirtualUnlock(self.ptr.as_ptr().cast(), self.bytes);
        }
    }

    #[cfg(unix)]
    fn release(&mut self) {
        unsafe {
            libc::free(self.ptr.as_ptr().cast());
        }
    }

    #[cfg(windows)]
    fn release(&mut self) {
        unsafe {
            windows_sys::Win32::System::Memory::VirtualFree(
                self.ptr.as_ptr().cast(),
                0,
                windows_sys::Win32::System::Memory::MEM_RELEASE,
            );
        }
    }
}

unsafe impl Send for LockedKeyPage {}
unsafe impl Sync for LockedKeyPage {}

impl Drop for LockedKeyPage {
    fn drop(&mut self) {
        self.as_mut_slice().zeroize();
        self.unlock();
        self.release();
    }
}

#[cfg(unix)]
fn page_size() -> usize {
    let value = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(value)
        .ok()
        .filter(|size| *size >= 4096)
        .unwrap_or(4096)
}

#[cfg(windows)]
fn page_size() -> usize {
    4096
}

#[cfg(unix)]
fn allocate(bytes: usize) -> Result<NonNull<u8>, LockError> {
    let mut pointer = std::ptr::null_mut();
    if unsafe { libc::posix_memalign(&mut pointer, page_size(), bytes) } != 0 {
        return Err(LockError::Allocation);
    }
    unsafe {
        pointer.write_bytes(0, bytes);
    }
    NonNull::new(pointer.cast()).ok_or(LockError::Allocation)
}

#[cfg(windows)]
fn allocate(bytes: usize) -> Result<NonNull<u8>, LockError> {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc,
    };
    let pointer = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            bytes,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    NonNull::new(pointer.cast()).ok_or(LockError::Allocation)
}
