// noise_sv2 encrypts and decrypts in place through the `aead::Buffer`
// trait, which the crate only meets with a `Vec`.  This window over a
// caller-owned array lets the AEAD run directly in the caller's memory.

use noise_sv2::{AeadBuffer, AeadError};

pub(crate) struct SliceBuf<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> SliceBuf<'a> {
    /// The first `len` bytes of `buf` are the contents; the rest is room to
    /// grow (an AEAD tag on encryption).
    pub(crate) fn new(buf: &'a mut [u8], len: usize) -> Self {
        debug_assert!(len <= buf.len());
        Self { buf, len }
    }
}

impl AsRef<[u8]> for SliceBuf<'_> {
    fn as_ref(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl AsMut<[u8]> for SliceBuf<'_> {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.buf[..self.len]
    }
}

impl AeadBuffer for SliceBuf<'_> {
    fn extend_from_slice(&mut self, other: &[u8]) -> Result<(), AeadError> {
        let end = self.len.checked_add(other.len()).ok_or(AeadError)?;
        if end > self.buf.len() {
            return Err(AeadError);
        }
        self.buf[self.len..end].copy_from_slice(other);
        self.len = end;
        Ok(())
    }

    fn truncate(&mut self, len: usize) {
        if len < self.len {
            self.len = len;
        }
    }
}
