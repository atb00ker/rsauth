//! Encrypted files (ADR-023): chunks of 64 KiB, each sealed on its own, so a large file is
//! uploaded, downloaded, and read from the middle without holding all of it in memory.
//!
//! Layout: `RSF1`, a random 32-byte salt, then the chunks, each followed by its tag. The key is
//! derived from the data key and the salt. A chunk's nonce holds its index and whether it is the
//! last one, so chunks cannot be moved, repeated, or cut off.

use zeroize::Zeroizing;

use crate::error::VaultError;
use crate::frame::frame;
use crate::key::{DataKey, NONCE_BYTES, TAG_BYTES, hkdf};
use crate::keys::Keys;
use crate::{Random, random};

const MAGIC: &[u8; 4] = b"RSF1";
const SALT_BYTES: usize = 32;
const FILE: &str = "rsauth/vault/file/v1";

/// Bytes in front of the first chunk.
pub const FILE_HEADER_BYTES: usize = MAGIC.len() + SALT_BYTES;
/// Plaintext bytes of every chunk but the last, which may be shorter.
pub const FILE_CHUNK_BYTES: usize = 64 * 1024;
/// Bytes of a full chunk once sealed.
pub const SEALED_CHUNK_BYTES: usize = FILE_CHUNK_BYTES + TAG_BYTES;

/// The size of a file of `size` bytes once sealed. An empty file has one empty chunk.
pub fn sealed_size(size: u64) -> u64 {
    let chunks = size.div_ceil(FILE_CHUNK_BYTES as u64).max(1);
    size + FILE_HEADER_BYTES as u64 + chunks * TAG_BYTES as u64
}

/// The key and the associated data that every chunk of one file shares.
struct FileKey {
    key: DataKey,
    aad: Vec<u8>,
}

impl FileKey {
    fn new(keys: &Keys, label: &str, id: &str, salt: &[u8]) -> Self {
        let kid = keys.kid().to_string();
        Self {
            key: DataKey::new(*hkdf(keys.key().bytes(), Some(salt), FILE)),
            aad: frame(label, &[kid.as_bytes(), id.as_bytes()]),
        }
    }
}

fn nonce(index: u64, last: bool) -> [u8; NONCE_BYTES] {
    let mut nonce = [0u8; NONCE_BYTES];
    nonce[..8].copy_from_slice(&index.to_be_bytes());
    nonce[8] = u8::from(last);
    nonce
}

/// Seals one file, chunk by chunk in order ([`Keys::file_sealer`]).
pub struct FileSealer {
    file: FileKey,
    header: [u8; FILE_HEADER_BYTES],
    index: u64,
    finished: bool,
}

impl FileSealer {
    /// The first bytes of the sealed file.
    pub fn header(&self) -> &[u8; FILE_HEADER_BYTES] {
        &self.header
    }

    /// Seals the next chunk: exactly [`FILE_CHUNK_BYTES`], or up to that many when `last`.
    pub fn seal(&mut self, chunk: &[u8], last: bool) -> Result<Vec<u8>, VaultError> {
        if self.finished {
            return Err(VaultError::invalid("the last chunk was already sealed"));
        }
        if chunk.len() > FILE_CHUNK_BYTES || (!last && chunk.len() != FILE_CHUNK_BYTES) {
            return Err(VaultError::invalid(format!(
                "every chunk but the last must be {FILE_CHUNK_BYTES} bytes"
            )));
        }
        if last && chunk.is_empty() && self.index > 0 {
            return Err(VaultError::invalid("only an empty file has an empty chunk"));
        }
        let sealed = self
            .file
            .key
            .seal_at(&nonce(self.index, last), chunk, &self.file.aad)?;
        self.index += 1;
        self.finished = last;
        Ok(sealed)
    }
}

impl std::fmt::Debug for FileSealer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FileSealer")
            .field("index", &self.index)
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

/// Opens the chunks of one sealed file in any order ([`Keys::file_opener`]).
pub struct FileOpener {
    file: FileKey,
    chunks: u64,
    size: u64,
}

impl FileOpener {
    /// How many chunks the file has.
    pub fn chunks(&self) -> u64 {
        self.chunks
    }

    /// The size of the file once opened.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Opens chunk `index`: [`SEALED_CHUNK_BYTES`] from byte [`FILE_HEADER_BYTES`] plus `index`
    /// times [`SEALED_CHUNK_BYTES`], fewer for the last one. A file that was cut off or extended
    /// fails at its last chunk, so a whole file is genuine only once that one opened.
    pub fn open(&self, index: u64, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        if index >= self.chunks {
            return Err(VaultError::invalid("the file has no such chunk"));
        }
        let last = index + 1 == self.chunks;
        self.file
            .key
            .open(&nonce(index, last), sealed, &self.file.aad)
    }
}

impl std::fmt::Debug for FileOpener {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FileOpener")
            .field("chunks", &self.chunks)
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

impl Keys {
    /// Starts sealing file `id`. `label` names the application's format, for example
    /// `my-app/file/v1`.
    pub fn file_sealer(&self, source: &mut dyn Random, label: &str, id: &str) -> FileSealer {
        let salt: [u8; SALT_BYTES] = random(source);
        let mut header = [0u8; FILE_HEADER_BYTES];
        header[..MAGIC.len()].copy_from_slice(MAGIC);
        header[MAGIC.len()..].copy_from_slice(&salt);
        FileSealer {
            file: FileKey::new(self, label, id, &salt),
            header,
            index: 0,
            finished: false,
        }
    }

    /// Starts opening file `id` from its first [`FILE_HEADER_BYTES`] and its sealed size.
    pub fn file_opener(
        &self,
        label: &str,
        id: &str,
        header: &[u8],
        sealed_size: u64,
    ) -> Result<FileOpener, VaultError> {
        let salt = header
            .strip_prefix(MAGIC)
            .filter(|salt| salt.len() == SALT_BYTES)
            .ok_or(VaultError::Damaged)?;
        let body = sealed_size
            .checked_sub(FILE_HEADER_BYTES as u64)
            .ok_or(VaultError::Damaged)?;
        let chunks = body.div_ceil(SEALED_CHUNK_BYTES as u64);
        let size = chunks
            .checked_mul(TAG_BYTES as u64)
            .and_then(|tags| body.checked_sub(tags))
            .ok_or(VaultError::Damaged)?;
        if chunks == 0 || self::sealed_size(size) != sealed_size {
            return Err(VaultError::Damaged);
        }
        Ok(FileOpener {
            file: FileKey::new(self, label, id, salt),
            chunks,
            size,
        })
    }

    /// Seals a whole file in memory.
    pub fn seal_file(
        &self,
        source: &mut dyn Random,
        label: &str,
        id: &str,
        bytes: &[u8],
    ) -> Result<Vec<u8>, VaultError> {
        let mut sealer = self.file_sealer(source, label, id);
        let mut sealed = sealer.header().to_vec();
        let count = bytes.len().div_ceil(FILE_CHUNK_BYTES).max(1);
        for index in 0..count {
            let start = index * FILE_CHUNK_BYTES;
            let end = bytes.len().min(start + FILE_CHUNK_BYTES);
            sealed.extend(sealer.seal(&bytes[start..end], index + 1 == count)?);
        }
        Ok(sealed)
    }

    /// Opens a whole file in memory.
    pub fn open_file(
        &self,
        label: &str,
        id: &str,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let (header, body) = sealed
            .split_at_checked(FILE_HEADER_BYTES)
            .ok_or(VaultError::Damaged)?;
        let opener = self.file_opener(label, id, header, sealed.len() as u64)?;
        // `size` is below the length of `sealed`, which is in memory already.
        let mut bytes = Zeroizing::new(Vec::with_capacity(sealed.len()));
        for (index, chunk) in (0u64..).zip(body.chunks(SEALED_CHUNK_BYTES)) {
            bytes.extend_from_slice(&opener.open(index, chunk)?);
        }
        Ok(bytes)
    }
}
