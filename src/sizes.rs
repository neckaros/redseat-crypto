//! Encrypted size calculations.

use crate::header::HEADER_SIZE;

/// Nonce prefix of CTR files.
pub const CTR_NONCE_SIZE: u64 = 16;

/// Length of PKCS#7-padded CBC ciphertext for `value` plaintext bytes: the next
/// multiple of 16, plus a full block when `value` already is one (0 gives 16).
///
/// Same results as the server's `ceil_to_multiple_of_16`.
pub fn ceil_to_multiple_of_16(value: usize) -> usize {
    (value / 16).saturating_add(1).saturating_mul(16)
}

/// [`ceil_to_multiple_of_16`] for `u64` sizes.
pub fn cbc_encrypted_size(plaintext_size: u64) -> u64 {
    (plaintext_size / 16).saturating_add(1).saturating_mul(16)
}

/// Size of a CBC media file written by [`crate::FileEncryptor`] (and the server):
/// the 312-byte header, then the padded thumb, infos and file data. A part of
/// size 0 takes no bytes at all.
pub fn estimated_encrypted_size(
    unencrypted_file_size: u64,
    unencrypted_thumb_size: u64,
    unencrypted_infos_size: u64,
) -> u64 {
    let part = |size: u64| {
        if size == 0 {
            0
        } else {
            cbc_encrypted_size(size)
        }
    };
    (HEADER_SIZE as u64)
        .saturating_add(part(unencrypted_thumb_size))
        .saturating_add(part(unencrypted_infos_size))
        .saturating_add(part(unencrypted_file_size))
}

/// Size of a CTR file: the plaintext plus the 16-byte nonce.
pub fn ctr_encrypted_size(plaintext_size: u64) -> u64 {
    plaintext_size.saturating_add(CTR_NONCE_SIZE)
}

/// Plaintext size of a CTR file of `encrypted_size` bytes.
pub fn ctr_plaintext_size(encrypted_size: u64) -> u64 {
    encrypted_size.saturating_sub(CTR_NONCE_SIZE)
}
