/// Errors of this crate.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A key is not 32 bytes long.
    #[error("invalid key length: expected 32 bytes, got {0}")]
    InvalidKeyLength(usize),
    /// An IV or nonce is not 16 bytes long.
    #[error("invalid IV length: expected 16 bytes, got {0}")]
    InvalidIvLength(usize),
    /// CBC ciphertext whose length is not a multiple of the block size.
    #[error("invalid ciphertext length {0}: not a multiple of 16")]
    InvalidCiphertextLength(usize),
    /// PKCS#7 padding check failed: wrong key or corrupted data.
    #[error("invalid padding: wrong key or corrupted data")]
    InvalidPadding,
    /// The data ended before a complete header, nonce or block.
    #[error("unexpected end of data: {0}")]
    UnexpectedEof(&'static str),
    /// A file header is malformed.
    #[error("invalid header: {0}")]
    InvalidHeader(String),
    /// An encrypted text is not `iv.data`.
    #[error("invalid encrypted text: expected `iv.data` in base64url")]
    InvalidTextFormat,
    /// Invalid base64 or base64url.
    #[error("invalid base64: {0}")]
    Base64(#[from] base64::DecodeError),
    /// Decrypted text or infos are not UTF-8.
    #[error("decrypted data is not valid UTF-8")]
    InvalidUtf8,
    /// The operating system random generator failed.
    #[error("random generator failed: {0}")]
    Random(String),
    /// I/O error of an underlying reader or writer.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Result type of this crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;

impl From<Error> for std::io::Error {
    fn from(error: Error) -> Self {
        match error {
            Error::Io(error) => error,
            Error::UnexpectedEof(_) => {
                std::io::Error::new(std::io::ErrorKind::UnexpectedEof, error)
            }
            other => std::io::Error::new(std::io::ErrorKind::InvalidData, other),
        }
    }
}

impl From<getrandom::Error> for Error {
    fn from(error: getrandom::Error) -> Self {
        Error::Random(error.to_string())
    }
}
