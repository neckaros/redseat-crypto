/// Why something of the second version can't be read or written. [`Error::name`] gives the
/// names of the format, the same in every implementation.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Not in the second version: no magic bytes, no `v2.` or `h2.` prefix.
    #[error("not encrypted in the second version of the format")]
    NotEncryptedV2,
    /// Written by a later version: the app must be updated.
    #[error("unsupported: {0}")]
    Unsupported(&'static str),
    /// A length, an order, a limit or an encoding breaks the rules of the format.
    #[error("invalid format: {0}")]
    InvalidFormat(&'static str),
    /// Argon2id parameters out of the limits: refused before they are used.
    #[error("the password parameters are out of the limits")]
    KdfLimits,
    /// The passphrase isn't the one of this keyring or backup.
    #[error("wrong passphrase")]
    WrongPassphrase,
    /// No key with this key id.
    #[error("no key for this data")]
    WrongKey,
    /// The object is another one than expected.
    #[error("another object than expected")]
    WrongObject,
    /// The data was changed, or isn't what it is said to be.
    #[error("damaged data")]
    Damaged,
    /// The data stops before its end.
    #[error("the data stops before its end")]
    Truncated,
    /// A keyring older than what the device remembers.
    #[error("the keyring is older than the one known")]
    Rollback,
    /// The recovery key has a typing mistake, or isn't one.
    #[error("invalid recovery key")]
    InvalidRecoveryKey,
    /// Not enough memory to check a passphrase.
    #[error("not enough memory to check the passphrase")]
    OutOfMemory,
    /// The operating system's random generator failed.
    #[error("random generator failed: {0}")]
    Random(String),
    /// I/O error of an underlying reader or writer.
    #[error(transparent)]
    Io(std::io::Error),
}

/// Result type of this module.
pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    /// The name of this error in the format.
    pub fn name(&self) -> &'static str {
        match self {
            Error::NotEncryptedV2 => "NotEncryptedV2",
            Error::Unsupported(_) => "Unsupported",
            Error::InvalidFormat(_) => "InvalidFormat",
            Error::KdfLimits => "KdfLimits",
            Error::WrongPassphrase => "WrongPassphrase",
            Error::WrongKey => "WrongKey",
            Error::WrongObject => "WrongObject",
            Error::Damaged => "Damaged",
            Error::Truncated => "Truncated",
            Error::Rollback => "Rollback",
            Error::InvalidRecoveryKey => "InvalidRecoveryKey",
            Error::OutOfMemory => "OutOfMemory",
            Error::Random(_) => "Random",
            Error::Io(_) => "Io",
        }
    }
}

impl From<Error> for std::io::Error {
    fn from(error: Error) -> Self {
        match error {
            Error::Io(error) => error,
            Error::Truncated => std::io::Error::new(std::io::ErrorKind::UnexpectedEof, error),
            other => std::io::Error::new(std::io::ErrorKind::InvalidData, other),
        }
    }
}

/// An error of this module that went through a reader or a writer comes back as it was.
impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        error.downcast::<Error>().unwrap_or_else(Error::Io)
    }
}

impl From<getrandom::Error> for Error {
    fn from(error: getrandom::Error) -> Self {
        Error::Random(error.to_string())
    }
}
