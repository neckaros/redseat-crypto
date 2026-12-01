#[derive(Debug)]
pub enum RsError { CryptError(String), Io(std::io::Error), Pad(String) }
pub type RsResult<T> = Result<T, RsError>;
impl From<std::io::Error> for RsError { fn from(e: std::io::Error) -> Self { RsError::Io(e) } }
impl From<aes::cipher::inout::PadError> for RsError { fn from(e: aes::cipher::inout::PadError) -> Self { RsError::Pad(format!("{e:?}")) } }
