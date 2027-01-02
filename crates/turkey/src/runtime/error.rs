use core::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    BadTag,
    InvalidSignature,
    InvalidKey,
    LowOrderPoint,
    InvalidInput,
    BufferTooSmall,
    UnsupportedCpu,
    OsEntropy,
    OsLockFailed,
    SelfTest,
    Internal,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::BadTag => "authentication tag verification failed",
            Self::InvalidSignature => "signature verification failed",
            Self::InvalidKey => "invalid key",
            Self::LowOrderPoint => "low-order curve point",
            Self::InvalidInput => "invalid input",
            Self::BufferTooSmall => "buffer or workspace too small",
            Self::UnsupportedCpu => "CPU lacks required baseline instruction set",
            Self::OsEntropy => "OS entropy source failed",
            Self::OsLockFailed => "OS memory lock or protection failed",
            Self::SelfTest => "library self-test failed",
            Self::Internal => "internal consistency check failed",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for Error {}
