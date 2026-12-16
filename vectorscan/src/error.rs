// Numeric status codes are part of the public hs_common.h contract.
use thiserror::Error;

/// Hyperscan Error Codes
#[derive(Debug, Error)]
pub enum Error {
    #[error("Pattern expression contains NUL byte")]
    Nul(#[from] std::ffi::NulError),

    #[error("Error originating from Hyperscan API")]
    Hyperscan(HyperscanErrorCode, i32),

    #[error("Pattern compilation failed, {0} at {1}")]
    HyperscanCompile(String, i32),
}

#[derive(Debug, PartialEq, Eq)]
pub enum HyperscanErrorCode {
    /// A parameter passed to this function was invalid.
    ///
    /// This error is only returned in cases where the function can
    /// detect an invalid parameter it cannot be relied upon to detect
    /// (for example) pointers to freed memory or other invalid data.
    Invalid,

    /// A memory allocation failed.
    Nomem,

    /// The engine was terminated by callback.
    ///
    ///  This return value indicates that the target buffer was
    ///  partially scanned, but that the callback function requested
    ///  that scanning cease after a match was located.
    ScanTerminated,

    /// The pattern compiler failed, and the hs_compile_error_t should
    /// be inspected for more detail.
    CompilerError,

    /// The given database was built for a different version of Hyperscan.
    DbVersionError,

    /// The given database was built for a different platform (i.e., CPU type).
    DbPlatformError,

    /// The given database was built for a different mode of
    /// operation. This error is returned when streaming calls are
    /// used with a block or vectored database and vice versa.
    DbModeError,

    /// A parameter passed to this function was not correctly aligned.
    BadAlign,

    /// The memory allocator (either malloc() or the allocator set
    /// with hs_set_allocator()) did not correctly return memory
    /// suitably aligned for the largest representable data type on
    /// this platform.
    BadAlloc,

    /// The scratch region was already in use.
    ///
    /// s error is returned when Hyperscan is able to detect that the
    /// scratch region given is already in use by another Hyperscan
    /// API call.
    ///
    /// A separate scratch region, allocated with hs_alloc_scratch()
    /// or hs_clone_scratch(), is required for every concurrent caller
    /// of the Hyperscan API.
    ///
    /// For example, this error might be returned when hs_scan() has
    /// been called inside a callback delivered by a
    /// currently-executing hs_scan() call using the same scratch
    /// region.
    ///
    /// Note: Not all concurrent uses of scratch regions may be
    /// detected. This error is intended as a best-effort debugging
    /// tool, not a guarantee.
    ScratchInUse,

    /// Unsupported CPU architecture.
    ///
    /// This error is returned when Hyperscan is able to detect that
    /// the current system does not support the required instruction
    /// set.
    ///
    /// At a minimum, Hyperscan requires Supplemental Streaming SIMD
    /// Extensions 3 (SSSE3).
    ArchError,

    /// Provided buffer was too small.
    ///
    /// This error indicates that there was insufficient space in the
    /// buffer. The call should be repeated with a larger provided
    /// buffer.
    ///
    /// Note: in this situation, it is normal for the amount of space
    /// required to be returned in the same manner as the used space
    /// would have been returned if the call was successful.
    InsufficientSpace,

    /// Unexpected internal error.
    ///
    /// This error indicates that there was unexpected matching
    /// behaviors. This could be related to invalid usage of stream
    /// and scratch space or invalid memory operations by users.
    UnknownError,

    UnknownErrorCode,
}

impl From<i32> for HyperscanErrorCode {
    fn from(err: i32) -> Self {
        match err {
            -1 => Self::Invalid,
            -2 => Self::Nomem,
            -3 => Self::ScanTerminated,
            -4 => Self::CompilerError,
            -5 => Self::DbVersionError,
            -6 => Self::DbPlatformError,
            -7 => Self::DbModeError,
            -8 => Self::BadAlign,
            -9 => Self::BadAlloc,
            -10 => Self::ScratchInUse,
            -11 => Self::ArchError,
            -12 => Self::InsufficientSpace,
            -13 => Self::UnknownError,
            _ => Self::UnknownErrorCode,
        }
    }
}

impl From<i32> for Error {
    fn from(err: i32) -> Self {
        Error::Hyperscan(err.into(), err)
    }
}
pub trait AsResult: Sized {
    fn ok(self) -> Result<(), Error>;
}

impl AsResult for i32 {
    fn ok(self) -> Result<(), Error> {
        if self == 0 {
            Ok(())
        } else {
            Err(self.into())
        }
    }
}
