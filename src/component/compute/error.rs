use {
    crate::component::{
        bindings::fastly::compute::{http_req, kv_store::KvError, types},
        compute::backend::HealthcheckCreationError,
        trappable::{Trappable, TrappableError, TrappableKvError, TrappableOpenError},
    },
    crate::{
        config::ClientCertError,
        error::{self, HyperErrorKind},
        object_store::{KeyValidationError, KvStoreError, ObjectStoreError},
        wiggle_abi::{DictionaryError, SecretStoreError},
    },
    http::{
        header::{InvalidHeaderName, InvalidHeaderValue, ToStrError},
        method::InvalidMethod,
        status::InvalidStatusCode,
        uri::InvalidUri,
    },
    wasmtime_wasi::ResourceTableError,
};

impl types::Error {
    pub fn with_empty_detail(self) -> http_req::ErrorWithDetail {
        http_req::ErrorWithDetail {
            detail: None,
            error: self,
        }
    }
}

impl From<std::convert::Infallible> for types::Error {
    fn from(_: std::convert::Infallible) -> Self {
        unreachable!()
    }
}

impl From<ClientCertError> for types::Error {
    fn from(_: ClientCertError) -> Self {
        types::Error::GenericError
    }
}

impl From<InvalidStatusCode> for types::Error {
    fn from(_: InvalidStatusCode) -> Self {
        types::Error::InvalidArgument
    }
}

impl From<InvalidHeaderName> for types::Error {
    fn from(_: InvalidHeaderName) -> Self {
        types::Error::GenericError
    }
}

impl From<InvalidHeaderValue> for types::Error {
    fn from(_: InvalidHeaderValue) -> Self {
        types::Error::GenericError
    }
}

impl From<std::str::Utf8Error> for types::Error {
    fn from(_: std::str::Utf8Error) -> Self {
        types::Error::GenericError
    }
}

impl From<std::io::Error> for types::Error {
    fn from(_: std::io::Error) -> Self {
        types::Error::GenericError
    }
}

impl From<ToStrError> for types::Error {
    fn from(_: ToStrError) -> Self {
        types::Error::GenericError
    }
}

impl From<InvalidMethod> for types::Error {
    fn from(_: InvalidMethod) -> Self {
        types::Error::GenericError
    }
}

impl From<InvalidUri> for types::Error {
    fn from(_: InvalidUri) -> Self {
        types::Error::GenericError
    }
}

impl From<std::string::FromUtf8Error> for types::Error {
    fn from(_: std::string::FromUtf8Error) -> Self {
        types::Error::InvalidArgument
    }
}

impl From<wiggle::GuestError> for types::Error {
    fn from(err: wiggle::GuestError) -> Self {
        use wiggle::GuestError::*;
        match err {
            // We may want to expand the FastlyStatus enum to distinguish between more of these
            // values.
            PtrNotAligned { .. }
            | InvalidFlagValue { .. }
            | InvalidEnumValue { .. }
            | PtrOutOfBounds { .. }
            | PtrOverflow
            | InvalidUtf8 { .. }
            | TryFromIntError { .. } => types::Error::InvalidArgument,
            // These errors indicate either a pathological user input or an internal programming
            // error
            SliceLengthsDiffer => types::Error::GenericError,
            // Recursive case: InFunc wraps a GuestError with some context which
            // doesn't determine what sort of FastlyStatus we return.
            InFunc { err, .. } => Self::from(*err),
        }
    }
}

impl From<ObjectStoreError> for TrappableError {
    fn from(err: ObjectStoreError) -> Self {
        use ObjectStoreError::*;
        match err {
            MissingObject | PoisonedLock => Trappable::Trap(err.into()),
            UnknownObjectStore(_) => types::Error::InvalidArgument.into(),
        }
    }
}

impl From<KvStoreError> for TrappableError {
    fn from(err: KvStoreError) -> Self {
        use KvStoreError::*;
        match err {
            Uninitialized => Trappable::Trap(err.into()),
            BadRequest | PreconditionFailed | PayloadTooLarge | InternalError | TooManyRequests => {
                types::Error::InvalidArgument.into()
            }
        }
    }
}

impl From<ResourceTableError> for types::Error {
    fn from(err: ResourceTableError) -> Self {
        panic!("{}", err)
    }
}

impl From<ResourceTableError> for KvError {
    fn from(_: ResourceTableError) -> Self {
        KvError::InternalError
    }
}

impl From<KvStoreError> for TrappableKvError {
    fn from(err: KvStoreError) -> Self {
        use KvStoreError::*;
        Trappable::Error(match err {
            Uninitialized => return Trappable::Trap(err.into()),
            BadRequest => KvError::BadRequest,
            PreconditionFailed => KvError::PreconditionFailed,
            PayloadTooLarge => KvError::PayloadTooLarge,
            InternalError => KvError::InternalError,
            TooManyRequests => KvError::TooManyRequests,
        })
    }
}

impl From<KeyValidationError> for types::Error {
    fn from(_: KeyValidationError) -> Self {
        types::Error::GenericError
    }
}

impl From<KeyValidationError> for KvError {
    fn from(_: KeyValidationError) -> Self {
        KvError::BadRequest
    }
}

impl From<SecretStoreError> for TrappableError {
    fn from(err: SecretStoreError) -> Self {
        use SecretStoreError::*;
        match err {
            UnknownSecretStore(_) | UnknownSecret(_) => Trappable::Trap(err.into()),
            InvalidSecretStoreHandle(_) | InvalidSecretHandle(_) => {
                types::Error::InvalidArgument.into()
            }
        }
    }
}

impl From<DictionaryError> for TrappableError {
    fn from(err: DictionaryError) -> Self {
        use DictionaryError::*;
        match err {
            UnknownDictionaryItem(_) => Trappable::Trap(err.into()),
            UnknownDictionary(_) => types::Error::InvalidArgument.into(),
        }
    }
}

impl From<HealthcheckCreationError> for types::Error {
    fn from(_: HealthcheckCreationError) -> Self {
        types::Error::InvalidArgument
    }
}

impl From<error::Error> for TrappableError {
    fn from(err: error::Error) -> Self {
        use error::Error;
        Trappable::Error(match err {
            Error::BufferLengthError { .. } => types::Error::BufferLen(0),
            Error::InvalidArgument => types::Error::InvalidArgument,
            Error::Unsupported { .. } => types::Error::Unsupported,
            Error::HandleError(err) => return err.into(),
            Error::InvalidStatusCode { .. } => types::Error::InvalidArgument,
            // Map specific kinds of `hyper::Error` into their respective error codes.
            Error::HyperError(e) => match e.kind() {
                HyperErrorKind::Invalid => types::Error::HttpInvalid,
                HyperErrorKind::User => types::Error::HttpUser,
                HyperErrorKind::Incomplete => types::Error::HttpIncomplete,
                HyperErrorKind::Timeout | HyperErrorKind::Other => types::Error::GenericError,
            },
            // Destructuring a GuestError is recursive, so we use a helper function:
            Error::GuestError(e) => e.into(),
            // We delegate to some error types' own implementation of `to_fastly_status`.
            Error::DictionaryError(e) => return e.into(),
            Error::ObjectStoreError(e) => return e.into(),
            Error::KvStoreError(e) => return e.into(),
            Error::SecretStoreError(e) => return e.into(),
            Error::CacheError(e) => e.into(),
            Error::HealthcheckCreationError(e) => e.into(),
            Error::ValueAbsent => return Trappable::Trap(err.into()),
            Error::LimitExceeded { .. } => types::Error::LimitExceeded,
            // All other hostcall errors map to a generic `ERROR` value.
            Error::AbiVersionMismatch
            | Error::Again
            | Error::BackendUrl(_)
            | Error::BadCerts(_)
            | Error::DownstreamRequestError(_)
            | Error::DownstreamRespSending
            | Error::FastlyConfig(_)
            | Error::FatalError(_)
            | Error::FileFormat
            | Error::InvalidClientCert(_)
            | Error::InvalidHeaderName(_)
            | Error::InvalidHeaderValue(_)
            | Error::InvalidMethod(_)
            | Error::InvalidUri(_)
            | Error::IoError(_)
            | Error::MissingDownstreamMetadata
            | Error::NotAvailable(_)
            | Error::Other(_)
            | Error::ProfilingStrategy
            | Error::StreamingChunkSend
            | Error::UnknownBackend(_)
            | Error::Utf8Expected(_)
            | Error::BackendNameRegistryError(_)
            | Error::HttpError(_)
            | Error::UnknownObjectStore(_)
            | Error::ObjectStoreKeyValidationError(_)
            | Error::UnfinishedStreamingBody
            | Error::ToStr(_)
            | Error::InvalidAlpnResponse { .. }
            | Error::DeviceDetectionError(_)
            | Error::SharedMemory
            | Error::FirstByteTimeout(_)
            | Error::BetweenBytesTimeout
            | Error::TlsNoCAAvailable
            | Error::TlsNoValidCACerts
            | Error::TlsInvalidHost
            | Error::TlsCertificateValidationFailed => types::Error::GenericError,
        })
    }
}

impl From<error::Error> for TrappableOpenError {
    fn from(err: error::Error) -> Self {
        use error::Error;
        Trappable::Error(match err {
            Error::UnknownObjectStore(_)
            | Error::UnknownBackend(_)
            | Error::SecretStoreError(SecretStoreError::UnknownSecretStore(_))
            | Error::DictionaryError(DictionaryError::UnknownDictionary(_)) => {
                types::OpenError::NotFound
            }

            Error::InvalidArgument => types::OpenError::InvalidSyntax,
            Error::LimitExceeded { .. } => types::OpenError::LimitExceeded,
            Error::Unsupported { .. } => types::OpenError::Unsupported,
            Error::HandleError(err) => return err.into(),
            Error::ValueAbsent
            | Error::ObjectStoreError(
                ObjectStoreError::MissingObject | ObjectStoreError::PoisonedLock,
            )
            | Error::KvStoreError(KvStoreError::Uninitialized) => {
                return Trappable::Trap(err.into());
            }
            _ => types::OpenError::GenericError,
        })
    }
}

impl From<error::Error> for TrappableKvError {
    fn from(err: error::Error) -> Self {
        use error::Error;
        Trappable::Error(match err {
            Error::InvalidStatusCode { .. } | Error::InvalidArgument => KvError::BadRequest,
            Error::LimitExceeded { .. } => KvError::PayloadTooLarge,
            Error::HandleError(err) => return err.into(),
            Error::ValueAbsent
            | Error::ObjectStoreError(
                ObjectStoreError::MissingObject | ObjectStoreError::PoisonedLock,
            )
            | Error::KvStoreError(KvStoreError::Uninitialized) => {
                return Trappable::Trap(err.into());
            }
            _ => KvError::InternalError,
        })
    }
}
