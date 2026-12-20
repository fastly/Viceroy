//! The errors that component hostcalls return: either an error for the guest, or a trap.
//!
//! The component bindings are generated with `trappable`, and each WIT error type maps to a
//! [`Trappable`] of it. A hostcall returns `Err(Trappable::Error(..))` for an error the guest
//! is meant to see, and `Err(Trappable::Trap(..))` for a failure that ends the guest instead.
//! Bindgen hands the error to the matching `convert_*` method, which gives the guest its error
//! or traps.

use {
    crate::{
        component::bindings::fastly::compute::{acl, http_body, http_req, kv_store, types},
        error::HandleError,
    },
    wasmtime_wasi::ResourceTableError,
};

/// A component hostcall's error: an error of the WIT error type `E` for the guest, or a trap.
#[derive(Debug)]
pub enum Trappable<E> {
    /// An error for the guest.
    Error(E),
    /// A failure that traps the guest.
    Trap(wasmtime::Error),
}

impl<E> Trappable<E> {
    /// The guest's error, or the error to trap with.
    pub fn into_guest_error(self) -> wasmtime::Result<E> {
        match self {
            Trappable::Error(err) => Ok(err),
            Trappable::Trap(err) => Err(err),
        }
    }

    /// The same error for the guest, converted with `f`, or the same trap.
    pub fn map<F>(self, f: impl FnOnce(E) -> F) -> Trappable<F> {
        match self {
            Trappable::Error(err) => Trappable::Error(f(err)),
            Trappable::Trap(err) => Trappable::Trap(err),
        }
    }

    /// The error to trap with, for a hostcall that has no error result to give the guest one.
    pub fn into_trap(self) -> wasmtime::Error
    where
        E: std::fmt::Debug,
    {
        match self {
            Trappable::Error(err) => wasmtime::Error::msg(format!("{err:?}")),
            Trappable::Trap(err) => err,
        }
    }
}

pub type TrappableError = Trappable<types::Error>;
pub type TrappableOpenError = Trappable<types::OpenError>;
pub type TrappableAclError = Trappable<acl::AclError>;
pub type TrappableTrailerError = Trappable<http_body::TrailerError>;
pub type TrappableErrorWithDetail = Trappable<http_req::ErrorWithDetail>;
pub type TrappableKvError = Trappable<kv_store::KvError>;

impl TrappableError {
    /// The error with no `send-error-detail`.
    pub fn with_empty_detail(self) -> TrappableErrorWithDetail {
        self.map(types::Error::with_empty_detail)
    }
}

impl TrappableErrorWithDetail {
    /// The error for a failed send, with the `send-error-detail` that says why, where Viceroy knows.
    pub fn from_send_error(err: crate::error::Error) -> Self {
        let detail = match &err {
            crate::error::Error::FirstByteTimeout(_) => {
                Some(http_req::SendErrorDetail::HttpResponseTimeout)
            }
            _ => None,
        };
        TrappableError::from(err).map(|error| http_req::ErrorWithDetail { detail, error })
    }
}

/// A Wasmtime error, such as a trap from a nested call, traps.
impl<E> From<wasmtime::Error> for Trappable<E> {
    fn from(err: wasmtime::Error) -> Self {
        Trappable::Trap(err)
    }
}

/// A handle that isn't in the sandbox traps. A guest can't name one of its own: Wasmtime checks
/// the guest's handles, so this is a host bug, and the hostcall may have changed some state
/// before it failed.
impl<E> From<HandleError> for Trappable<E> {
    fn from(err: HandleError) -> Self {
        Trappable::Trap(err.into())
    }
}

/// A resource table error traps, as for [`HandleError`]. That includes a full table: the guest
/// has leaked resources, and carrying on in that state does more harm than ending it.
impl<E> From<ResourceTableError> for Trappable<E> {
    fn from(err: ResourceTableError) -> Self {
        Trappable::Trap(err.into())
    }
}

/// Anything that converts into a WIT error type converts into a `Trappable` of it, as an error
/// for the guest.
macro_rules! from_guest_error {
    ($($err:ty),* $(,)?) => {
        $(
            impl<X> From<X> for Trappable<$err>
            where
                $err: From<X>,
            {
                fn from(err: X) -> Self {
                    Trappable::Error(err.into())
                }
            }
        )*
    };
}

from_guest_error!(
    types::Error,
    types::OpenError,
    acl::AclError,
    http_body::TrailerError,
    http_req::ErrorWithDetail,
    kv_store::KvError,
);
