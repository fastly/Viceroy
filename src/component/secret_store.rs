//! The `fastly:compute/secret-store` hostcalls, written once over [`ComputeStore`].

use crate::component::trappable::{Trappable, TrappableError, TrappableOpenError};
use {
    crate::component::{
        bindings::fastly::compute::types,
        bridge::{AsyncComputeStore, ComputeStore},
    },
    crate::{error::Error, sandbox::Sandbox, secret_store::SecretLookup},
    wasmtime::component::Resource,
};

/// Opens a secret store. Its name is in the resource table, and freed when the guest drops it.
pub(crate) fn open(
    s: &mut impl ComputeStore,
    name: String,
) -> Result<Resource<String>, TrappableOpenError> {
    s.with_ctx(|ctx| {
        ctx.sandbox
            .secret_stores()
            .get_store(&name)
            .ok_or(types::OpenError::NotFound)?;
        ctx.wasi_table
            .push(name)
            .map_err(|_| types::OpenError::LimitExceeded.into())
    })
}

/// Looks up a secret. Like the store, it is in the resource table until the guest drops it, and
/// a full table traps.
pub(crate) fn get(
    s: &mut impl ComputeStore,
    store: Resource<String>,
    key: String,
) -> Result<Option<Resource<SecretLookup>>, TrappableError> {
    s.with_ctx(|ctx| {
        // A bad handle is `invalid-argument`, as it was before stores moved into the resource
        // table.
        let Ok(store_name) = ctx.wasi_table.get(&store) else {
            return Err(types::Error::InvalidArgument.into());
        };
        let found = ctx
            .sandbox
            .secret_stores()
            .get_store(store_name)
            .and_then(|store| store.get_secret(&key))
            .is_some();
        if !found {
            return Ok(None);
        }
        let lookup = SecretLookup::Standard {
            store_name: store_name.clone(),
            secret_name: key,
        };
        // A full table traps.
        let lookup = ctx
            .wasi_table
            .push(lookup)
            .map_err(|err| Trappable::Trap(err.into()))?;
        Ok(Some(lookup))
    })
}

pub(crate) fn drop_store(
    s: &mut impl ComputeStore,
    store: Resource<String>,
) -> wasmtime::Result<()> {
    s.with_ctx(|ctx| ctx.wasi_table.delete(store))?;
    Ok(())
}

/// The plaintext of the secret `lookup`.
pub(crate) fn lookup_plaintext<'a>(
    sandbox: &'a Sandbox,
    lookup: &'a SecretLookup,
) -> Result<&'a [u8], Error> {
    match lookup {
        SecretLookup::Standard {
            store_name,
            secret_name,
        } => Ok(sandbox
            .secret_stores()
            .get_store(store_name)
            .and_then(|store| store.get_secret(secret_name))
            .ok_or(Error::InvalidArgument)?
            .plaintext()),
        SecretLookup::Injected { plaintext } => Ok(plaintext),
    }
}

pub(crate) async fn plaintext(
    s: &mut impl AsyncComputeStore,
    secret: Resource<SecretLookup>,
    max_len: u64,
) -> Result<Vec<u8>, TrappableError> {
    // Map lookups, which don't wait, so they run in the store.
    s.with_ctx(|ctx| {
        // As in `get`, a bad handle is `invalid-argument`.
        let lookup = ctx
            .wasi_table
            .get(&secret)
            .map_err(|_| types::Error::InvalidArgument)?;
        let plaintext = lookup_plaintext(&ctx.sandbox, lookup)?;
        if plaintext.len() > usize::try_from(max_len).unwrap() {
            return Err(Error::BufferLengthError {
                buf: "plaintext",
                len: "plaintext_max_len",
            }
            .into());
        }
        Ok(plaintext.to_owned())
    })
}

/// A secret from the guest's bytes. A full resource table traps.
pub(crate) fn from_bytes(
    s: &mut impl ComputeStore,
    plaintext: Vec<u8>,
) -> Result<Resource<SecretLookup>, TrappableError> {
    let lookup = SecretLookup::Injected { plaintext };
    s.with_ctx(|ctx| ctx.wasi_table.push(lookup))
        .map_err(|err| Trappable::Trap(err.into()))
}

pub(crate) fn drop_secret(
    s: &mut impl ComputeStore,
    secret: Resource<SecretLookup>,
) -> wasmtime::Result<()> {
    s.with_ctx(|ctx| ctx.wasi_table.delete(secret))?;
    Ok(())
}
