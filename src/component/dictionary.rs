//! The `fastly:compute/dictionary` hostcalls, written once over [`ComputeStore`].

use crate::component::trappable::{TrappableError, TrappableOpenError};
use {
    crate::component::{
        bindings::fastly::compute::types,
        bridge::{AsyncComputeStore, ComputeStore},
    },
    crate::config::LoadedDictionary,
    wasmtime::component::Resource,
};

/// Opens a dictionary. It is in the resource table, and freed when the guest drops it, as for
/// `config-store`.
pub(crate) fn open(
    s: &mut impl ComputeStore,
    name: String,
) -> Result<Resource<LoadedDictionary>, TrappableOpenError> {
    s.with_ctx(|ctx| {
        let dict = ctx.sandbox.load_dictionary(&name)?;
        ctx.wasi_table
            .push(dict)
            .map_err(|_| types::OpenError::LimitExceeded.into())
    })
}

pub(crate) async fn lookup(
    s: &mut impl AsyncComputeStore,
    dict: Resource<LoadedDictionary>,
    key: String,
    max_len: u64,
) -> Result<Option<String>, TrappableError> {
    // A map lookup, which doesn't wait, so it runs in the store.
    s.with_ctx(|ctx| get_item(ctx.wasi_table.get(&dict)?, &key, max_len))
}

/// The item `key` of `dict`, which is also how `config-store` looks up an item.
pub(crate) fn get_item(
    dict: &LoadedDictionary,
    key: &str,
    max_len: u64,
) -> Result<Option<String>, TrappableError> {
    let Some(item) = dict.contents.get(key) else {
        return Ok(None);
    };

    if item.len() > usize::try_from(max_len).unwrap() {
        return Err(types::Error::BufferLen(u64::try_from(item.len()).unwrap()).into());
    }

    Ok(Some(item.clone()))
}

pub(crate) fn drop_dictionary(
    s: &mut impl ComputeStore,
    dict: Resource<LoadedDictionary>,
) -> wasmtime::Result<()> {
    s.with_ctx(|ctx| ctx.wasi_table.delete(dict))?;
    Ok(())
}
