//! The `fastly:compute/kv-store` hostcalls, written once over [`ComputeStore`].
//!
//! The trait impls (`component::compute::kv_store`) only convert arguments and call these.

use crate::component::trappable::{TrappableError, TrappableKvError, TrappableOpenError};
use {
    crate::{
        component::{
            bindings::fastly::compute::{kv_store as kv, types},
            bridge::{AsyncComputeStore, ComputeStore},
        },
        error::Error,
        object_store::{ObjectKey, ObjectStoreKey, ObjectStores, ObjectValue},
        wiggle_abi::types::KvInsertMode,
    },
    wasmtime::component::Resource,
};

/// A value found by a lookup.
pub struct Entry {
    body: Option<Vec<u8>>,
    metadata: Option<String>,
    generation: u64,
}

impl From<ObjectValue> for Entry {
    fn from(value: ObjectValue) -> Self {
        Self {
            body: Some(value.body),
            metadata: (value.metadata_len > 0).then_some(value.metadata),
            generation: value.generation,
        }
    }
}

impl From<kv::InsertMode> for KvInsertMode {
    fn from(mode: kv::InsertMode) -> Self {
        match mode {
            kv::InsertMode::Overwrite => Self::Overwrite,
            kv::InsertMode::Add => Self::Add,
            kv::InsertMode::Append => Self::Append,
            kv::InsertMode::Prepend => Self::Prepend,
        }
    }
}

/// The KV stores and the key of `store`.
///
/// The KV stores are shared, so the operation itself runs without holding the store.
fn stores(
    s: &mut impl ComputeStore,
    store: Resource<ObjectStoreKey>,
) -> Result<(ObjectStores, ObjectStoreKey), TrappableKvError> {
    s.with_ctx(|ctx| {
        let key = ctx.wasi_table.get(&store).unwrap().clone();
        Ok((ctx.sandbox.kv_store().clone(), key))
    })
}

pub(crate) fn open(
    s: &mut impl ComputeStore,
    name: String,
) -> Result<Resource<ObjectStoreKey>, TrappableOpenError> {
    s.with_ctx(|ctx| {
        if !ctx
            .sandbox
            .kv_store()
            .store_exists(&name)
            .map_err(Error::ObjectStoreError)?
        {
            return Err(types::OpenError::NotFound.into());
        }
        ctx.wasi_table
            .push(ObjectStoreKey::new(&name))
            .map_err(|_| types::OpenError::LimitExceeded.into())
    })
}

/// Drops a store. It is in the resource table, so an instance that serves many requests doesn't
/// keep every store it opened.
pub(crate) fn drop_store(
    s: &mut impl ComputeStore,
    store: Resource<ObjectStoreKey>,
) -> wasmtime::Result<()> {
    s.with_ctx(|ctx| ctx.wasi_table.delete(store))?;
    Ok(())
}

pub(crate) async fn lookup(
    s: &mut impl AsyncComputeStore,
    store: Resource<ObjectStoreKey>,
    key: String,
) -> Result<Option<Resource<Entry>>, TrappableKvError> {
    let (stores, store) = stores(s, store)?;
    let Some(value) = stores.lookup(store, ObjectKey::new(key)?)? else {
        return Ok(None);
    };
    Ok(Some(
        s.with_ctx(|ctx| ctx.wasi_table.push(Entry::from(value)))?,
    ))
}

pub(crate) async fn insert<S: AsyncComputeStore>(
    s: &mut S,
    store: Resource<ObjectStoreKey>,
    key: String,
    body: S::GuestBody,
    options: kv::InsertOptions,
) -> Result<(), TrappableKvError> {
    // A body that is too large is `payload-too-large`, an invalid one `bad-request`.
    let body = s.read_body(body).await?;
    let (stores, store) = stores(s, store)?;
    let ttl = options
        .time_to_live_sec
        .map(|secs| std::time::Duration::from_secs(secs.into()));
    stores.insert(
        store,
        ObjectKey::new(key)?,
        body,
        options.mode.into(),
        options.if_generation_match,
        options.metadata,
        ttl,
    )?;
    Ok(())
}

pub(crate) async fn delete(
    s: &mut impl AsyncComputeStore,
    store: Resource<ObjectStoreKey>,
    key: String,
) -> Result<bool, TrappableKvError> {
    let (stores, store) = stores(s, store)?;
    Ok(stores.delete(store, ObjectKey::new(key)?)?)
}

pub(crate) async fn list<S: AsyncComputeStore>(
    s: &mut S,
    store: Resource<ObjectStoreKey>,
    options: kv::ListOptions,
) -> Result<S::Body, TrappableKvError> {
    let (stores, store) = stores(s, store)?;
    let limit = options.limit.unwrap_or(1000);
    let json = stores.list(store, options.cursor, options.prefix, limit)?;
    s.body_from_bytes(json)
        .map_err(|_| kv::KvError::InternalError.into())
}

pub(crate) fn take_body<S: ComputeStore>(
    s: &mut S,
    entry: Resource<Entry>,
) -> wasmtime::Result<Option<S::Body>> {
    let Some(body) =
        s.with_ctx(|ctx| Ok::<_, wasmtime::Error>(ctx.wasi_table.get_mut(&entry)?.body.take()))?
    else {
        return Ok(None);
    };
    Ok(Some(s.body_from_bytes(body)?))
}

pub(crate) fn metadata(
    s: &mut impl ComputeStore,
    entry: Resource<Entry>,
    max_len: u64,
) -> Result<Option<String>, TrappableError> {
    s.with_ctx(|ctx| {
        let entry = ctx.wasi_table.get_mut(&entry)?;
        let Some(md) = entry.metadata.as_ref() else {
            return Ok(None);
        };
        if md.len() > max_len as usize {
            return Err(types::Error::BufferLen(md.len() as u64).into());
        }
        Ok(entry.metadata.take())
    })
}

pub(crate) fn generation(
    s: &mut impl ComputeStore,
    entry: Resource<Entry>,
) -> wasmtime::Result<u64> {
    s.with_ctx(|ctx| Ok(ctx.wasi_table.get(&entry)?.generation))
}

pub(crate) fn drop_entry(
    s: &mut impl ComputeStore,
    entry: Resource<Entry>,
) -> wasmtime::Result<()> {
    s.with_ctx(|ctx| ctx.wasi_table.delete(entry))?;
    Ok(())
}
