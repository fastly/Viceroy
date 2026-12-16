//! The `fastly:compute/cache` hostcalls, written once over [`ComputeStore`].
//!
//! The trait impls (`component::compute::cache`) only convert arguments and call these. The
//! functions that hand the guest a body to write stay with the P2 adapters.

use crate::component::trappable::TrappableError;
use {
    crate::component::{
        bindings::fastly::compute::{cache as api, types},
        bridge::{AsyncComputeStore, ComputeStore, HostRequest},
    },
    crate::{
        cache::{self, CacheEntry, CacheKey, SurrogateKeySet, VaryRule, WriteOptions},
        error::Error,
        sandbox::{PeekableTask, PendingCacheTask, lock_cache_entry},
        wiggle_abi::types::{CacheHandle, CacheReplaceHandle},
    },
    bytes::Bytes,
    http::HeaderMap,
    std::{sync::Arc, time::Duration},
    wasmtime::component::Resource,
};

pub struct ExtraLookupOptions;
pub struct ExtraWriteOptions;
pub struct ExtraGetBodyOptions;
pub struct ExtraReplaceOptions;

pub(crate) fn unsupported<T>() -> Result<T, TrappableError> {
    Err(Error::Unsupported {
        msg: "Cache API primitives not yet supported",
    }
    .into())
}

// Utility for remapping the errors.
pub(crate) fn get_key(key: Vec<u8>) -> Result<CacheKey, TrappableError> {
    key.try_into()
        .map_err(|_| types::Error::BufferLen(CacheKey::MAX_LENGTH as u64).into())
}

pub(crate) fn compute_lookup_state(entry: &crate::cache::CacheEntry) -> api::LookupState {
    let mut state = api::LookupState::empty();
    if let Some(found) = entry.found() {
        // At the moment, Compute only returns FOUND if the object is fresh.
        // We adopt the same behavior here, as SDKs (including old SDK versions) do not check
        // the USABLE bit.
        if found.meta().is_usable() {
            state |= api::LookupState::USABLE;
            state |= api::LookupState::FOUND;

            if !found.meta().is_fresh() {
                state |= api::LookupState::STALE;
            }
        }
    }
    if entry.go_get().is_some() {
        state |= api::LookupState::MUST_INSERT_OR_UPDATE
    }
    state
}

pub(crate) fn load_write_options(options: &api::WriteOptions) -> Result<WriteOptions, Error> {
    // Headers must be handled before load_write_options:
    assert!(
        options.request_headers.is_none(),
        "Viceroy bug! headers must be handled before load_write_options"
    );

    let max_age = Duration::from_nanos(options.max_age_ns);

    let initial_age = if let Some(initial_age_ns) = options.initial_age_ns {
        Duration::from_nanos(initial_age_ns)
    } else {
        Duration::ZERO
    };

    let stale_while_revalidate =
        if let Some(stale_while_revalidate_ns) = options.stale_while_revalidate_ns {
            Duration::from_nanos(stale_while_revalidate_ns)
        } else {
            Duration::ZERO
        };

    let vary_rule = if let Some(vary_rule) = &options.vary_rule {
        vary_rule.parse()?
    } else {
        VaryRule::default()
    };

    let user_metadata = if let Some(user_metadata) = &options.user_metadata {
        Bytes::copy_from_slice(user_metadata)
    } else {
        Bytes::new()
    };

    let length = options.length;
    let sensitive_data = options.sensitive_data;

    let edge_max_age = if let Some(edge_max_age_ns) = options.edge_max_age_ns {
        Duration::from_nanos(edge_max_age_ns)
    } else {
        max_age
    };
    if edge_max_age > max_age {
        tracing::error!(
            "deliver node max age {} must be less than TTL {}",
            edge_max_age.as_secs(),
            max_age.as_secs()
        );
        return Err(Error::InvalidArgument);
    }

    let surrogate_keys = if let Some(surrogate_keys) = &options.surrogate_keys {
        surrogate_keys.as_bytes().try_into()?
    } else {
        SurrogateKeySet::default()
    };

    Ok(WriteOptions {
        max_age,
        initial_age,
        stale_while_revalidate,
        vary_rule,
        user_metadata,
        length,
        sensitive_data,
        surrogate_keys,
        edge_max_age,
    })
}

/// `lookup-options`, with its request in the store's own request type.
pub(crate) struct LookupOptions<R: 'static> {
    pub(crate) request_headers: Option<Resource<R>>,
    pub(crate) always_use_requested_range: bool,
}

impl From<api::LookupOptions> for LookupOptions<api::Request> {
    fn from(options: api::LookupOptions) -> Self {
        Self {
            request_headers: options.request_headers,
            always_use_requested_range: options.always_use_requested_range,
        }
    }
}

/// `write-options`, with its request in the store's own request type.
///
/// `options.request_headers` is always `None`; the request is `request_headers`.
pub(crate) struct WriteOptionsWith<R: 'static> {
    pub(crate) request_headers: Option<Resource<R>>,
    pub(crate) options: api::WriteOptions,
}

impl From<api::WriteOptions> for WriteOptionsWith<api::Request> {
    fn from(mut options: api::WriteOptions) -> Self {
        Self {
            request_headers: options.request_headers.take(),
            options,
        }
    }
}

impl<R: 'static> WriteOptionsWith<R> {
    /// The options of a transaction, which takes its request headers from its lookup.
    fn for_transaction(self) -> Result<WriteOptions, TrappableError> {
        // No request headers here; request headers come from the original lookup.
        if self.request_headers.is_some() {
            return Err(Error::InvalidArgument.into());
        }
        Ok(load_write_options(&self.options)?)
    }
}

pub(crate) fn load_request_headers<S: ComputeStore>(
    store: &mut S,
    req_opt: Option<Resource<S::Request>>,
) -> Result<HeaderMap, TrappableError> {
    let Some(req) = req_opt else {
        return Ok(HeaderMap::default());
    };
    store.with_ctx(|ctx| <S::Request as HostRequest>::headers(ctx, req))
}

/// The entry `handle`, which stays in the sandbox.
fn entry_task(
    store: &mut impl ComputeStore,
    handle: CacheHandle,
) -> Result<PendingCacheTask, TrappableError> {
    Ok(store.with_ctx(|ctx| ctx.sandbox.pending_cache_task(handle))?)
}

/// Runs `f` on the entry `handle` once its lookup completes.
///
/// The entry stays in the sandbox, locked while `f` runs, and the store is free. Other hostcalls
/// on the same entry wait for `f`; if this one is cancelled, the entry is left as it was.
async fn with_cache_entry<S: AsyncComputeStore, R>(
    store: &mut S,
    handle: Resource<api::Entry>,
    f: impl AsyncFnOnce(&mut S, &mut CacheEntry) -> Result<R, TrappableError>,
) -> Result<R, TrappableError> {
    let handle = CacheHandle::from(handle);
    let task = entry_task(store, handle)?;
    let mut entry = lock_cache_entry(task.lock().await, handle)?;
    f(store, &mut entry).await
}

pub(crate) async fn transaction_lookup_task<S: AsyncComputeStore>(
    store: &mut S,
    key: Vec<u8>,
    options: LookupOptions<S::Request>,
) -> Result<PendingCacheTask, TrappableError> {
    let headers = load_request_headers(store, options.request_headers)?;
    let always_use_requested_range = options.always_use_requested_range;

    let key: CacheKey = get_key(key)?;
    let cache = store.with_ctx(|ctx| Arc::clone(ctx.sandbox.cache()));

    // Look up once, joining the transaction only if obligated:
    let e = cache
        .transaction_lookup(&key, &headers, false)
        .await
        .with_always_use_requested_range(always_use_requested_range);
    let ready = e.found().is_some() || e.go_get().is_some();
    // If we already got _something_, we can provide an already-complete PeekableTask.
    // Otherwise we need to spawn it and let it block in the background.
    let task = if ready {
        PeekableTask::complete(e)
    } else {
        PeekableTask::spawn(Box::pin(async move {
            Ok(cache
                .transaction_lookup(&key, &headers, true)
                .await
                .with_always_use_requested_range(always_use_requested_range))
        }))
        .await
    };

    Ok(PendingCacheTask::new(task))
}

/// Waits for the entry's lookup to complete, and closes it.
pub(crate) async fn close_entry(
    s: &mut impl AsyncComputeStore,
    entry: Resource<api::Entry>,
) -> Result<(), TrappableError> {
    let task = s.with_ctx(|ctx| ctx.sandbox.take_cache_entry(entry.into()))?;
    let _ = task.recv().await?;
    Ok(())
}

/// Drops the entry, giving up its lookup and any obligation to insert.
pub(crate) fn drop_entry(
    s: &mut impl ComputeStore,
    entry: Resource<api::Entry>,
) -> wasmtime::Result<()> {
    // The guest may have closed the entry already.
    let _ = s.with_ctx(|ctx| ctx.sandbox.take_cache_entry(entry.into()));
    Ok(())
}

pub(crate) async fn lookup<S: AsyncComputeStore>(
    s: &mut S,
    key: Vec<u8>,
    options: LookupOptions<S::Request>,
) -> Result<Resource<api::Entry>, TrappableError> {
    let headers = load_request_headers(s, options.request_headers)?;
    let always_use_requested_range = options.always_use_requested_range;

    let key: CacheKey = get_key(key)?;
    let cache = s.with_ctx(|ctx| Arc::clone(ctx.sandbox.cache()));

    let task = PeekableTask::spawn(Box::pin(async move {
        Ok(cache
            .lookup(&key, &headers)
            .await
            .with_always_use_requested_range(always_use_requested_range))
    }))
    .await;
    let task = PendingCacheTask::new(task);
    let handle: CacheHandle = s.with_ctx(|ctx| ctx.sandbox.insert_cache_op(task).into());
    Ok(handle.into())
}

/// A body of `entry`.
///
/// Only one body of an entry may be read at a time, so this fails with `HandleBodyUsed` while
/// the guest still has the last one.
pub(crate) async fn get_body<S: AsyncComputeStore>(
    s: &mut S,
    entry: Resource<api::Entry>,
    options: api::GetBodyOptions,
) -> Result<S::Body, TrappableError> {
    with_cache_entry(s, entry, async |s, entry| {
        // Preemptively (optimistically) start a read. Don't worry, the Drop impl for Body will
        // clean up the copying task.
        let body = entry.body(options.from, options.to).await?;
        let found = entry
            .found_mut()
            .ok_or(Error::CacheError(cache::Error::Missing))?;
        // Check if they're still reading the previous handle.
        if s.cache_body_in_use(found) {
            return Err(Error::CacheError(cache::Error::HandleBodyUsed).into());
        }
        s.cache_give_body(found, body)
    })
    .await
}

pub(crate) async fn transaction_update<S: AsyncComputeStore>(
    s: &mut S,
    entry: Resource<api::Entry>,
    options: WriteOptionsWith<S::Request>,
) -> Result<(), TrappableError> {
    let options = options.for_transaction()?;
    // The path here is:
    // InvalidCacheHandle -> FastlyStatus::BADF -> (ABI boundary) ->
    // CacheError::InvalidOperation
    with_cache_entry(s, entry, async |_, entry| Ok(entry.update(options).await?)).await
}

pub(crate) async fn transaction_cancel(
    s: &mut impl AsyncComputeStore,
    entry: Resource<api::Entry>,
) -> Result<(), TrappableError> {
    with_cache_entry(s, entry, async |_, entry| {
        if entry.cancel() {
            Ok(())
        } else {
            Err(Error::CacheError(cache::Error::CannotWrite).into())
        }
    })
    .await
}

pub(crate) async fn get_state(
    s: &mut impl AsyncComputeStore,
    entry: Resource<api::Entry>,
) -> Result<api::LookupState, TrappableError> {
    with_cache_entry(s, entry, async |_, entry| Ok(compute_lookup_state(entry))).await
}

pub(crate) async fn get_user_metadata(
    s: &mut impl AsyncComputeStore,
    entry: Resource<api::Entry>,
    max_len: u64,
) -> Result<Option<Vec<u8>>, TrappableError> {
    with_cache_entry(s, entry, async |_, entry| {
        let md_bytes = entry
            .found()
            .map(|found| found.meta().user_metadata())
            .ok_or(crate::Error::CacheError(crate::cache::Error::Missing))?;
        let len = md_bytes.len() as u64;
        if len > max_len {
            return Err(types::Error::BufferLen(len).into());
        }
        Ok(Some(md_bytes.into()))
    })
    .await
}

pub(crate) async fn get_length(
    s: &mut impl AsyncComputeStore,
    entry: Resource<api::Entry>,
) -> Result<Option<u64>, TrappableError> {
    with_cache_entry(s, entry, async |_, entry| {
        let Some(found) = entry.found() else {
            return Ok(None);
        };
        Ok(found.length())
    })
    .await
}

pub(crate) async fn get_max_age_ns(
    s: &mut impl AsyncComputeStore,
    entry: Resource<api::Entry>,
) -> Result<Option<u64>, TrappableError> {
    with_cache_entry(s, entry, async |_, entry| {
        if let Some(found) = entry.found() {
            Ok(Some(found.meta().max_age().as_nanos().try_into().unwrap()))
        } else {
            Ok(None)
        }
    })
    .await
}

pub(crate) async fn get_age_ns(
    s: &mut impl AsyncComputeStore,
    entry: Resource<api::Entry>,
) -> Result<Option<u64>, TrappableError> {
    with_cache_entry(s, entry, async |_, entry| {
        if let Some(found) = entry.found() {
            // The guest sets the initial age, so the age can pass `u64::MAX` nanoseconds.
            Ok(Some(
                found.meta().age().as_nanos().try_into().unwrap_or(u64::MAX),
            ))
        } else {
            Ok(None)
        }
    })
    .await
}

/// `replace-entry` and the functions that use it, which Viceroy doesn't support yet.
pub(crate) fn replace(key: Vec<u8>) -> Result<Resource<CacheReplaceHandle>, TrappableError> {
    let _key: CacheKey = get_key(key)?;
    unsupported()
}

pub(crate) fn drop_replace_entry(
    _s: &mut impl ComputeStore,
    _entry: Resource<CacheReplaceHandle>,
) -> wasmtime::Result<()> {
    // `replace` always fails, so there is never a `replace-entry` to drop.
    Ok(())
}
