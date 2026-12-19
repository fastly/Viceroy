//! `fastly:compute/cache`: adapters over [`crate::component::cache`], and the P2-only hostcalls.

pub use crate::component::cache::{
    ExtraGetBodyOptions, ExtraLookupOptions, ExtraReplaceOptions, ExtraWriteOptions,
};
use crate::component::trappable::TrappableError;

use {
    crate::component::{
        bindings::fastly::compute::{cache as api, http_body},
        cache::{self as shared, get_key, load_request_headers, load_write_options},
    },
    crate::{
        body::Body,
        cache::CacheKey,
        error::Error,
        linking::{ComponentCtx, SandboxView},
        sandbox::{PeekableTask, PendingCacheTask},
        wiggle_abi::types::{AsyncItemHandle, CacheBusyHandle, CacheHandle},
    },
    std::sync::Arc,
    wasmtime::component::Resource,
};

impl api::Host for ComponentCtx {
    async fn insert(
        &mut self,
        key: Vec<u8>,
        mut options: api::WriteOptions,
    ) -> Result<Resource<api::Body>, TrappableError> {
        let key: CacheKey = get_key(key)?;
        let cache = Arc::clone(self.sandbox().cache());

        let request_headers = load_request_headers(self, options.request_headers.take())?;
        let options = load_write_options(&options)?;

        let handle = self.sandbox_mut().insert_body(Body::empty());
        let read_body = self.sandbox_mut().begin_streaming(handle)?;
        cache
            .insert(&key, request_headers, options, read_body)
            .await;
        Ok(handle.into())
    }

    async fn replace_insert(
        &mut self,
        _handle: Resource<api::ReplaceEntry>,
        _options: api::WriteOptions,
    ) -> Result<Resource<api::Body>, TrappableError> {
        Err(Error::Unsupported {
            msg: "Cache API primitives not yet supported",
        }
        .into())
    }

    async fn await_entry(
        &mut self,
        handle: Resource<api::PendingEntry>,
    ) -> Result<Resource<api::Entry>, TrappableError> {
        let handle = CacheBusyHandle::from(handle).into();
        // Swap out for a distinct handle, so we don't hit a repeated `close`+`close_busy`:
        let mut entry = self.sandbox_mut().cache_entry_mut(handle).await?;
        let mut other_entry = entry.stub();
        std::mem::swap(&mut *entry, &mut other_entry);
        drop(entry);
        let task = PeekableTask::spawn(Box::pin(async move { Ok(other_entry) })).await;
        let h: CacheHandle = self
            .sandbox_mut()
            .insert_cache_op(PendingCacheTask::new(task))
            .into();
        Ok(h.into())
    }

    fn close_pending_entry(
        &mut self,
        handle: Resource<api::PendingEntry>,
    ) -> Result<(), TrappableError> {
        let handle = CacheBusyHandle::from(handle).into();
        // Don't wait for the transaction to complete; drop the future to cancel.
        let _ = self.sandbox_mut().take_cache_entry(handle)?;
        Ok(())
    }

    async fn close_entry(&mut self, handle: Resource<api::Entry>) -> Result<(), TrappableError> {
        shared::close_entry(self, handle).await
    }

    async fn close_replace_entry(
        &mut self,
        _handle: Resource<api::ReplaceEntry>,
    ) -> Result<(), TrappableError> {
        Err(Error::Unsupported {
            msg: "Cache API primitives not yet supported",
        }
        .into())
    }
}

impl api::HostReplaceEntry for ComponentCtx {
    async fn replace(
        &mut self,
        key: Vec<u8>,
        _options: api::ReplaceOptions,
    ) -> Result<Resource<api::ReplaceEntry>, TrappableError> {
        shared::replace(key)
    }

    async fn get_age_ns(
        &mut self,
        _handle: Resource<api::ReplaceEntry>,
    ) -> Result<Option<api::DurationNs>, TrappableError> {
        Err(Error::Unsupported {
            msg: "Cache API primitives not yet supported",
        }
        .into())
    }

    async fn get_body(
        &mut self,
        _handle: Resource<api::ReplaceEntry>,
        _options: api::GetBodyOptions,
    ) -> Result<Option<Resource<http_body::Body>>, TrappableError> {
        Err(Error::Unsupported {
            msg: "Cache API primitives not yet supported",
        }
        .into())
    }

    async fn get_hits(
        &mut self,
        _handle: Resource<api::ReplaceEntry>,
    ) -> Result<Option<u64>, TrappableError> {
        Err(Error::Unsupported {
            msg: "Cache API primitives not yet supported",
        }
        .into())
    }

    async fn get_length(
        &mut self,
        _handle: Resource<api::ReplaceEntry>,
    ) -> Result<Option<u64>, TrappableError> {
        Err(Error::Unsupported {
            msg: "Cache API primitives not yet supported",
        }
        .into())
    }

    async fn get_max_age_ns(
        &mut self,
        _handle: Resource<api::ReplaceEntry>,
    ) -> Result<Option<api::DurationNs>, TrappableError> {
        Err(Error::Unsupported {
            msg: "Cache API primitives not yet supported",
        }
        .into())
    }

    async fn get_stale_while_revalidate_ns(
        &mut self,
        _handle: Resource<api::ReplaceEntry>,
    ) -> Result<Option<api::DurationNs>, TrappableError> {
        Err(Error::Unsupported {
            msg: "Cache API primitives not yet supported",
        }
        .into())
    }

    async fn get_state(
        &mut self,
        _handle: Resource<api::ReplaceEntry>,
    ) -> Result<Option<api::LookupState>, TrappableError> {
        Err(Error::Unsupported {
            msg: "Cache API primitives not yet supported",
        }
        .into())
    }

    async fn get_user_metadata(
        &mut self,
        _handle: Resource<api::ReplaceEntry>,
        _max_len: u64,
    ) -> Result<Option<Vec<u8>>, TrappableError> {
        Err(Error::Unsupported {
            msg: "Cache API primitives not yet supported",
        }
        .into())
    }

    fn drop(&mut self, entry: Resource<api::ReplaceEntry>) -> wasmtime::Result<()> {
        shared::drop_replace_entry(self, entry)
    }

    fn step(
        &mut self,
        _handle: Resource<api::ReplaceEntry>,
    ) -> wasmtime::Result<Option<Resource<api::Pollable>>> {
        Err(Error::Unsupported {
            msg: "Cache API primitives not yet supported",
        }
        .into())
    }
}

impl api::HostEntry for ComponentCtx {
    async fn lookup(
        &mut self,
        key: Vec<u8>,
        options: api::LookupOptions,
    ) -> Result<Resource<api::Entry>, TrappableError> {
        shared::lookup(self, key, options.into()).await
    }

    async fn get_body(
        &mut self,
        handle: Resource<api::Entry>,
        options: api::GetBodyOptions,
    ) -> Result<Resource<http_body::Body>, TrappableError> {
        shared::get_body(self, handle, options).await
    }

    async fn transaction_lookup(
        &mut self,
        key: Vec<u8>,
        options: api::LookupOptions,
    ) -> Result<Resource<api::Entry>, TrappableError> {
        let h = self.transaction_lookup_async(key, options).await?;
        api::Host::await_entry(self, h).await
    }

    async fn transaction_lookup_async(
        &mut self,
        key: Vec<u8>,
        options: api::LookupOptions,
    ) -> Result<Resource<api::PendingEntry>, TrappableError> {
        let task = shared::transaction_lookup_task(self, key, options.into()).await?;
        let handle: CacheBusyHandle = self.sandbox_mut().insert_cache_op(task).into();
        Ok(handle.into())
    }

    async fn transaction_insert(
        &mut self,
        handle: Resource<api::Entry>,
        options: api::WriteOptions,
    ) -> Result<Resource<http_body::Body>, TrappableError> {
        let (body, cache_handle) = self
            .transaction_insert_and_stream_back(handle, options)
            .await?;
        // Ignore the "stream back" handle
        let _ = self.sandbox_mut().take_cache_entry(cache_handle.into())?;
        Ok(body)
    }

    async fn transaction_insert_and_stream_back(
        &mut self,
        handle: Resource<api::Entry>,
        options: api::WriteOptions,
    ) -> Result<(Resource<http_body::Body>, Resource<api::Entry>), TrappableError> {
        // No request headers here; request headers come from the original lookup.
        if options.request_headers.is_some() {
            return Err(Error::InvalidArgument.into());
        }
        let options = load_write_options(&options)?;

        // Optimistically start a body, so we don't have to reborrow self.sandbox_mut()
        let body_handle = self.sandbox_mut().insert_body(Body::empty());
        let read_body = self.sandbox_mut().begin_streaming(body_handle)?;

        let e = self
            .sandbox_mut()
            .cache_entry_mut(handle.into())
            .await?
            .insert(options, read_body)?;
        // Return a new handle for the read end.
        let handle: CacheHandle = self
            .sandbox_mut()
            .insert_cache_op(PendingCacheTask::new(PeekableTask::complete(e)))
            .into();

        Ok((body_handle.into(), handle.into()))
    }

    async fn transaction_update(
        &mut self,
        handle: Resource<api::Entry>,
        options: api::WriteOptions,
    ) -> Result<(), TrappableError> {
        shared::transaction_update(self, handle, options.into()).await
    }

    async fn transaction_cancel(
        &mut self,
        handle: Resource<api::Entry>,
    ) -> Result<(), TrappableError> {
        shared::transaction_cancel(self, handle).await
    }

    async fn get_state(
        &mut self,
        handle: Resource<api::Entry>,
    ) -> Result<api::LookupState, TrappableError> {
        shared::get_state(self, handle).await
    }

    async fn get_user_metadata(
        &mut self,
        handle: Resource<api::Entry>,
        max_len: u64,
    ) -> Result<Option<Vec<u8>>, TrappableError> {
        shared::get_user_metadata(self, handle, max_len).await
    }

    async fn get_length(
        &mut self,
        handle: Resource<api::Entry>,
    ) -> Result<Option<u64>, TrappableError> {
        shared::get_length(self, handle).await
    }

    async fn get_max_age_ns(
        &mut self,
        handle: Resource<api::Entry>,
    ) -> Result<Option<u64>, TrappableError> {
        shared::get_max_age_ns(self, handle).await
    }

    async fn get_stale_while_revalidate_ns(
        &mut self,
        _handle: Resource<api::Entry>,
    ) -> Result<Option<u64>, TrappableError> {
        Err(Error::Unsupported {
            msg: "Cache API primitives not yet supported",
        }
        .into())
    }

    async fn get_age_ns(
        &mut self,
        handle: Resource<api::Entry>,
    ) -> Result<Option<u64>, TrappableError> {
        shared::get_age_ns(self, handle).await
    }

    async fn get_hits(
        &mut self,
        _handle: Resource<api::Entry>,
    ) -> Result<Option<u64>, TrappableError> {
        Err(Error::Unsupported {
            msg: "Cache API primitives not yet supported",
        }
        .into())
    }

    fn drop(&mut self, entry: Resource<api::Entry>) -> wasmtime::Result<()> {
        shared::drop_entry(self, entry)
    }

    fn step(
        &mut self,
        entry: Resource<api::Entry>,
    ) -> wasmtime::Result<Option<Resource<api::Pollable>>> {
        let cache_handle = CacheHandle::from(entry);
        let async_handle = cache_handle.into();
        let is_ready = self.sandbox_mut().async_item_mut(async_handle)?.is_ready();

        if is_ready {
            Ok(None)
        } else {
            Ok(Some(AsyncItemHandle::from(async_handle).into()))
        }
    }
}

impl api::HostExtraReplaceOptions for ComponentCtx {
    fn new(&mut self) -> wasmtime::Result<Resource<api::ExtraReplaceOptions>> {
        Ok(Resource::<api::ExtraReplaceOptions>::new_own(0))
    }

    fn drop(&mut self, _options: Resource<api::ExtraReplaceOptions>) -> wasmtime::Result<()> {
        Ok(())
    }
}

impl api::HostExtraGetBodyOptions for ComponentCtx {
    fn drop(&mut self, _options: Resource<api::ExtraGetBodyOptions>) -> wasmtime::Result<()> {
        Ok(())
    }
}

impl api::HostExtraWriteOptions for ComponentCtx {
    fn new(&mut self) -> wasmtime::Result<Resource<api::ExtraWriteOptions>> {
        Ok(Resource::<api::ExtraWriteOptions>::new_own(0))
    }

    fn drop(&mut self, _options: Resource<api::ExtraWriteOptions>) -> wasmtime::Result<()> {
        Ok(())
    }
}

impl api::HostExtraLookupOptions for ComponentCtx {
    fn new(&mut self) -> wasmtime::Result<Resource<api::ExtraLookupOptions>> {
        Ok(Resource::<api::ExtraLookupOptions>::new_own(0))
    }

    fn drop(&mut self, _options: Resource<api::ExtraLookupOptions>) -> wasmtime::Result<()> {
        Ok(())
    }
}
