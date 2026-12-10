use crate::component::trappable::{
    Trappable, TrappableError, TrappableKvError, TrappableOpenError,
};
use {
    crate::component::bindings::fastly::compute::{
        http_body,
        kv_store::{self, InsertMode},
    },
    crate::component::kv_store as shared,
    crate::{
        linking::{ComponentCtx, SandboxView},
        object_store::ObjectKey,
        sandbox::{
            PeekableTask, PendingKvDeleteTask, PendingKvInsertTask, PendingKvListTask,
            PendingKvLookupTask,
        },
        wiggle_abi::types::{
            KvInsertMode, KvStoreDeleteHandle, KvStoreInsertHandle, KvStoreListHandle,
            KvStoreLookupHandle,
        },
    },
    wasmtime::component::Resource,
    wasmtime_wasi_io::IoView,
};

pub use crate::component::kv_store::Entry;

impl kv_store::HostEntry for ComponentCtx {
    fn take_body(
        &mut self,
        rep: wasmtime::component::Resource<kv_store::Entry>,
    ) -> wasmtime::Result<Option<Resource<http_body::Body>>> {
        Ok(shared::take_body(self, rep).unwrap())
    }

    fn metadata(
        &mut self,
        rep: wasmtime::component::Resource<kv_store::Entry>,
        max_len: u64,
    ) -> Result<Option<String>, TrappableError> {
        shared::metadata(self, rep, max_len)
    }

    fn generation(
        &mut self,
        rep: wasmtime::component::Resource<kv_store::Entry>,
    ) -> wasmtime::Result<u64> {
        Ok(shared::generation(self, rep).unwrap())
    }

    fn drop(
        &mut self,
        rep: wasmtime::component::Resource<kv_store::Entry>,
    ) -> wasmtime::Result<()> {
        shared::drop_entry(self, rep)
    }
}

impl kv_store::Host for ComponentCtx {
    fn convert_kv_error(&mut self, err: TrappableKvError) -> wasmtime::Result<kv_store::KvError> {
        err.into_guest_error()
    }

    async fn await_lookup(
        &mut self,
        handle: Resource<kv_store::PendingLookup>,
    ) -> Result<Option<wasmtime::component::Resource<kv_store::Entry>>, TrappableKvError> {
        let handle = KvStoreLookupHandle::from(handle).into();
        let resp = self
            .sandbox_mut()
            .take_pending_kv_lookup(handle)
            .unwrap()
            .task()
            .recv()
            .await
            .map_err(|err| Trappable::Trap(err.into()))?;

        match resp {
            Ok(Some(value)) => {
                let entry = self
                    .table()
                    .push(Entry::from(value))
                    .map_err(|err| Trappable::Trap(err.into()))?;
                Ok(Some(entry))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    async fn await_insert(
        &mut self,
        handle: Resource<kv_store::PendingInsert>,
    ) -> Result<(), TrappableKvError> {
        let handle = KvStoreInsertHandle::from(handle).into();
        let resp = self
            .sandbox_mut()
            .take_pending_kv_insert(handle)
            .unwrap()
            .task()
            .recv()
            .await?;

        match resp {
            Ok(()) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    async fn await_delete(
        &mut self,
        handle: Resource<kv_store::PendingDelete>,
    ) -> Result<bool, TrappableKvError> {
        let handle = KvStoreDeleteHandle::from(handle).into();
        let resp = self
            .sandbox_mut()
            .take_pending_kv_delete(handle)
            .unwrap()
            .task()
            .recv()
            .await?;

        match resp {
            Ok(res) => Ok(res),
            Err(e) => Err(e.into()),
        }
    }

    async fn await_list(
        &mut self,
        handle: Resource<kv_store::PendingList>,
    ) -> Result<Resource<kv_store::Body>, TrappableKvError> {
        let handle = KvStoreListHandle::from(handle).into();
        let resp = self
            .sandbox_mut()
            .take_pending_kv_list(handle)
            .unwrap()
            .task()
            .recv()
            .await?;

        match resp {
            Ok(value) => Ok(self.sandbox_mut().insert_body(value.into()).into()),
            Err(e) => Err(e.into()),
        }
    }
}

impl kv_store::HostStore for ComponentCtx {
    fn open(&mut self, name: String) -> Result<Resource<kv_store::Store>, TrappableOpenError> {
        shared::open(self, name)
    }

    async fn lookup(
        &mut self,
        store: Resource<kv_store::Store>,
        key: String,
    ) -> Result<Option<Resource<Entry>>, TrappableKvError> {
        shared::lookup(self, store, key).await
    }

    async fn lookup_async(
        &mut self,
        store: Resource<kv_store::Store>,
        key: String,
    ) -> Result<Resource<kv_store::PendingLookup>, TrappableError> {
        let store = self.wasi_table.get(&store).unwrap();
        // just create a future that's already ready
        let fut = futures::future::ok(self.sandbox.obj_lookup(store.clone(), ObjectKey::new(key)?));
        let task = PeekableTask::spawn(fut).await;
        let lh = self
            .sandbox_mut()
            .insert_pending_kv_lookup(PendingKvLookupTask::new(task));
        Ok(KvStoreLookupHandle::from(lh).into())
    }

    async fn insert(
        &mut self,
        store: Resource<kv_store::Store>,
        key: String,
        body_handle: Resource<kv_store::Body>,
        options: kv_store::InsertOptions,
    ) -> Result<(), TrappableKvError> {
        shared::insert(self, store, key, body_handle, options).await
    }

    async fn insert_async(
        &mut self,
        store: Resource<kv_store::Store>,
        key: String,
        body_handle: Resource<kv_store::Body>,
        options: kv_store::InsertOptions,
    ) -> Result<Resource<kv_store::PendingInsert>, TrappableError> {
        let body = self
            .sandbox_mut()
            .take_body(body_handle.into())?
            .read_into_vec()
            .await?;
        let store = self.wasi_table.get(&store).unwrap();

        let mode = match options.mode {
            InsertMode::Overwrite => KvInsertMode::Overwrite,
            InsertMode::Add => KvInsertMode::Add,
            InsertMode::Append => KvInsertMode::Append,
            InsertMode::Prepend => KvInsertMode::Prepend,
        };

        let meta = options.metadata;
        let igm = options.if_generation_match;

        let ttl = options
            .time_to_live_sec
            .map(|time_to_live_sec| std::time::Duration::from_secs(time_to_live_sec as u64));

        let fut = futures::future::ok(self.sandbox.kv_insert(
            store.clone(),
            ObjectKey::new(key)?,
            body,
            Some(mode),
            igm,
            meta,
            ttl,
        ));
        let task = PeekableTask::spawn(fut).await;
        let handle = self
            .sandbox
            .insert_pending_kv_insert(PendingKvInsertTask::new(task));
        Ok(handle.into())
    }

    async fn delete(
        &mut self,
        store: Resource<kv_store::Store>,
        key: String,
    ) -> Result<bool, TrappableKvError> {
        shared::delete(self, store, key).await
    }

    async fn delete_async(
        &mut self,
        store: Resource<kv_store::Store>,
        key: String,
    ) -> Result<Resource<kv_store::PendingDelete>, TrappableError> {
        let store = self.wasi_table.get(&store).unwrap();
        // just create a future that's already ready
        let fut = futures::future::ok(self.sandbox.kv_delete(store.clone(), ObjectKey::new(key)?));
        let task = PeekableTask::spawn(fut).await;
        let lh = self
            .sandbox
            .insert_pending_kv_delete(PendingKvDeleteTask::new(task));
        Ok(KvStoreDeleteHandle::from(lh).into())
    }

    async fn list(
        &mut self,
        store: Resource<kv_store::Store>,
        options: kv_store::ListOptions,
    ) -> Result<Resource<kv_store::Body>, TrappableKvError> {
        shared::list(self, store, options).await
    }

    async fn list_async(
        &mut self,
        store: Resource<kv_store::Store>,
        options: kv_store::ListOptions,
    ) -> Result<Resource<kv_store::PendingList>, TrappableError> {
        let store = self.wasi_table.get(&store).unwrap();

        let cursor = options.cursor;
        let prefix = options.prefix;
        let limit = options.limit;

        let fut = futures::future::ok(self.sandbox.kv_list(store.clone(), cursor, prefix, limit));
        let task = PeekableTask::spawn(fut).await;
        let handle = self
            .sandbox
            .insert_pending_kv_list(PendingKvListTask::new(task));
        Ok(KvStoreListHandle::from(handle).into())
    }

    fn drop(&mut self, store: Resource<kv_store::Store>) -> wasmtime::Result<()> {
        shared::drop_store(self, store)
    }
}

impl kv_store::HostExtraInsertOptions for ComponentCtx {
    fn drop(&mut self, _options: Resource<kv_store::ExtraInsertOptions>) -> wasmtime::Result<()> {
        Ok(())
    }
}

impl kv_store::HostExtraListOptions for ComponentCtx {
    fn drop(&mut self, _options: Resource<kv_store::ExtraListOptions>) -> wasmtime::Result<()> {
        Ok(())
    }
}

impl kv_store::HostExtraKvError for ComponentCtx {
    fn drop(&mut self, _options: Resource<kv_store::ExtraKvError>) -> wasmtime::Result<()> {
        Ok(())
    }
}
