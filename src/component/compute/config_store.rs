use crate::component::trappable::{TrappableError, TrappableOpenError};
use {
    crate::component::bindings::fastly::compute::{config_store, types},
    crate::config::LoadedDictionary,
    crate::linking::ComponentCtx,
    wasmtime::component::Resource,
};

// The store is in the resource table, and freed when the guest drops it.
impl config_store::HostStore for ComponentCtx {
    fn open(&mut self, name: String) -> Result<Resource<LoadedDictionary>, TrappableOpenError> {
        let dict = self.sandbox.load_dictionary(&name)?;
        self.wasi_table
            .push(dict)
            .map_err(|_| types::OpenError::LimitExceeded.into())
    }

    fn get(
        &mut self,
        store: Resource<LoadedDictionary>,
        name: String,
        max_len: u64,
    ) -> Result<Option<String>, TrappableError> {
        crate::component::dictionary::get_item(self.wasi_table.get(&store)?, &name, max_len)
    }

    fn drop(&mut self, store: Resource<LoadedDictionary>) -> wasmtime::Result<()> {
        self.wasi_table.delete(store)?;
        Ok(())
    }
}

impl config_store::Host for ComponentCtx {}
