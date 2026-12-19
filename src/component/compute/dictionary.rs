use crate::component::trappable::{TrappableError, TrappableOpenError};
use {
    crate::component::{bindings::fastly::compute::dictionary, dictionary as shared},
    crate::config::LoadedDictionary,
    crate::linking::ComponentCtx,
    wasmtime::component::Resource,
};

impl dictionary::HostDictionary for ComponentCtx {
    fn open(&mut self, name: String) -> Result<Resource<LoadedDictionary>, TrappableOpenError> {
        shared::open(self, name)
    }

    async fn lookup(
        &mut self,
        h: Resource<dictionary::Dictionary>,
        key: String,
        max_len: u64,
    ) -> Result<Option<String>, TrappableError> {
        shared::lookup(self, h, key, max_len).await
    }

    fn drop(&mut self, dictionary: Resource<dictionary::Dictionary>) -> wasmtime::Result<()> {
        shared::drop_dictionary(self, dictionary)
    }
}

impl dictionary::Host for ComponentCtx {}
