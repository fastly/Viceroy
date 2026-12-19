use crate::component::trappable::TrappableError;
use {
    crate::component::{bindings::fastly::compute::purge, purge as shared},
    crate::linking::ComponentCtx,
    wasmtime::component::Resource,
};

impl purge::Host for ComponentCtx {
    async fn purge_surrogate_key(
        &mut self,
        surrogate_key: String,
        options: purge::PurgeOptions,
    ) -> Result<(), TrappableError> {
        shared::purge_surrogate_key(self, surrogate_key, options).await
    }

    async fn purge_surrogate_key_verbose(
        &mut self,
        surrogate_key: String,
        options: purge::PurgeOptions,
        max_len: u64,
    ) -> Result<String, TrappableError> {
        shared::purge_surrogate_key_verbose(self, surrogate_key, options, max_len).await
    }
}

impl purge::HostExtraPurgeOptions for ComponentCtx {
    fn drop(&mut self, _options: Resource<purge::ExtraPurgeOptions>) -> wasmtime::Result<()> {
        Ok(())
    }
}
