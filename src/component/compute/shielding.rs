use crate::component::trappable::TrappableError;
use {
    crate::component::{
        bindings::fastly::compute::shielding,
        shielding::{self as shared, ShieldBackendOptions},
    },
    crate::linking::ComponentCtx,
    wasmtime::component::Resource,
};

impl shielding::Host for ComponentCtx {
    async fn shield_info(&mut self, name: String, max_len: u64) -> Result<String, TrappableError> {
        shared::shield_info(self, name, max_len).await
    }

    async fn backend_for_shield(
        &mut self,
        target_shield: String,
        options: Option<Resource<ShieldBackendOptions>>,
    ) -> Result<Resource<String>, TrappableError> {
        shared::backend_for_shield(self, target_shield, options).await
    }
}

impl shielding::HostShieldBackendOptions for ComponentCtx {
    fn set_first_byte_timeout(
        &mut self,
        resource: Resource<ShieldBackendOptions>,
        timeout_ms: u32,
    ) -> Result<(), wasmtime::Error> {
        shared::set_first_byte_timeout(self, resource, timeout_ms)
    }

    fn set_between_bytes_timeout(
        &mut self,
        resource: Resource<ShieldBackendOptions>,
        timeout_ms: u32,
    ) -> Result<(), wasmtime::Error> {
        shared::set_between_bytes_timeout(self, resource, timeout_ms)
    }

    fn set_cache_key(
        &mut self,
        resource: Resource<ShieldBackendOptions>,
        cache_key: String,
    ) -> wasmtime::Result<()> {
        shared::set_cache_key(self, resource, cache_key).unwrap();
        Ok(())
    }

    fn new(&mut self) -> Result<Resource<ShieldBackendOptions>, wasmtime::Error> {
        shared::new_options(self)
    }

    fn drop(&mut self, options: Resource<ShieldBackendOptions>) -> wasmtime::Result<()> {
        shared::drop_options(self, options)
    }
}
