use crate::component::trappable::TrappableError;
use {
    crate::component::{
        bindings::fastly::compute::{http_body, http_req, security},
        security as shared,
    },
    crate::linking::ComponentCtx,
    wasmtime::component::Resource,
};

impl security::Host for ComponentCtx {
    fn inspect(
        &mut self,
        ds_req: Resource<http_req::Request>,
        ds_body: Resource<http_body::Body>,
        info: security::InspectOptions,
        buf_max_len: u64,
    ) -> Result<String, TrappableError> {
        shared::inspect(self, ds_req, ds_body, info, buf_max_len)
    }
}

impl security::HostExtraInspectOptions for ComponentCtx {
    fn drop(&mut self, _options: Resource<security::ExtraInspectOptions>) -> wasmtime::Result<()> {
        Ok(())
    }
}
