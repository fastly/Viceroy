use crate::component::trappable::TrappableError;
use {
    crate::component::{
        bindings::fastly::compute::{geo, types},
        geo as shared,
    },
    crate::linking::ComponentCtx,
};

impl geo::Host for ComponentCtx {
    async fn lookup(
        &mut self,
        addr: types::IpAddress,
        max_len: u64,
    ) -> Result<String, TrappableError> {
        shared::lookup(self, addr, max_len).await
    }
}
