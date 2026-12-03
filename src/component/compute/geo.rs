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
    ) -> Result<String, types::Error> {
        shared::lookup(self, addr, max_len).await
    }
}
