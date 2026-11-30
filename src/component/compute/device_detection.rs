use {
    crate::component::{
        bindings::fastly::compute::{device_detection, types},
        device_detection as shared,
    },
    crate::linking::ComponentCtx,
};

impl device_detection::Host for ComponentCtx {
    async fn lookup(
        &mut self,
        user_agent: String,
        max_len: u64,
    ) -> Result<Option<String>, types::Error> {
        shared::lookup(self, user_agent, max_len).await
    }
}
