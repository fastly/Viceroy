use crate::component::trappable::TrappableError;
use {
    crate::component::{bindings::fastly::compute::device_detection, device_detection as shared},
    crate::linking::ComponentCtx,
};

impl device_detection::Host for ComponentCtx {
    async fn lookup(
        &mut self,
        user_agent: String,
        max_len: u64,
    ) -> Result<Option<String>, TrappableError> {
        shared::lookup(self, user_agent, max_len).await
    }
}
