//! The `fastly:compute/device-detection` hostcalls, written once over [`AsyncComputeStore`].

use crate::component::trappable::TrappableError;
use crate::component::{bindings::fastly::compute::types, bridge::AsyncComputeStore};

pub(crate) async fn lookup(
    s: &mut impl AsyncComputeStore,
    user_agent: String,
    max_len: u64,
) -> Result<Option<String>, TrappableError> {
    // A map lookup, which doesn't wait, so it runs in the store.
    if let Some(result) = s.with_ctx(|ctx| ctx.sandbox.device_detection_lookup(&user_agent)) {
        if result.len() > max_len as usize {
            return Err(types::Error::BufferLen(u64::try_from(result.len()).unwrap_or(0)).into());
        }

        Ok(Some(result))
    } else {
        Ok(None)
    }
}
