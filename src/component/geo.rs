//! The `fastly:compute/geo` hostcalls, written once over [`AsyncComputeStore`].

use crate::component::trappable::TrappableError;
use crate::component::{bindings::fastly::compute::types, bridge::AsyncComputeStore};
use crate::error;

pub(crate) async fn lookup(
    s: &mut impl AsyncComputeStore,
    addr: types::IpAddress,
    max_len: u64,
) -> Result<String, TrappableError> {
    // A map lookup, which doesn't wait, so it runs in the store.
    let json = s.with_ctx(|ctx| {
        ctx.sandbox
            .geolocation_lookup(&addr.into())
            .unwrap_or_default()
    });

    if json.len() > usize::try_from(max_len).unwrap() {
        return Err(error::Error::BufferLengthError {
            buf: "geo_out",
            len: "geo_max_len",
        }
        .into());
    }

    Ok(json)
}
