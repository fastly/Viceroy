//! The `fastly:compute/image-optimizer` hostcalls, written once over [`ComputeStore`].

use crate::component::trappable::TrappableError;
use {
    crate::component::{
        bindings::fastly::compute::{image_optimizer, types},
        bridge::ComputeStore,
    },
    wasmtime::component::Resource,
};

pub struct ExtraImageOptimizerTransformOptions;

/// Viceroy has no image optimizer. `Resp` is the response each ABI returns.
///
/// The request is given up. (P2's `transform-image-optimizer-request` only lends it, which is
/// fine, as P2 leaves a request it gives up alone.)
pub(crate) fn send_to_image_optimizer<S: ComputeStore, Resp>(
    s: &mut S,
    origin_image_request: Resource<S::Request>,
    origin_image_request_backend: Resource<String>,
    _io_transform_config: image_optimizer::ImageOptimizerTransformOptions,
) -> Result<Resp, TrappableError> {
    let backend = s.get_resource(&origin_image_request_backend);
    s.discard_request(origin_image_request);
    backend?;
    Err(types::Error::Unsupported.into())
}
