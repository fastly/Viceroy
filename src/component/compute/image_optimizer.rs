use crate::component::trappable::TrappableError;
use {
    crate::component::{
        bindings::fastly::compute::{http_body, http_req, http_resp, image_optimizer},
        image_optimizer as shared,
    },
    crate::linking::ComponentCtx,
    wasmtime::component::Resource,
};

impl image_optimizer::Host for ComponentCtx {
    fn transform_image_optimizer_request(
        &mut self,
        origin_image_request: Resource<http_req::Request>,
        _origin_image_request_body: Option<Resource<http_body::Body>>,
        origin_image_request_backend: Resource<String>,
        io_transform_config: image_optimizer::ImageOptimizerTransformOptions,
    ) -> Result<http_resp::ResponseWithBody, TrappableError> {
        shared::send_to_image_optimizer(
            self,
            origin_image_request,
            origin_image_request_backend,
            io_transform_config,
        )
    }

    fn send_to_image_optimizer(
        &mut self,
        origin_image_request: Resource<http_req::Request>,
        _origin_image_request_body: Option<Resource<http_body::Body>>,
        origin_image_request_backend: Resource<String>,
        io_transform_config: image_optimizer::ImageOptimizerTransformOptions,
    ) -> Result<http_resp::ResponseWithBody, TrappableError> {
        shared::send_to_image_optimizer(
            self,
            origin_image_request,
            origin_image_request_backend,
            io_transform_config,
        )
    }
}

impl image_optimizer::HostExtraImageOptimizerTransformOptions for ComponentCtx {
    fn drop(
        &mut self,
        _options: Resource<image_optimizer::ExtraImageOptimizerTransformOptions>,
    ) -> wasmtime::Result<()> {
        Ok(())
    }
}
