use crate::component::trappable::TrappableOpenError;
use {
    crate::component::bindings::fastly::compute::{log, types},
    crate::linking::{ComponentCtx, SandboxView},
    lazy_static::lazy_static,
    wasmtime::component::Resource,
};

fn is_reserved_endpoint(name: &[u8]) -> bool {
    use regex::bytes::{RegexSet, RegexSetBuilder};
    const RESERVED_ENDPOINTS: &[&str] = &["^stdout$", "^stderr$", "^fst_managed_"];
    lazy_static! {
        static ref RESERVED_ENDPOINT_RE: RegexSet = RegexSetBuilder::new(RESERVED_ENDPOINTS)
            .case_insensitive(true)
            .build()
            .unwrap();
    }
    RESERVED_ENDPOINT_RE.is_match(name)
}

impl log::Host for ComponentCtx {}

impl log::HostEndpoint for ComponentCtx {
    fn open(&mut self, name: String) -> Result<Resource<log::Endpoint>, TrappableOpenError> {
        let name = name.as_bytes();

        if is_reserved_endpoint(name) {
            return Err(types::OpenError::Reserved.into());
        }

        Ok(self.sandbox_mut().log_endpoint_handle(name).into())
    }

    fn clone(
        &mut self,
        h: Resource<log::Endpoint>,
    ) -> Result<Resource<log::Endpoint>, wasmtime::Error> {
        // `h` is borrowed, and an endpoint is only a handle to the sandbox's endpoint, so the
        // clone is a new owned resource for the same handle. Returning `h` itself hands back a
        // borrow as an owned resource, which Wasmtime rejects.
        Ok(Resource::new_own(h.rep()))
    }

    fn write(&mut self, h: Resource<log::Endpoint>, msg: Vec<u8>) -> wasmtime::Result<()> {
        let endpoint = self.sandbox().log_endpoint(h.into()).unwrap();
        // The log API is infallible, so if we get an error, warn about it
        // rather than bubbling it up through the log API.
        match endpoint.write_entry(&msg) {
            Ok(()) => {}
            Err(err) => tracing::error!("Error writing log message: {:?}", err),
        };
        Ok(())
    }

    fn drop(&mut self, _endpoint: Resource<log::Endpoint>) -> wasmtime::Result<()> {
        Ok(())
    }
}
