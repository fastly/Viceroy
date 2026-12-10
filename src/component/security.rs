//! The `fastly:compute/security` hostcalls, written once over [`ComputeStore`].

use crate::component::trappable::TrappableError;
use {
    crate::component::{
        bindings::fastly::compute::{security, types},
        bridge::ComputeStore,
    },
    crate::error::Error,
    crate::sandbox::Sandbox,
    wasmtime::component::Resource,
};

pub struct ExtraInspectOptions;

pub(crate) fn inspect<S: ComputeStore>(
    s: &mut S,
    ds_req: Resource<S::Request>,
    ds_body: S::GuestBody,
    info: security::InspectOptions,
    buf_max_len: u64,
) -> Result<String, TrappableError> {
    // Make sure we're given valid handles, even though we won't use them.
    s.security_validate_inspect_inputs(ds_req, &ds_body)?;
    drop(ds_body);
    s.with_ctx(|ctx| ngwaf_response(&ctx.sandbox, info, buf_max_len))
}

/// The mock NGWAF response.
fn ngwaf_response(
    sandbox: &Sandbox,
    info: security::InspectOptions,
    buf_max_len: u64,
) -> Result<String, TrappableError> {
    // For now, corp and workspace arguments are required to actually generate the hostname,
    // but in the future, the lookaside service will be generated using the customer ID, and
    // it will be okay for them to be unspecified or empty.
    if info.corp.is_none() || info.workspace.is_none() {
        return Err(Error::InvalidArgument.into());
    }

    if info.corp.unwrap().is_empty() || info.workspace.unwrap().is_empty() {
        return Err(Error::InvalidArgument.into());
    }

    // Return the mock NGWAF response.
    let ngwaf_resp = sandbox.ngwaf_response();
    let ngwaf_resp_len = ngwaf_resp.len();

    match u64::try_from(ngwaf_resp_len) {
        Ok(ngwaf_resp_len) if ngwaf_resp_len <= buf_max_len => Ok(ngwaf_resp),
        too_large => Err(types::Error::BufferLen(too_large.unwrap_or(0)).into()),
    }
}
