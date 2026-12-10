//! The `fastly:compute/http-req` hostcalls written once over [`ComputeStore`], with the request
//! as a [`HostRequest`]. The others stay with the trait impls (`component::compute::http_req`),
//! with the helpers below that take the sandbox.

use crate::component::trappable::{TrappableError, TrappableErrorWithDetail};
use {
    crate::component::{
        bindings::fastly::compute::{http_body, http_req, http_resp, http_types, types},
        bridge::{AsyncComputeStore, ComputeStore, HostRequest},
    },
    crate::handoff::HandoffInfo,
    crate::{
        error::Error, sandbox::PeekableTask, sandbox::PendingHandoff, sandbox::Sandbox,
        sandbox::ViceroyRequestMetadata, upstream,
    },
    http::request::Request,
    std::time::Duration,
    wasmtime::component::Resource,
};

pub(crate) async fn redirect_to_websocket_proxy<S: AsyncComputeStore>(
    store: &mut S,
    req_handle: Resource<S::Request>,
    backend: Resource<String>,
) -> Result<(), TrappableError> {
    let pending = store.with_ctx(|ctx| {
        let redirect_info = HandoffInfo {
            backend_name: ctx.wasi_table.get(&backend)?.clone(),
            request_info: S::Request::handoff_info(ctx, req_handle),
        };
        Ok::<_, TrappableError>(ctx.sandbox.start_redirect_to_backend(redirect_info)?)
    })?;
    finish_handoff(store, pending).await
}

pub(crate) async fn redirect_to_grip_proxy<S: AsyncComputeStore>(
    store: &mut S,
    req_handle: Resource<S::Request>,
    backend: Resource<String>,
) -> Result<(), TrappableError> {
    let pending = store.with_ctx(|ctx| {
        let redirect_info = HandoffInfo {
            backend_name: ctx.wasi_table.get(&backend)?.clone(),
            request_info: S::Request::handoff_info(ctx, req_handle),
        };
        Ok::<_, TrappableError>(ctx.sandbox.start_redirect_to_pushpin(redirect_info)?)
    })?;
    finish_handoff(store, pending).await
}

/// Completes a handoff that found the downstream response channel full, once it has room.
///
/// It waits outside the store, holding no state.
async fn finish_handoff<S: AsyncComputeStore>(
    store: &mut S,
    pending: Option<PendingHandoff>,
) -> Result<(), TrappableError> {
    let Some(pending) = pending else {
        return Ok(());
    };
    let reserved = pending.reserve().await;
    store.with_ctx(|ctx| Ok(ctx.sandbox.complete_handoff(reserved)?))
}

pub(crate) fn upgrade_websocket(
    _sandbox: &mut Sandbox,
    _backend: &str,
) -> Result<(), TrappableError> {
    Err(Error::NotAvailable("WebSocket upgrade").into())
}

pub(crate) async fn send(
    sandbox: &mut Sandbox,
    h: Resource<http_req::Request>,
    b: Resource<http_body::Body>,
    backend_name: &str,
) -> Result<http_resp::ResponseWithBody, TrappableErrorWithDetail> {
    // prepare the request
    let req_parts = sandbox.take_request_parts(h.into()).unwrap();
    let req_body = sandbox.take_body(b.into()).unwrap();
    let req = Request::from_parts(req_parts, req_body);
    let backend = sandbox
        .backend(backend_name)
        .ok_or_else(|| Error::UnknownBackend(backend_name.to_owned()))
        .map_err(TrappableError::from)
        .map_err(TrappableError::with_empty_detail)?;

    // synchronously send the request
    // This initial implementation ignores the error detail field
    let tls_config = sandbox.tls_config();
    let resp = upstream::send_request(req, backend, backend_name, tls_config)
        .await
        .map_err(TrappableError::from)
        .map_err(TrappableError::with_empty_detail)?;
    let (resp_handle, body_handle) = sandbox.insert_response(resp);
    Ok((resp_handle.into(), body_handle.into()))
}

pub(crate) async fn send_uncached(
    sandbox: &mut Sandbox,
    h: Resource<http_req::Request>,
    b: Resource<http_body::Body>,
    backend_name: &str,
) -> Result<http_resp::ResponseWithBody, TrappableErrorWithDetail> {
    // This initial implementation ignores the error detail field
    send(sandbox, h, b, backend_name).await
}

pub(crate) async fn send_async(
    sandbox: &mut Sandbox,
    h: Resource<http_req::Request>,
    b: Resource<http_body::Body>,
    backend_name: &str,
) -> Result<Resource<http_req::PendingRequest>, TrappableError> {
    // prepare the request
    let req_parts = sandbox.take_request_parts(h.into())?;
    let req_body = sandbox.take_body(b.into())?;
    let req = Request::from_parts(req_parts, req_body);
    let backend = sandbox
        .backend(backend_name)
        .ok_or(types::Error::GenericError)?;

    // asynchronously send the request
    let tls_config = sandbox.tls_config();
    let task = PeekableTask::spawn(upstream::send_request(
        req,
        backend,
        backend_name,
        tls_config,
    ))
    .await;

    // return a handle to the pending request
    Ok(sandbox.insert_pending_request(task).into())
}

pub(crate) async fn send_async_uncached(
    sandbox: &mut Sandbox,
    h: Resource<http_req::Request>,
    b: Resource<http_body::Body>,
    backend_name: &str,
) -> Result<Resource<http_req::PendingRequest>, TrappableError> {
    send_async(sandbox, h, b, backend_name).await
}

pub(crate) async fn send_async_uncached_streaming(
    sandbox: &mut Sandbox,
    h: Resource<http_req::Request>,
    b: Resource<http_body::Body>,
    backend_name: &str,
) -> Result<Resource<http_req::PendingRequest>, TrappableError> {
    send_async_streaming(sandbox, h, b, backend_name).await
}

pub(crate) async fn send_async_streaming(
    sandbox: &mut Sandbox,
    h: Resource<http_req::Request>,
    b: Resource<http_body::Body>,
    backend_name: &str,
) -> Result<Resource<http_req::PendingRequest>, TrappableError> {
    // prepare the request
    let req_parts = sandbox.take_request_parts(h.into())?;
    let req_body = sandbox.begin_streaming(b.into())?;
    let req = Request::from_parts(req_parts, req_body);
    let backend = sandbox
        .backend(backend_name)
        .ok_or(types::Error::GenericError)?;

    // asynchronously send the request
    let tls_config = sandbox.tls_config();
    let task = PeekableTask::spawn(upstream::send_request(
        req,
        backend,
        backend_name,
        tls_config,
    ))
    .await;

    // return a handle to the pending request
    Ok(sandbox.insert_pending_request(task).into())
}

/// Additional fields in CacheOverride. These aren't exposed directly as record fields, only via
/// resource getters/setters, so they can be extended.
#[derive(Default)]
pub struct ExtraCacheOverrideDetails {
    lookup_timeout: Option<Duration>,
}

pub(crate) fn get_uri<S: ComputeStore>(
    s: &mut S,
    req: Resource<S::Request>,
    max_len: u64,
) -> Result<String, TrappableError> {
    let uri = s.with_ctx(|ctx| S::Request::get_uri(ctx, req))?;
    if uri.len() > usize::try_from(max_len).unwrap() {
        return Err(types::Error::BufferLen(u64::try_from(uri.len()).unwrap()).into());
    }
    Ok(uri)
}

pub(crate) fn set_uri<S: ComputeStore>(
    s: &mut S,
    req: Resource<S::Request>,
    uri: String,
) -> Result<(), TrappableError> {
    s.with_ctx(|ctx| S::Request::set_uri(ctx, req, uri))
}

pub(crate) fn get_version<S: ComputeStore>(
    s: &mut S,
    req: Resource<S::Request>,
) -> Result<http_types::HttpVersion, TrappableError> {
    let version = s.with_ctx(|ctx| S::Request::version(ctx, req))?;
    Ok(http_types::HttpVersion::try_from(version)?)
}

pub(crate) fn set_version<S: ComputeStore>(
    s: &mut S,
    req: Resource<S::Request>,
    version: http_types::HttpVersion,
) -> Result<(), TrappableError> {
    s.with_ctx(|ctx| S::Request::set_version(ctx, req, hyper::Version::from(version)))
}

pub(crate) fn set_cache_override<S: ComputeStore>(
    _s: &mut S,
    _req: Resource<S::Request>,
    _cache_override: http_req::CacheOverride,
) -> Result<(), TrappableError> {
    // For now, we ignore caching directives because we never cache anything
    Ok(())
}

pub(crate) fn set_auto_decompress_response<S: ComputeStore>(
    s: &mut S,
    req: Resource<S::Request>,
    encodings: http_types::ContentEncodings,
) -> Result<(), TrappableError> {
    // NOTE: We're going to hide this flag in the extensions of the request in order to decrease
    // the book-keeping burden inside Sandbox. The flag will get picked up later, in `send_request`.
    s.with_ctx(|ctx| {
        let extensions = S::Request::extensions_mut(ctx, req)?;

        let encodings =
            crate::wiggle_abi::types::ContentEncodings::try_from(encodings.as_array()[0])?;

        match extensions.get_mut::<ViceroyRequestMetadata>() {
            None => {
                extensions.insert(ViceroyRequestMetadata {
                    auto_decompress_encodings: encodings,
                    ..Default::default()
                });
            }
            Some(vrm) => {
                vrm.auto_decompress_encodings = encodings;
            }
        }

        Ok(())
    })
}

pub(crate) fn set_framing_headers_mode<S: ComputeStore>(
    s: &mut S,
    req: Resource<S::Request>,
    mode: http_types::FramingHeadersMode,
) -> Result<(), TrappableError> {
    let normalized_mode = match mode {
        http_types::FramingHeadersMode::Automatic => {
            crate::wiggle_abi::types::FramingHeadersMode::Automatic
        }
        http_types::FramingHeadersMode::ManuallyFromHeaders => {
            crate::wiggle_abi::types::FramingHeadersMode::ManuallyFromHeaders
        }
    };

    s.with_ctx(|ctx| {
        let extensions = S::Request::extensions_mut(ctx, req)?;

        match extensions.get_mut::<ViceroyRequestMetadata>() {
            None => {
                extensions.insert(ViceroyRequestMetadata {
                    framing_headers_mode: normalized_mode,
                    ..Default::default()
                });
            }
            Some(vrm) => {
                vrm.framing_headers_mode = normalized_mode;
            }
        }

        Ok(())
    })
}

pub(crate) fn new_extra_cache_override_details(
    s: &mut impl ComputeStore,
) -> wasmtime::Result<Resource<ExtraCacheOverrideDetails>> {
    Ok(s.with_ctx(|ctx| ctx.wasi_table.push(ExtraCacheOverrideDetails::default()))?)
}

pub(crate) fn set_lookup_timeout(
    s: &mut impl ComputeStore,
    details: Resource<ExtraCacheOverrideDetails>,
    timeout_ms: u32,
) -> wasmtime::Result<()> {
    s.with_ctx(|ctx| {
        ctx.wasi_table.get_mut(&details)?.lookup_timeout =
            Some(Duration::from_millis(timeout_ms as u64));
        Ok(())
    })
}

pub(crate) fn drop_extra_cache_override_details(
    s: &mut impl ComputeStore,
    details: Resource<ExtraCacheOverrideDetails>,
) -> wasmtime::Result<()> {
    s.with_ctx(|ctx| ctx.wasi_table.delete(details))?;
    Ok(())
}
