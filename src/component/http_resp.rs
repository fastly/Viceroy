//! The `fastly:compute/http-resp` hostcalls written once over [`ComputeStore`], with the
//! response as a [`HostResponse`]. The others stay with the trait impls
//! (`component::compute::http_resp`).

use crate::component::trappable::{Trappable, TrappableError};
use {
    crate::component::{
        bindings::fastly::compute::{http_resp, http_types, types},
        bridge::{ComputeStore, HostResponse},
    },
    crate::{error::Error, sandbox::ViceroyResponseMetadata, upstream},
    wasmtime::component::Resource,
};

pub(crate) fn get_version<S: ComputeStore>(
    s: &mut S,
    resp: Resource<S::Response>,
) -> Result<http_types::HttpVersion, TrappableError> {
    let version = s.with_ctx(|ctx| S::Response::version(ctx, resp))?;
    Ok(http_types::HttpVersion::try_from(version)?)
}

pub(crate) fn set_version<S: ComputeStore>(
    s: &mut S,
    resp: Resource<S::Response>,
    version: http_types::HttpVersion,
) -> Result<(), TrappableError> {
    s.with_ctx(|ctx| S::Response::set_version(ctx, resp, hyper::Version::from(version)))
}

pub(crate) fn set_framing_headers_mode<S: ComputeStore>(
    s: &mut S,
    resp: Resource<S::Response>,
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
        let extensions = S::Response::extensions_mut(ctx, resp)?;

        match extensions.get_mut::<ViceroyResponseMetadata>() {
            None => {
                extensions.insert(ViceroyResponseMetadata {
                    framing_headers_mode: normalized_mode,
                    // future note: at time of writing, this is the only field of
                    // this structure, but there is an intention to add more fields.
                    // When we do, and if/when an error appears, what you're looking
                    // for is:
                    // ..Default::default()
                });
            }
            Some(vrm) => {
                vrm.framing_headers_mode = normalized_mode;
            }
        }

        Ok(())
    })
}

pub(crate) fn set_http_keepalive_mode<S: ComputeStore>(
    _s: &mut S,
    _resp: Resource<S::Response>,
    mode: http_resp::KeepaliveMode,
) -> Result<(), TrappableError> {
    match mode {
        http_resp::KeepaliveMode::NoKeepalive => Err(Error::NotAvailable("No Keepalive").into()),
        http_resp::KeepaliveMode::Automatic => Ok(()),
    }
}

pub(crate) fn set_transport_cwnd_hint<S: ComputeStore>(
    s: &mut S,
    resp: Resource<S::Response>,
    _cwnd: u32,
) -> Result<(), TrappableError> {
    // only validate input (as a side effect of looking up the response)
    s.with_ctx(|ctx| S::Response::extensions(ctx, resp).map(|_| ()))
}

pub(crate) fn set_transport_cc_algo_hint<S: ComputeStore>(
    s: &mut S,
    resp: Resource<S::Response>,
    _algorithm: String,
) -> Result<(), TrappableError> {
    // only validate input (as a side effect of looking up the response)
    s.with_ctx(|ctx| S::Response::extensions(ctx, resp).map(|_| ()))
}

pub(crate) fn get_remote_ip_addr<S: ComputeStore>(
    s: &mut S,
    resp: Resource<S::Response>,
) -> wasmtime::Result<Option<types::IpAddress>> {
    s.with_ctx(|ctx| {
        Ok(S::Response::extensions(ctx, resp)
            .map_err(Trappable::into_trap)?
            .get::<upstream::ConnMetadata>()
            .map(|md| md.remote_addr.ip().into()))
    })
}

pub(crate) fn get_remote_port<S: ComputeStore>(
    s: &mut S,
    resp: Resource<S::Response>,
) -> wasmtime::Result<Option<u16>> {
    s.with_ctx(|ctx| {
        Ok(S::Response::extensions(ctx, resp)
            .map_err(Trappable::into_trap)?
            .get::<upstream::ConnMetadata>()
            .map(|md| md.remote_addr.port()))
    })
}

pub(crate) fn get_reason_phrase<S: ComputeStore>(
    s: &mut S,
    resp: Resource<S::Response>,
    max_len: u64,
) -> Result<Vec<u8>, TrappableError> {
    let phrase = s.with_ctx(|ctx| S::Response::reason_phrase(ctx, resp))?;
    let len = u64::try_from(phrase.len()).unwrap();

    if len > max_len {
        Err(types::Error::BufferLen(len).into())
    } else {
        Ok(phrase)
    }
}
