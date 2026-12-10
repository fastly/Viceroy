//! The `fastly:compute/http-downstream` hostcalls, written once over [`ComputeStore`].
//!
//! The trait impls (`component::compute::http_downstream`) only call these.

use crate::component::trappable::TrappableError;
use {
    crate::component::{
        bindings::fastly::compute::{http_downstream as p2, types},
        bridge::{AsyncComputeStore, ComputeStore, HostRequest},
        compute::headers::get_names,
    },
    crate::error::Error,
    wasmtime::component::Resource,
};

pub struct ExtraBotCategory {
    pub raw: u32,
}

pub(crate) async fn fastly_key_is_valid<S: AsyncComputeStore>(
    s: &mut S,
    h: Resource<S::Request>,
) -> Result<bool, TrappableError> {
    s.with_ctx(|ctx| S::Request::check_fastly_key(ctx, h))
}

pub(crate) fn extra_bot_category_as_raw(
    s: &mut impl ComputeStore,
    h: Resource<ExtraBotCategory>,
) -> wasmtime::Result<u32> {
    s.with_ctx(|ctx| Ok(ctx.wasi_table.get(&h)?.raw))
}

pub(crate) fn extra_bot_category_drop(
    s: &mut impl ComputeStore,
    h: Resource<ExtraBotCategory>,
) -> wasmtime::Result<()> {
    s.with_ctx(|ctx| ctx.wasi_table.delete(h))?;
    Ok(())
}

pub(crate) fn downstream_client_ip_addr<S: ComputeStore>(
    s: &mut S,
    h: Resource<S::Request>,
) -> wasmtime::Result<Option<types::IpAddress>> {
    s.with_ctx(|ctx| {
        Ok(S::Request::try_downstream_metadata(ctx, h).map(|m| m.client_addr.ip().into()))
    })
}
pub(crate) fn downstream_server_ip_addr<S: ComputeStore>(
    s: &mut S,
    h: Resource<S::Request>,
) -> wasmtime::Result<Option<types::IpAddress>> {
    s.with_ctx(|ctx| {
        Ok(S::Request::try_downstream_metadata(ctx, h).map(|m| m.server_addr.ip().into()))
    })
}
pub(crate) fn downstream_client_ddos_detected<S: ComputeStore>(
    _s: &mut S,
    _h: Resource<S::Request>,
) -> Result<bool, TrappableError> {
    Ok(false)
}
/// Stubs for metadata that Viceroy does not support, as its downstream connections have no TLS.
///
/// Each validates the handle normally, but always returns `Ok(None)` rather than a meaningful value.
macro_rules! no_tls_data {
    ($($name:ident($($arg:ident: $ty:ty),*) -> $t:ty;)*) => {
        $(
            pub(crate) fn $name<S: ComputeStore>(
                s: &mut S,
                h: Resource<S::Request>,
                $($arg: $ty),*
            ) -> Result<Option<$t>, TrappableError> {
                s.with_ctx(|ctx| {
                    let _ = S::Request::downstream_metadata(ctx, h)?;
                    Ok(None)
                })
            }
        )*
    };
}
no_tls_data! {
    downstream_tls_cipher_openssl_name(_max_len: u64) -> Vec<u8>;
    downstream_tls_protocol(_max_len: u64) -> Vec<u8>;
    downstream_tls_client_servername(_max_len: u64) -> String;
    downstream_tls_client_hello(_max_len: u64) -> Vec<u8>;
    downstream_tls_raw_client_certificate(_max_len: u64) -> Vec<u8>;
    downstream_tls_client_cert_verify_result() -> p2::ClientCertVerifyResult;
    downstream_tls_ja3_md5() -> Vec<u8>;
    downstream_tls_ja4(_max_len: u64) -> String;
}

pub(crate) fn downstream_client_h2_fingerprint<S: ComputeStore>(
    s: &mut S,
    h: Resource<S::Request>,
    _max_len: u64,
) -> Result<String, TrappableError> {
    s.with_ctx(|ctx| {
        let _ = S::Request::downstream_metadata(ctx, h)?;
        Err(Error::MissingDownstreamMetadata.into())
    })
}
pub(crate) fn downstream_client_request_id<S: ComputeStore>(
    s: &mut S,
    h: Resource<S::Request>,
    max_len: u64,
) -> Result<String, TrappableError> {
    s.with_ctx(|ctx| {
        let result = format!("{:032x}", S::Request::downstream_metadata(ctx, h)?.req_id);

        if result.len() > usize::try_from(max_len).unwrap() {
            return Err(types::Error::BufferLen(u64::try_from(result.len()).unwrap()).into());
        }

        Ok(result)
    })
}
pub(crate) fn downstream_client_oh_fingerprint<S: ComputeStore>(
    s: &mut S,
    h: Resource<S::Request>,
    _max_len: u64,
) -> Result<String, TrappableError> {
    s.with_ctx(|ctx| {
        let _ = S::Request::downstream_metadata(ctx, h)?;
        Err(Error::MissingDownstreamMetadata.into())
    })
}
pub(crate) fn downstream_compliance_region<S: ComputeStore>(
    s: &mut S,
    h: Resource<S::Request>,
    region_max_len: u64,
) -> Result<Option<String>, TrappableError> {
    s.with_ctx(|ctx| {
        let region = &S::Request::downstream_metadata(ctx, h)?.compliance_region;
        let region_len = region.len();

        match u64::try_from(region_len) {
            Ok(region_len) if region_len <= region_max_len => Ok(Some(region.to_owned())),
            too_large => Err(types::Error::BufferLen(too_large.unwrap_or(0)).into()),
        }
    })
}
pub(crate) fn downstream_original_header_names<S: ComputeStore>(
    s: &mut S,
    h: Resource<S::Request>,
    max_len: u64,
    cursor: u32,
) -> Result<(String, Option<u32>), TrappableError> {
    s.with_ctx(|ctx| {
        let headers = &S::Request::downstream_metadata(ctx, h)?.original_headers;
        Ok(get_names(headers.keys(), max_len, cursor)?)
    })
}
pub(crate) fn downstream_original_header_count<S: ComputeStore>(
    s: &mut S,
    h: Resource<S::Request>,
) -> Result<u32, TrappableError> {
    s.with_ctx(|ctx| {
        Ok(S::Request::downstream_metadata(ctx, h)?
            .original_headers
            .len()
            .try_into()
            .expect("More than u32::MAX headers"))
    })
}
pub(crate) fn downstream_bot_analyzed<S: ComputeStore>(
    s: &mut S,
    h: Resource<S::Request>,
) -> Result<bool, TrappableError> {
    s.with_ctx(|ctx| {
        let headers = &S::Request::downstream_metadata(ctx, h)?.original_headers;
        Ok(headers
            .get("x-fastly-bot-analyzed")
            .map(|a| a == "true")
            .unwrap_or_default())
    })
}
pub(crate) fn downstream_bot_detected<S: ComputeStore>(
    s: &mut S,
    h: Resource<S::Request>,
) -> Result<bool, TrappableError> {
    s.with_ctx(|ctx| {
        let headers = &S::Request::downstream_metadata(ctx, h)?.original_headers;
        Ok(headers
            .get("x-fastly-bot-detected")
            .map(|a| a == "true")
            .unwrap_or_default())
    })
}
pub(crate) fn downstream_bot_name<S: ComputeStore>(
    s: &mut S,
    h: Resource<S::Request>,
    max_len: u64,
) -> Result<Option<String>, TrappableError> {
    s.with_ctx(|ctx| {
        let headers = &S::Request::downstream_metadata(ctx, h)?.original_headers;
        let name = headers
            .get("x-fastly-bot-name")
            .and_then(|n| n.to_str().ok())
            .map(|n| n.to_string());
        if let Some(name) = &name
            && name.len() > max_len as usize
        {
            Err(types::Error::LimitExceeded.into())
        } else {
            Ok(name)
        }
    })
}
pub(crate) fn downstream_bot_category<S: ComputeStore>(
    s: &mut S,
    h: Resource<S::Request>,
    max_len: u64,
) -> Result<Option<String>, TrappableError> {
    s.with_ctx(|ctx| {
        let headers = &S::Request::downstream_metadata(ctx, h)?.original_headers;
        let name = headers
            .get("x-fastly-bot-category")
            .and_then(|n| n.to_str().ok())
            .map(|n| n.to_string());
        if let Some(name) = &name
            && name.len() > max_len as usize
        {
            Err(types::Error::LimitExceeded.into())
        } else {
            Ok(name)
        }
    })
}
pub(crate) fn downstream_bot_category_kind<S: ComputeStore>(
    s: &mut S,
    h: Resource<S::Request>,
) -> Result<Option<p2::BotCategory>, TrappableError> {
    s.with_ctx(|ctx| {
        let kind = S::Request::downstream_metadata(ctx, h)?
            .original_headers
            .get("x-fastly-bot-category")
            .and_then(|n| n.to_str().ok());
        if let Some(kind) = kind {
            Ok(Some(match kind.to_lowercase().as_ref() {
                "none" | "0" => p2::BotCategory::None,
                "suspected" | "1" => p2::BotCategory::Suspected,
                "accessibility" | "2" => p2::BotCategory::Accessibility,
                "ai-crawler" | "3" => p2::BotCategory::AiCrawler,
                "ai-fetcher" | "4" => p2::BotCategory::AiFetcher,
                "content-fetcher" | "5" => p2::BotCategory::ContentFetcher,
                "monitoring-site-tools" | "6" => p2::BotCategory::MonitoringSiteTools,
                "online-marketing" | "7" => p2::BotCategory::OnlineMarketing,
                "page-preview" | "8" => p2::BotCategory::PagePreview,
                "platform-integration" | "9" => p2::BotCategory::PlatformIntegrations,
                "research" | "10" => p2::BotCategory::Research,
                "search-engine-crawler" | "11" => p2::BotCategory::SearchEngineCrawler,
                "search-engine-optimization" | "12" => p2::BotCategory::SearchEngineOptimization,
                "security-tools" | "13" => p2::BotCategory::SecurityTools,
                other => {
                    let k = if other == "headless" {
                        14
                    } else {
                        other.parse().map_err(|_| types::Error::GenericError)?
                    };
                    let resource = ExtraBotCategory { raw: k };
                    ctx.wasi_table
                        .push(resource)
                        .map_err(|_| types::Error::GenericError)
                        .map(p2::BotCategory::Extra)?
                }
            }))
        } else {
            Ok(None)
        }
    })
}
pub(crate) fn downstream_bot_verified<S: ComputeStore>(
    s: &mut S,
    h: Resource<S::Request>,
) -> Result<Option<bool>, TrappableError> {
    s.with_ctx(|ctx| {
        let headers = &S::Request::downstream_metadata(ctx, h)?.original_headers;
        Ok(headers.get("x-fastly-bot-analyzed").map(|a| a == "true"))
    })
}
// Viceroy has no data on whether clients use proxies or VPNs.
macro_rules! no_resvpnproxy_data {
    ($($name:ident,)*) => {
        $(
            pub(crate) fn $name<S: ComputeStore>(
                _s: &mut S,
                _h: Resource<S::Request>,
            ) -> Result<Option<bool>, TrappableError> {
                Ok(None)
            }
        )*
    };
}
no_resvpnproxy_data! {
    downstream_resvpnproxy_is_anonymous,
    downstream_resvpnproxy_is_anonymous_vpn,
    downstream_resvpnproxy_is_hosting_provider,
    downstream_resvpnproxy_is_proxy_over_vpn,
    downstream_resvpnproxy_is_public_proxy,
    downstream_resvpnproxy_is_relay_proxy,
    downstream_resvpnproxy_is_residential_proxy,
    downstream_resvpnproxy_is_smart_dns_proxy,
    downstream_resvpnproxy_is_tor_exit_node,
    downstream_resvpnproxy_is_vpn_datacenter,
}

pub(crate) fn downstream_resvpnproxy_vpn_service_name<S: ComputeStore>(
    _s: &mut S,
    _h: Resource<S::Request>,
    _max_len: u64,
) -> Result<Option<String>, TrappableError> {
    Ok(None)
}
pub(crate) fn downstream_visits_this_service<S: ComputeStore>(
    _s: &mut S,
) -> Result<u64, TrappableError> {
    Err(Error::Unsupported {
        msg: "`downstream_visits_this_service` not yet supported",
    }
    .into())
}
pub(crate) fn downstream_visits_this_pop<S: ComputeStore>(
    _s: &mut S,
) -> Result<u64, TrappableError> {
    Err(Error::Unsupported {
        msg: "`downstream_visits_this_pop` not yet supported",
    }
    .into())
}
