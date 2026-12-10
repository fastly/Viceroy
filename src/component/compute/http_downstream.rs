use crate::component::trappable::TrappableError;
use {
    crate::component::bindings::fastly::compute::{http_body, http_downstream, http_req, types},
    crate::component::http_downstream as shared,
    crate::linking::{ComponentCtx, SandboxView},
    crate::wiggle_abi::types::RequestPromiseHandle,
    std::time::Duration,
    wasmtime::component::Resource,
};

pub use crate::component::http_downstream::ExtraBotCategory;

impl http_downstream::Host for ComponentCtx {
    async fn next_request(
        &mut self,
        options: http_downstream::NextRequestOptions,
    ) -> Result<Resource<http_downstream::PendingRequest>, TrappableError> {
        let timeout = options.timeout_ms.map(Duration::from_millis);
        let handle = self
            .sandbox_mut()
            .register_pending_downstream_req(timeout)
            .await?;

        let handle = RequestPromiseHandle::from(handle);

        Ok(handle.into())
    }

    async fn await_request(
        &mut self,
        handle: Resource<http_downstream::PendingRequest>,
    ) -> Result<Option<(Resource<http_req::Request>, Resource<http_body::Body>)>, TrappableError>
    {
        let handle = RequestPromiseHandle::from(handle).into();
        let Some((req, body)) = self.sandbox_mut().await_downstream_req(handle).await? else {
            return Ok(None);
        };

        Ok(Some((req.into(), body.into())))
    }

    fn downstream_client_ip_addr(
        &mut self,
        h: Resource<http_req::Request>,
    ) -> wasmtime::Result<Option<types::IpAddress>> {
        Ok(shared::downstream_client_ip_addr(self, h).unwrap())
    }

    fn downstream_server_ip_addr(
        &mut self,
        h: Resource<http_req::Request>,
    ) -> wasmtime::Result<Option<types::IpAddress>> {
        Ok(shared::downstream_server_ip_addr(self, h).unwrap())
    }

    fn downstream_client_ddos_detected(
        &mut self,
        h: Resource<http_req::Request>,
    ) -> Result<bool, TrappableError> {
        shared::downstream_client_ddos_detected(self, h)
    }

    fn downstream_tls_cipher_openssl_name(
        &mut self,
        h: Resource<http_req::Request>,
        max_len: u64,
    ) -> Result<Option<Vec<u8>>, TrappableError> {
        shared::downstream_tls_cipher_openssl_name(self, h, max_len)
    }

    fn downstream_tls_protocol(
        &mut self,
        h: Resource<http_req::Request>,
        max_len: u64,
    ) -> Result<Option<Vec<u8>>, TrappableError> {
        shared::downstream_tls_protocol(self, h, max_len)
    }

    fn downstream_tls_client_servername(
        &mut self,
        h: Resource<http_req::Request>,
        max_len: u64,
    ) -> Result<Option<String>, TrappableError> {
        shared::downstream_tls_client_servername(self, h, max_len)
    }

    fn downstream_tls_client_hello(
        &mut self,
        h: Resource<http_req::Request>,
        max_len: u64,
    ) -> Result<Option<Vec<u8>>, TrappableError> {
        shared::downstream_tls_client_hello(self, h, max_len)
    }

    fn downstream_tls_raw_client_certificate(
        &mut self,
        h: Resource<http_req::Request>,
        max_len: u64,
    ) -> Result<Option<Vec<u8>>, TrappableError> {
        shared::downstream_tls_raw_client_certificate(self, h, max_len)
    }

    fn downstream_tls_client_cert_verify_result(
        &mut self,
        h: Resource<http_req::Request>,
    ) -> Result<Option<http_downstream::ClientCertVerifyResult>, TrappableError> {
        shared::downstream_tls_client_cert_verify_result(self, h)
    }

    fn downstream_tls_ja3_md5(
        &mut self,
        h: Resource<http_req::Request>,
    ) -> Result<Option<Vec<u8>>, TrappableError> {
        shared::downstream_tls_ja3_md5(self, h)
    }

    fn downstream_client_h2_fingerprint(
        &mut self,
        h: Resource<http_req::Request>,
        max_len: u64,
    ) -> Result<String, TrappableError> {
        shared::downstream_client_h2_fingerprint(self, h, max_len)
    }

    fn downstream_client_request_id(
        &mut self,
        h: Resource<http_req::Request>,
        max_len: u64,
    ) -> Result<String, TrappableError> {
        shared::downstream_client_request_id(self, h, max_len)
    }

    fn downstream_client_oh_fingerprint(
        &mut self,
        h: Resource<http_req::Request>,
        max_len: u64,
    ) -> Result<String, TrappableError> {
        shared::downstream_client_oh_fingerprint(self, h, max_len)
    }

    fn downstream_tls_ja4(
        &mut self,
        h: Resource<http_req::Request>,
        max_len: u64,
    ) -> Result<Option<String>, TrappableError> {
        shared::downstream_tls_ja4(self, h, max_len)
    }

    fn downstream_compliance_region(
        &mut self,
        h: Resource<http_req::Request>,
        region_max_len: u64,
    ) -> Result<Option<String>, TrappableError> {
        shared::downstream_compliance_region(self, h, region_max_len)
    }

    fn downstream_original_header_names(
        &mut self,
        h: Resource<http_req::Request>,
        max_len: u64,
        cursor: u32,
    ) -> Result<(String, Option<u32>), TrappableError> {
        shared::downstream_original_header_names(self, h, max_len, cursor)
    }

    fn downstream_original_header_count(
        &mut self,
        h: Resource<http_req::Request>,
    ) -> Result<u32, TrappableError> {
        shared::downstream_original_header_count(self, h)
    }

    async fn fastly_key_is_valid(
        &mut self,
        h: Resource<http_req::Request>,
    ) -> Result<bool, TrappableError> {
        shared::fastly_key_is_valid(self, h).await
    }

    fn downstream_bot_analyzed(
        &mut self,
        h: Resource<http_req::Request>,
    ) -> Result<bool, TrappableError> {
        shared::downstream_bot_analyzed(self, h)
    }

    fn downstream_bot_detected(
        &mut self,
        h: Resource<http_req::Request>,
    ) -> Result<bool, TrappableError> {
        shared::downstream_bot_detected(self, h)
    }

    fn downstream_bot_name(
        &mut self,
        h: Resource<http_req::Request>,
        max_len: u64,
    ) -> Result<Option<String>, TrappableError> {
        shared::downstream_bot_name(self, h, max_len)
    }

    fn downstream_bot_category(
        &mut self,
        h: Resource<http_req::Request>,
        max_len: u64,
    ) -> Result<Option<String>, TrappableError> {
        shared::downstream_bot_category(self, h, max_len)
    }

    fn downstream_bot_category_kind(
        &mut self,
        h: Resource<http_req::Request>,
    ) -> Result<Option<http_downstream::BotCategory>, TrappableError> {
        shared::downstream_bot_category_kind(self, h)
    }

    fn downstream_bot_verified(
        &mut self,
        h: Resource<http_req::Request>,
    ) -> Result<Option<bool>, TrappableError> {
        shared::downstream_bot_verified(self, h)
    }

    fn downstream_resvpnproxy_is_anonymous(
        &mut self,
        h: Resource<http_req::Request>,
    ) -> Result<Option<bool>, TrappableError> {
        shared::downstream_resvpnproxy_is_anonymous(self, h)
    }

    fn downstream_resvpnproxy_is_anonymous_vpn(
        &mut self,
        h: Resource<http_req::Request>,
    ) -> Result<Option<bool>, TrappableError> {
        shared::downstream_resvpnproxy_is_anonymous_vpn(self, h)
    }

    fn downstream_resvpnproxy_is_hosting_provider(
        &mut self,
        h: Resource<http_req::Request>,
    ) -> Result<Option<bool>, TrappableError> {
        shared::downstream_resvpnproxy_is_hosting_provider(self, h)
    }

    fn downstream_resvpnproxy_is_proxy_over_vpn(
        &mut self,
        h: Resource<http_req::Request>,
    ) -> Result<Option<bool>, TrappableError> {
        shared::downstream_resvpnproxy_is_proxy_over_vpn(self, h)
    }

    fn downstream_resvpnproxy_is_public_proxy(
        &mut self,
        h: Resource<http_req::Request>,
    ) -> Result<Option<bool>, TrappableError> {
        shared::downstream_resvpnproxy_is_public_proxy(self, h)
    }

    fn downstream_resvpnproxy_is_relay_proxy(
        &mut self,
        h: Resource<http_req::Request>,
    ) -> Result<Option<bool>, TrappableError> {
        shared::downstream_resvpnproxy_is_relay_proxy(self, h)
    }

    fn downstream_resvpnproxy_is_residential_proxy(
        &mut self,
        h: Resource<http_req::Request>,
    ) -> Result<Option<bool>, TrappableError> {
        shared::downstream_resvpnproxy_is_residential_proxy(self, h)
    }

    fn downstream_resvpnproxy_is_smart_dns_proxy(
        &mut self,
        h: Resource<http_req::Request>,
    ) -> Result<Option<bool>, TrappableError> {
        shared::downstream_resvpnproxy_is_smart_dns_proxy(self, h)
    }

    fn downstream_resvpnproxy_is_tor_exit_node(
        &mut self,
        h: Resource<http_req::Request>,
    ) -> Result<Option<bool>, TrappableError> {
        shared::downstream_resvpnproxy_is_tor_exit_node(self, h)
    }

    fn downstream_resvpnproxy_is_vpn_datacenter(
        &mut self,
        h: Resource<http_req::Request>,
    ) -> Result<Option<bool>, TrappableError> {
        shared::downstream_resvpnproxy_is_vpn_datacenter(self, h)
    }

    fn downstream_resvpnproxy_vpn_service_name(
        &mut self,
        h: Resource<http_req::Request>,
        max_len: u64,
    ) -> Result<Option<String>, TrappableError> {
        shared::downstream_resvpnproxy_vpn_service_name(self, h, max_len)
    }

    fn downstream_visits_this_service(&mut self) -> Result<u64, TrappableError> {
        shared::downstream_visits_this_service(self)
    }

    fn downstream_visits_this_pop(&mut self) -> Result<u64, TrappableError> {
        shared::downstream_visits_this_pop(self)
    }
}

impl http_downstream::HostExtraNextRequestOptions for ComponentCtx {
    fn drop(
        &mut self,
        _options: Resource<http_downstream::ExtraNextRequestOptions>,
    ) -> wasmtime::Result<()> {
        Ok(())
    }
}

impl http_downstream::HostExtraBotCategory for ComponentCtx {
    fn as_raw(
        &mut self,
        h: wasmtime::component::Resource<ExtraBotCategory>,
    ) -> wasmtime::Result<u32> {
        Ok(shared::extra_bot_category_as_raw(self, h).unwrap_or_default())
    }

    fn drop(&mut self, h: wasmtime::component::Resource<ExtraBotCategory>) -> wasmtime::Result<()> {
        shared::extra_bot_category_drop(self, h)
    }
}
