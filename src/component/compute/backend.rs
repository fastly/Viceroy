//! `fastly:compute/backend`: adapters over [`crate::component::backend`].

pub use crate::component::backend::{BackendBuilder, HealthcheckBuilder, HealthcheckCreationError};
use crate::component::trappable::{TrappableError, TrappableOpenError};

use {
    crate::component::{
        backend as shared,
        bindings::fastly::compute::{backend, http_types},
    },
    crate::linking::ComponentCtx,
    wasmtime::component::Resource,
};

impl backend::Host for ComponentCtx {
    async fn register_dynamic_backend(
        &mut self,
        prefix: String,
        target: String,
        options: Resource<backend::DynamicBackendOptions>,
    ) -> Result<Resource<String>, TrappableError> {
        shared::register(self, prefix, target, options).await
    }
}

impl backend::HostBackend for ComponentCtx {
    fn open(&mut self, name: String) -> Result<Resource<String>, TrappableOpenError> {
        shared::open(self, name)
    }

    fn clone(
        &mut self,
        backend_res: Resource<String>,
    ) -> Result<Resource<String>, wasmtime::Error> {
        shared::clone_backend(self, &backend_res)
    }

    fn get_name(&mut self, name: Resource<String>) -> wasmtime::Result<String> {
        Ok(shared::name(self, &name).unwrap())
    }

    fn is_healthy(
        &mut self,
        name: Resource<String>,
    ) -> Result<backend::BackendHealth, TrappableError> {
        shared::getters::is_healthy(self, &name)
    }

    fn is_dynamic(&mut self, name: Resource<String>) -> Result<bool, TrappableError> {
        shared::getters::is_dynamic(self, &name)
    }

    fn get_host(&mut self, name: Resource<String>, max_len: u64) -> Result<String, TrappableError> {
        shared::getters::get_host(self, &name, max_len)
    }

    fn get_override_host(
        &mut self,
        name: Resource<String>,
        max_len: u64,
    ) -> Result<Option<Vec<u8>>, TrappableError> {
        shared::getters::get_override_host(self, &name, max_len)
    }

    fn get_port(&mut self, backend: Resource<String>) -> Result<u16, TrappableError> {
        shared::getters::get_port(self, &backend)
    }

    fn get_connect_timeout_ms(&mut self, backend: Resource<String>) -> Result<u32, TrappableError> {
        shared::getters::get_connect_timeout_ms(self, &backend)
    }

    fn get_first_byte_timeout_ms(
        &mut self,
        backend: Resource<String>,
    ) -> Result<u32, TrappableError> {
        shared::getters::get_first_byte_timeout_ms(self, &backend)
    }

    fn get_between_bytes_timeout_ms(
        &mut self,
        backend: Resource<String>,
    ) -> Result<u32, TrappableError> {
        shared::getters::get_between_bytes_timeout_ms(self, &backend)
    }

    fn get_http_keepalive_time(
        &mut self,
        backend: Resource<String>,
    ) -> Result<backend::TimeoutMs, TrappableError> {
        shared::getters::get_http_keepalive_time(self, &backend)
    }

    fn get_tcp_keepalive_enable(
        &mut self,
        backend: Resource<String>,
    ) -> Result<bool, TrappableError> {
        shared::getters::get_tcp_keepalive_enable(self, &backend)
    }

    fn get_tcp_keepalive_interval(
        &mut self,
        backend: Resource<String>,
    ) -> Result<backend::TimeoutSecs, TrappableError> {
        shared::getters::get_tcp_keepalive_interval(self, &backend)
    }

    fn get_tcp_keepalive_probes(
        &mut self,
        backend: Resource<String>,
    ) -> Result<backend::ProbeCount, TrappableError> {
        shared::getters::get_tcp_keepalive_probes(self, &backend)
    }

    fn get_tcp_keepalive_time(
        &mut self,
        backend: Resource<String>,
    ) -> Result<backend::TimeoutSecs, TrappableError> {
        shared::getters::get_tcp_keepalive_time(self, &backend)
    }

    fn is_tls(&mut self, backend: Resource<String>) -> Result<bool, TrappableError> {
        shared::getters::is_tls(self, &backend)
    }

    fn get_tls_min_version(
        &mut self,
        backend: Resource<String>,
    ) -> Result<Option<http_types::TlsVersion>, TrappableError> {
        shared::getters::get_tls_min_version(self, &backend)
    }

    fn get_tls_max_version(
        &mut self,
        backend: Resource<String>,
    ) -> Result<Option<http_types::TlsVersion>, TrappableError> {
        shared::getters::get_tls_max_version(self, &backend)
    }

    fn drop(&mut self, backend: Resource<String>) -> wasmtime::Result<()> {
        shared::drop_resource(self, backend)
    }
}

impl backend::HostDynamicBackendOptions for ComponentCtx {
    fn new(&mut self) -> wasmtime::Result<Resource<backend::DynamicBackendOptions>> {
        shared::new_options(self)
    }

    fn override_host(
        &mut self,
        config: Resource<backend::DynamicBackendOptions>,
        value: String,
    ) -> wasmtime::Result<()> {
        shared::dynamic_backend_options::override_host(self, &config, value).unwrap();
        Ok(())
    }

    fn connect_timeout(
        &mut self,
        config: Resource<backend::DynamicBackendOptions>,
        value: u32,
    ) -> wasmtime::Result<()> {
        shared::dynamic_backend_options::connect_timeout(self, &config, value).unwrap();
        Ok(())
    }

    fn first_byte_timeout(
        &mut self,
        config: Resource<backend::DynamicBackendOptions>,
        value: u32,
    ) -> wasmtime::Result<()> {
        shared::dynamic_backend_options::first_byte_timeout(self, &config, value).unwrap();
        Ok(())
    }

    fn between_bytes_timeout(
        &mut self,
        config: Resource<backend::DynamicBackendOptions>,
        value: u32,
    ) -> wasmtime::Result<()> {
        shared::dynamic_backend_options::between_bytes_timeout(self, &config, value).unwrap();
        Ok(())
    }

    fn use_tls(
        &mut self,
        config: Resource<backend::DynamicBackendOptions>,
        value: bool,
    ) -> wasmtime::Result<()> {
        shared::dynamic_backend_options::use_tls(self, &config, value).unwrap();
        Ok(())
    }

    fn tls_min_version(
        &mut self,
        config: Resource<backend::DynamicBackendOptions>,
        value: backend::TlsVersion,
    ) -> wasmtime::Result<()> {
        shared::dynamic_backend_options::tls_min_version(self, &config, value).unwrap();
        Ok(())
    }

    fn tls_max_version(
        &mut self,
        config: Resource<backend::DynamicBackendOptions>,
        value: backend::TlsVersion,
    ) -> wasmtime::Result<()> {
        shared::dynamic_backend_options::tls_max_version(self, &config, value).unwrap();
        Ok(())
    }

    fn cert_hostname(
        &mut self,
        config: Resource<backend::DynamicBackendOptions>,
        value: String,
    ) -> wasmtime::Result<()> {
        shared::dynamic_backend_options::cert_hostname(self, &config, value).unwrap();
        Ok(())
    }

    fn ca_certificate(
        &mut self,
        config: Resource<backend::DynamicBackendOptions>,
        value: String,
    ) -> wasmtime::Result<()> {
        shared::dynamic_backend_options::ca_certificate(self, &config, value).unwrap();
        Ok(())
    }

    fn tls_ciphers(
        &mut self,
        config: Resource<backend::DynamicBackendOptions>,
        value: String,
    ) -> wasmtime::Result<()> {
        shared::dynamic_backend_options::tls_ciphers(self, &config, value).unwrap();
        Ok(())
    }

    fn sni_hostname(
        &mut self,
        config: Resource<backend::DynamicBackendOptions>,
        value: String,
    ) -> wasmtime::Result<()> {
        shared::dynamic_backend_options::sni_hostname(self, &config, value).unwrap();
        Ok(())
    }

    fn client_cert(
        &mut self,
        config: Resource<backend::DynamicBackendOptions>,
        client_cert: String,
        client_key: Resource<backend::Secret>,
    ) -> wasmtime::Result<()> {
        shared::dynamic_backend_options::client_cert(self, &config, client_cert, &client_key)
            .unwrap();
        Ok(())
    }

    fn http_keepalive_time_ms(
        &mut self,
        config: Resource<backend::DynamicBackendOptions>,
        value: u32,
    ) -> wasmtime::Result<()> {
        shared::dynamic_backend_options::http_keepalive_time_ms(self, &config, value).unwrap();
        Ok(())
    }

    fn tcp_keepalive_enable(
        &mut self,
        config: Resource<backend::DynamicBackendOptions>,
        value: u32,
    ) -> wasmtime::Result<()> {
        shared::dynamic_backend_options::tcp_keepalive_enable(self, &config, value).unwrap();
        Ok(())
    }

    fn tcp_keepalive_interval_secs(
        &mut self,
        config: Resource<backend::DynamicBackendOptions>,
        value: u32,
    ) -> wasmtime::Result<()> {
        shared::dynamic_backend_options::tcp_keepalive_interval_secs(self, &config, value).unwrap();
        Ok(())
    }

    fn tcp_keepalive_probes(
        &mut self,
        config: Resource<backend::DynamicBackendOptions>,
        value: u32,
    ) -> wasmtime::Result<()> {
        shared::dynamic_backend_options::tcp_keepalive_probes(self, &config, value).unwrap();
        Ok(())
    }

    fn tcp_keepalive_time_secs(
        &mut self,
        config: Resource<backend::DynamicBackendOptions>,
        value: u32,
    ) -> wasmtime::Result<()> {
        shared::dynamic_backend_options::tcp_keepalive_time_secs(self, &config, value).unwrap();
        Ok(())
    }

    fn max_connections(
        &mut self,
        config: Resource<backend::DynamicBackendOptions>,
        value: u32,
    ) -> wasmtime::Result<()> {
        shared::dynamic_backend_options::max_connections(self, &config, value).unwrap();
        Ok(())
    }

    fn max_use(
        &mut self,
        config: Resource<backend::DynamicBackendOptions>,
        value: u32,
    ) -> wasmtime::Result<()> {
        shared::dynamic_backend_options::max_use(self, &config, value).unwrap();
        Ok(())
    }

    fn max_lifetime_ms(
        &mut self,
        config: Resource<backend::DynamicBackendOptions>,
        value: u32,
    ) -> wasmtime::Result<()> {
        shared::dynamic_backend_options::max_lifetime_ms(self, &config, value).unwrap();
        Ok(())
    }

    fn grpc(
        &mut self,
        config: Resource<backend::DynamicBackendOptions>,
        value: bool,
    ) -> wasmtime::Result<()> {
        shared::dynamic_backend_options::grpc(self, &config, value).unwrap();
        Ok(())
    }

    fn pooling(
        &mut self,
        config: Resource<backend::DynamicBackendOptions>,
        value: bool,
    ) -> wasmtime::Result<()> {
        shared::dynamic_backend_options::pooling(self, &config, value).unwrap();
        Ok(())
    }

    fn prefer_ipv6(
        &mut self,
        config: Resource<backend::DynamicBackendOptions>,
        value: bool,
    ) -> wasmtime::Result<()> {
        shared::dynamic_backend_options::prefer_ipv6(self, &config, value).unwrap();
        Ok(())
    }

    fn healthcheck(
        &mut self,
        config: Resource<backend::DynamicBackendOptions>,
        value: Resource<backend::HealthcheckOptions>,
    ) -> wasmtime::Result<()> {
        shared::dynamic_backend_options::healthcheck(self, &config, value).unwrap();
        Ok(())
    }

    fn drop(&mut self, options: Resource<backend::DynamicBackendOptions>) -> wasmtime::Result<()> {
        shared::drop_resource(self, options)
    }
}

impl backend::HostHealthcheckOptions for ComponentCtx {
    fn new(
        &mut self,
        host: String,
    ) -> Result<Resource<backend::HealthcheckOptions>, TrappableError> {
        shared::new_healthcheck(self, host)
    }

    fn host(
        &mut self,
        config: Resource<backend::HealthcheckOptions>,
        value: String,
    ) -> Result<(), TrappableError> {
        shared::healthcheck_options::host(self, &config, value)
    }

    fn method(
        &mut self,
        config: Resource<backend::HealthcheckOptions>,
        value: String,
    ) -> Result<(), TrappableError> {
        shared::healthcheck_options::method(self, &config, value)
    }

    fn path(
        &mut self,
        config: Resource<backend::HealthcheckOptions>,
        value: String,
    ) -> Result<(), TrappableError> {
        shared::healthcheck_options::path(self, &config, value)
    }

    fn expected_status(
        &mut self,
        config: Resource<backend::HealthcheckOptions>,
        value: u16,
    ) -> Result<(), TrappableError> {
        shared::healthcheck_options::expected_status(self, &config, value)
    }

    fn window(
        &mut self,
        config: Resource<backend::HealthcheckOptions>,
        value: u32,
    ) -> Result<(), TrappableError> {
        shared::healthcheck_options::window(self, &config, value)
    }

    fn threshold(
        &mut self,
        config: Resource<backend::HealthcheckOptions>,
        value: u32,
    ) -> Result<(), TrappableError> {
        shared::healthcheck_options::threshold(self, &config, value)
    }

    fn initial(
        &mut self,
        config: Resource<backend::HealthcheckOptions>,
        value: u32,
    ) -> Result<(), TrappableError> {
        shared::healthcheck_options::initial(self, &config, value)
    }

    fn interval_ms(
        &mut self,
        config: Resource<backend::HealthcheckOptions>,
        value: u64,
    ) -> Result<(), TrappableError> {
        shared::healthcheck_options::interval_ms(self, &config, value)
    }

    fn timeout_ms(
        &mut self,
        config: Resource<backend::HealthcheckOptions>,
        value: u64,
    ) -> Result<(), TrappableError> {
        shared::healthcheck_options::timeout_ms(self, &config, value)
    }

    fn drop(&mut self, options: Resource<backend::HealthcheckOptions>) -> wasmtime::Result<()> {
        shared::drop_resource(self, options)
    }
}
