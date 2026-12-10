use crate::component::trappable::{TrappableError, TrappableOpenError};
use {
    crate::component::{
        bindings::fastly::compute::{backend, http_types, types},
        bridge::{AsyncComputeStore, ComputeStore},
    },
    crate::config::{Backend, ClientCertInfo},
    crate::error::Error,
    crate::sandbox::Sandbox,
    crate::secret_store::SecretLookup,
    http::HeaderValue,
    http::Uri,
    hyper::http::uri::PathAndQuery,
    std::num::NonZeroUsize,
    std::time::Duration,
    wasmtime::component::{Resource, ResourceTable},
};

pub type TlsVersion = u16;

pub(crate) fn register_dynamic_backend(
    sandbox: &mut Sandbox,
    table: &mut ResourceTable,
    prefix: String,
    target: String,
    options: Resource<BackendBuilder>,
) -> Result<Resource<String>, TrappableError> {
    let options = table.delete(options)?;

    let name = prefix.as_str();
    let origin_name = target.as_str();

    let override_host = if let Some(host_override) = options.host_override {
        if host_override.is_empty() {
            return Err(types::Error::InvalidArgument.into());
        }

        if host_override.len() > 1024 {
            return Err(types::Error::InvalidArgument.into());
        }

        Some(HeaderValue::from_bytes(host_override.as_bytes())?)
    } else {
        None
    };

    let use_tls = options.use_tls;
    let scheme = if use_tls { "https" } else { "http" };

    let ca_certs = if use_tls {
        if let Some(ca_cert) = options.ca_cert {
            if ca_cert.is_empty() {
                return Err(types::Error::InvalidArgument.into());
            }

            if ca_cert.len() > (64 * 1024) {
                return Err(types::Error::InvalidArgument.into());
            }

            let mut byte_cursor = std::io::Cursor::new(ca_cert.as_bytes());
            rustls_pemfile::certs(&mut byte_cursor).collect::<Result<Vec<_>, _>>()?
        } else {
            vec![]
        }
    } else {
        vec![]
    };

    let mut cert_host = if let Some(cert_hostname) = options.cert_hostname {
        if cert_hostname.is_empty() {
            return Err(types::Error::InvalidArgument.into());
        }

        if cert_hostname.len() > 1024 {
            return Err(types::Error::InvalidArgument.into());
        }

        Some(cert_hostname)
    } else {
        None
    };

    let use_sni = if let Some(sni_hostname) = options.sni_hostname {
        if sni_hostname.is_empty() {
            false
        } else if sni_hostname.len() > 1024 {
            return Err(types::Error::InvalidArgument.into());
        } else {
            if let Some(cert_host) = &cert_host {
                if cert_host != &sni_hostname {
                    // because we're using rustls, we cannot support distinct SNI and cert hostnames
                    return Err(types::Error::InvalidArgument.into());
                }
            } else {
                cert_host = Some(sni_hostname);
            }

            true
        }
    } else {
        true
    };

    let client_cert = if let Some((client_cert, client_key)) = options.client_cert {
        let key = crate::component::secret_store::lookup_plaintext(sandbox, &client_key)?;
        Some(ClientCertInfo::new(client_cert.as_bytes(), key)?)
    } else {
        None
    };

    let grpc = options.grpc;

    let first_byte_timeout = if options.first_byte_timeout != 0 {
        Some(Duration::from_millis(options.first_byte_timeout as u64))
    } else {
        None
    };

    let between_bytes_timeout = if options.between_bytes_timeout != 0 {
        Some(Duration::from_millis(options.between_bytes_timeout as u64))
    } else {
        None
    };

    let uri = Uri::builder()
        .scheme(scheme)
        .authority(origin_name)
        .path_and_query("/")
        .build()
        .map_err(|_e| types::Error::InvalidArgument)?;

    let new_backend = Backend {
        uri,
        override_host,
        cert_host,
        use_sni,
        grpc,
        first_byte_timeout,
        between_bytes_timeout,
        client_cert,
        ca_certs,
        health: crate::config::BackendHealth::Unknown,
    };

    if !sandbox.add_backend(name, new_backend) {
        return Err(Error::BackendNameRegistryError(name.to_string()).into());
    }

    let res = table.push(prefix)?;

    Ok(res)
}

pub(crate) fn exists(sandbox: &mut Sandbox, backend: &str) -> bool {
    sandbox.backend(backend).is_some()
}

pub(crate) fn is_healthy(
    sandbox: &mut Sandbox,
    backend: &str,
) -> Result<backend::BackendHealth, TrappableError> {
    let backend = sandbox.backend(backend).ok_or(Error::InvalidArgument)?;
    match &backend.health {
        crate::config::BackendHealth::Unknown => Ok(backend::BackendHealth::Unknown),
        crate::config::BackendHealth::Healthy => Ok(backend::BackendHealth::Healthy),
        crate::config::BackendHealth::Unhealthy => Ok(backend::BackendHealth::Unhealthy),
    }
}

pub(crate) fn is_dynamic(sandbox: &mut Sandbox, backend: &str) -> Result<bool, TrappableError> {
    if sandbox.dynamic_backend(backend).is_some() {
        Ok(true)
    } else if sandbox.backend(backend).is_some() {
        Ok(false)
    } else {
        Err(Error::InvalidArgument.into())
    }
}

pub(crate) fn get_host(
    sandbox: &mut Sandbox,
    backend: &str,
    max_len: u64,
) -> Result<String, TrappableError> {
    let backend = sandbox.backend(backend).ok_or(Error::InvalidArgument)?;
    let host = backend.uri.host().ok_or(Error::InvalidArgument)?;

    if host.len() > usize::try_from(max_len).unwrap() {
        // Report the required length, so that guests (and the adapter's `alloc_result!`) can
        // retry with a large enough buffer.
        return Err(types::Error::BufferLen(u64::try_from(host.len()).unwrap()).into());
    }

    Ok(host.to_owned())
}

pub(crate) fn get_override_host(
    sandbox: &mut Sandbox,
    backend: &str,
    max_len: u64,
) -> Result<Option<Vec<u8>>, TrappableError> {
    let backend = sandbox.backend(backend).ok_or(Error::InvalidArgument)?;
    if let Some(host) = backend.override_host.as_ref() {
        let host = host.to_str()?;

        if host.len() > usize::try_from(max_len).unwrap() {
            return Err(types::Error::BufferLen(u64::try_from(host.len()).unwrap()).into());
        }

        Ok(Some(host.as_bytes().to_owned()))
    } else {
        Ok(None)
    }
}

pub(crate) fn get_port(sandbox: &mut Sandbox, backend: &str) -> Result<u16, TrappableError> {
    let backend = sandbox.backend(backend).ok_or(Error::InvalidArgument)?;
    match backend.uri.port_u16() {
        Some(port) => Ok(port),
        None => {
            if backend.uri.scheme() == Some(&http::uri::Scheme::HTTPS) {
                Ok(443)
            } else {
                Ok(80)
            }
        }
    }
}

pub(crate) fn get_connect_timeout_ms(
    sandbox: &mut Sandbox,
    backend: &str,
) -> Result<u32, TrappableError> {
    // just doing this to get a different error if the backend doesn't exist
    let _ = sandbox.backend(backend).ok_or(Error::InvalidArgument)?;
    Err(Error::Unsupported {
        msg: "connection timing is not actually supported in Viceroy",
    }
    .into())
}

pub(crate) fn get_first_byte_timeout_ms(
    sandbox: &mut Sandbox,
    backend: &str,
) -> Result<u32, TrappableError> {
    // just doing this to get a different error if the backend doesn't exist
    let _ = sandbox.backend(backend).ok_or(Error::InvalidArgument)?;
    Err(Error::Unsupported {
        msg: "connection timing is not actually supported in Viceroy",
    }
    .into())
}

pub(crate) fn get_between_bytes_timeout_ms(
    sandbox: &mut Sandbox,
    backend: &str,
) -> Result<u32, TrappableError> {
    // just doing this to get a different error if the backend doesn't exist
    let _ = sandbox.backend(backend).ok_or(Error::InvalidArgument)?;
    Err(Error::Unsupported {
        msg: "connection timing is not actually supported in Viceroy",
    }
    .into())
}

pub(crate) fn is_tls(sandbox: &mut Sandbox, backend: &str) -> Result<bool, TrappableError> {
    let backend = sandbox.backend(backend).ok_or(Error::InvalidArgument)?;
    Ok(backend.uri.scheme() == Some(&http::uri::Scheme::HTTPS))
}

pub(crate) fn get_tls_min_version(
    sandbox: &mut Sandbox,
    backend: &str,
) -> Result<Option<http_types::TlsVersion>, TrappableError> {
    // just doing this to get a different error if the backend doesn't exist
    let _ = sandbox.backend(backend).ok_or(Error::InvalidArgument)?;
    // health checks are not enabled in Viceroy :(
    Err(Error::Unsupported {
        msg: "tls version flags are not supported in Viceroy",
    }
    .into())
}

pub(crate) fn get_tls_max_version(
    sandbox: &mut Sandbox,
    backend: &str,
) -> Result<Option<http_types::TlsVersion>, TrappableError> {
    // just doing this to get a different error if the backend doesn't exist
    let _ = sandbox.backend(backend).ok_or(Error::InvalidArgument)?;
    // health checks are not enabled in Viceroy :(
    Err(Error::Unsupported {
        msg: "tls version flags are not supported in Viceroy",
    }
    .into())
}

pub(crate) fn get_http_keepalive_time(
    _sandbox: &mut Sandbox,
    _backend: &str,
) -> Result<backend::TimeoutMs, TrappableError> {
    Err(Error::Unsupported {
        msg: "backend.get-http-keepalive-time is not supported in Viceroy",
    }
    .into())
}

pub(crate) fn get_tcp_keepalive_enable(
    _sandbox: &mut Sandbox,
    _backend: &str,
) -> Result<bool, TrappableError> {
    Err(Error::Unsupported {
        msg: "backend.get-tcp-keepalive-enable is not supported in Viceroy",
    }
    .into())
}

pub(crate) fn get_tcp_keepalive_interval(
    _sandbox: &mut Sandbox,
    _backend: &str,
) -> Result<backend::TimeoutSecs, TrappableError> {
    Err(Error::Unsupported {
        msg: "backend.get-tcp-keepalive-interval is not supported in Viceroy",
    }
    .into())
}

pub(crate) fn get_tcp_keepalive_probes(
    _sandbox: &mut Sandbox,
    _backend: &str,
) -> Result<backend::ProbeCount, TrappableError> {
    Err(Error::Unsupported {
        msg: "backend.get-tcp-keepalive-probes is not supported in Viceroy",
    }
    .into())
}

pub(crate) fn get_tcp_keepalive_time(
    _sandbox: &mut Sandbox,
    _backend: &str,
) -> Result<backend::TimeoutSecs, TrappableError> {
    Err(Error::Unsupported {
        msg: "backend.get_tcp_keepalive_time not supported in Viceroy",
    }
    .into())
}

/// Implementation of the `DynamicBackendOptions` resource.
#[derive(Debug)]
pub struct BackendBuilder {
    pub(crate) host_override: Option<String>,
    pub(crate) connect_timeout: u32,
    pub(crate) first_byte_timeout: u32,
    pub(crate) between_bytes_timeout: u32,
    pub(crate) use_tls: bool,
    pub(crate) tls_min_version: Option<u16>,
    pub(crate) tls_max_version: Option<u16>,
    pub(crate) cert_hostname: Option<String>,
    pub(crate) ca_cert: Option<String>,
    pub(crate) ciphers: Option<String>,
    pub(crate) sni_hostname: Option<String>,
    pub(crate) client_cert: Option<(String, SecretLookup)>,
    pub(crate) keepalive: bool,
    pub(crate) http_keepalive_time_ms: u32,
    pub(crate) tcp_keepalive_enable: u32,
    pub(crate) tcp_keepalive_interval_secs: u32,
    pub(crate) tcp_keepalive_probes: u32,
    pub(crate) tcp_keepalive_time_secs: u32,
    pub(crate) max_connections: u32,
    pub(crate) max_use: Option<NonZeroUsize>,
    pub(crate) max_lifetime: Duration,
    pub(crate) prefer_ipv6: bool,
    pub(crate) grpc: bool,
    pub(crate) pooling: bool,
    pub(crate) healthcheck: Option<HealthcheckBuilder>,
}

impl Default for BackendBuilder {
    fn default() -> Self {
        BackendBuilder {
            host_override: None,
            connect_timeout: 1_000,
            first_byte_timeout: 15_000,
            between_bytes_timeout: 10_000,
            use_tls: false,
            tls_min_version: None,
            tls_max_version: None,
            cert_hostname: None,
            ca_cert: None,
            ciphers: None,
            sni_hostname: None,
            client_cert: None,
            keepalive: false,
            http_keepalive_time_ms: 0,
            tcp_keepalive_enable: 0,
            tcp_keepalive_interval_secs: 0,
            tcp_keepalive_probes: 0,
            tcp_keepalive_time_secs: 0,
            max_connections: 0,
            max_use: None,
            max_lifetime: Duration::ZERO,
            grpc: false,
            pooling: true,
            prefer_ipv6: true,
            healthcheck: None,
        }
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct HealthcheckBuilder {
    host: String,
    method: String,
    path: PathAndQuery,
    expected_status: u16,
    window: u32,
    threshold: u32,
    initial: u32,
    interval_ms: u64,
    timeout_ms: u64,
}

const URL_SIZE_LIMIT: usize = 8192;
const METHOD_SIZE_LIMIT: usize = 8192;
const WINDOW_LIMIT: u32 = 15; // May need to be increased
const INTERVAL_MAX_MS: u64 = 3600000; // 1 hour
const INTERVAL_MIN_MS: u64 = 1000; // 1 second
const TIMEOUT_MAX_MS: u64 = 3600000; // 1 hour
const TIMEOUT_MIN_MS: u64 = 1000; // 1 second

impl HealthcheckBuilder {
    pub fn new(host: String) -> Result<Self, HealthcheckCreationError> {
        if host.is_empty() {
            return Err(HealthcheckCreationError::InvalidHost {
                host: format!("host: {}", host),
            });
        }

        let host_size: usize = host.len();
        let path_size: usize = 1;
        if (host_size + path_size) > URL_SIZE_LIMIT {
            return Err(HealthcheckCreationError::InvalidHost {
                host: format!("host: {}", host),
            });
        }

        Ok(Self {
            host,
            method: "GET".to_string(),
            path: PathAndQuery::from_static("/"),
            expected_status: 200,
            window: 5,
            threshold: 3,
            initial: 4,
            interval_ms: 15000,
            timeout_ms: 5000,
        })
    }

    pub fn get_host(&self) -> &str {
        self.host.as_str()
    }
    pub fn get_path(&self) -> &str {
        self.path.as_str()
    }
    pub fn get_method(&self) -> &str {
        self.method.as_str()
    }

    pub fn try_set_host(&mut self, value: String) -> Result<(), HealthcheckCreationError> {
        if value.is_empty() {
            return Err(HealthcheckCreationError::InvalidHost {
                host: format!("host: {}", value),
            });
        }

        let host_size: usize = value.len();
        let path_size: usize = self.path.path().to_string().len();
        if (host_size + path_size) > URL_SIZE_LIMIT {
            return Err(HealthcheckCreationError::InvalidHost {
                host: format!("host: {}", value),
            });
        }

        self.host = value;
        Ok(())
    }

    pub fn try_set_method(&mut self, value: String) -> Result<(), HealthcheckCreationError> {
        let method_size: usize = value.len();
        if method_size > METHOD_SIZE_LIMIT {
            return Err(HealthcheckCreationError::InvalidMethod {
                method: format!("method: {}", value),
            });
        }

        self.method = value;
        Ok(())
    }

    pub fn try_set_path(&mut self, value: PathAndQuery) -> Result<(), HealthcheckCreationError> {
        let host_size: usize = self.host.len();
        let path_size: usize = value.path().to_string().len();
        if (host_size + path_size) > URL_SIZE_LIMIT {
            return Err(HealthcheckCreationError::InvalidPath {
                path: format!("path: {}", value),
            });
        }

        self.path = value;
        Ok(())
    }

    pub fn try_set_status(&mut self, value: u16) -> Result<(), HealthcheckCreationError> {
        self.expected_status = value;
        Ok(())
    }

    pub fn try_set_window(&mut self, value: u32) -> Result<(), HealthcheckCreationError> {
        if value > WINDOW_LIMIT || value < self.threshold || value < self.initial {
            return Err(HealthcheckCreationError::InvalidWindow {
                window: format!("window: {}", value),
            });
        }

        self.window = value;
        Ok(())
    }

    pub fn try_set_threshold(&mut self, value: u32) -> Result<(), HealthcheckCreationError> {
        if self.window < value {
            return Err(HealthcheckCreationError::InvalidThreshold {
                threshold: format!("threshold: {}", value),
            });
        }

        self.threshold = value;
        Ok(())
    }

    pub fn try_set_initial(&mut self, value: u32) -> Result<(), HealthcheckCreationError> {
        if self.window < value {
            return Err(HealthcheckCreationError::InvalidInitial {
                initial: format!("initial: {}", value),
            });
        }

        self.initial = value;
        Ok(())
    }

    pub fn try_set_interval(&mut self, value: u64) -> Result<(), HealthcheckCreationError> {
        if !(INTERVAL_MIN_MS..INTERVAL_MAX_MS).contains(&value) {
            return Err(HealthcheckCreationError::InvalidInterval {
                interval_ms: format!("interval_ms: {}", value),
            });
        }

        self.interval_ms = value;
        Ok(())
    }

    pub fn try_set_timeout(&mut self, value: u64) -> Result<(), HealthcheckCreationError> {
        if !(TIMEOUT_MIN_MS..TIMEOUT_MAX_MS).contains(&value) {
            return Err(HealthcheckCreationError::InvalidTimeout {
                timeout_ms: format!("timeout_ms: {}", value),
            });
        }

        self.timeout_ms = value;
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum HealthcheckCreationError {
    #[error("Invalid value for host: {host}")]
    InvalidHost { host: String },

    #[error("Invalid value for method: {method}")]
    InvalidMethod { method: String },

    #[error("Invalid value for path: {path}")]
    InvalidPath { path: String },

    #[error("Invalid value for expected_status: {status}")]
    InvalidStatus { status: String },

    #[error("Invalid value for window: {window}")]
    InvalidWindow { window: String },

    #[error("Invalid value for threshold: {threshold}")]
    InvalidThreshold { threshold: String },

    #[error("Invalid value for initial: {initial}")]
    InvalidInitial { initial: String },

    #[error("Invalid value for interval_ms: {interval_ms}")]
    InvalidInterval { interval_ms: String },

    #[error("Invalid value for timeout_ms: {timeout_ms}")]
    InvalidTimeout { timeout_ms: String },
}

// The `fastly:compute/backend` hostcalls, over [`ComputeStore`]. The trait impls
// (`component::compute::backend`) only call these.

pub(crate) async fn register<S: AsyncComputeStore>(
    s: &mut S,
    prefix: String,
    target: String,
    options: Resource<BackendBuilder>,
) -> Result<Resource<String>, TrappableError> {
    s.with_ctx(|ctx| {
        register_dynamic_backend(
            &mut ctx.sandbox,
            &mut ctx.wasi_table,
            prefix,
            target,
            options,
        )
    })
}

pub(crate) fn open(
    s: &mut impl ComputeStore,
    name: String,
) -> Result<Resource<String>, TrappableOpenError> {
    s.with_ctx(|ctx| {
        if !exists(&mut ctx.sandbox, &name) {
            return Err(types::OpenError::NotFound.into());
        }
        Ok(ctx.wasi_table.push(name).unwrap())
    })
}

pub(crate) fn clone_backend(
    s: &mut impl ComputeStore,
    backend: &Resource<String>,
) -> wasmtime::Result<Resource<String>> {
    s.with_ctx(|ctx| {
        let name = ctx.wasi_table.get(backend)?.clone();
        Ok(ctx.wasi_table.push(name)?)
    })
}

pub(crate) fn name(
    s: &mut impl ComputeStore,
    backend: &Resource<String>,
) -> wasmtime::Result<String> {
    Ok(s.get_resource(backend)?)
}

/// Runs the query `f` on `backend`.
fn query<T, E>(
    s: &mut impl ComputeStore,
    backend: &Resource<String>,
    f: impl FnOnce(&mut Sandbox, &str) -> Result<T, E>,
) -> Result<T, TrappableError>
where
    TrappableError: From<E>,
{
    s.with_ctx(|ctx| {
        let name = ctx.wasi_table.get(backend)?;
        Ok(f(&mut ctx.sandbox, name)?)
    })
}

/// Drops a `backend`, `dynamic-backend-options` or `healthcheck-options`.
pub(crate) fn drop_resource<T: Send + 'static>(
    s: &mut impl ComputeStore,
    res: Resource<T>,
) -> wasmtime::Result<()> {
    s.with_ctx(|ctx| ctx.wasi_table.delete(res))?;
    Ok(())
}

pub(crate) fn new_options(s: &mut impl ComputeStore) -> wasmtime::Result<Resource<BackendBuilder>> {
    Ok(s.with_ctx(|ctx| ctx.wasi_table.push(BackendBuilder::default()))?)
}

/// Sets an option with `f`.
fn set_option(
    s: &mut impl ComputeStore,
    options: &Resource<BackendBuilder>,
    f: impl FnOnce(&mut BackendBuilder),
) -> wasmtime::Result<()> {
    s.with_ctx(|ctx| {
        f(ctx.wasi_table.get_mut(options)?);
        Ok(())
    })
}

/// Sets a keepalive option with `f`, and turns keepalive on.
fn set_keepalive_option(
    s: &mut impl ComputeStore,
    options: &Resource<BackendBuilder>,
    f: impl FnOnce(&mut BackendBuilder),
) -> wasmtime::Result<()> {
    set_option(s, options, |options| {
        options.keepalive = true;
        f(options);
    })
}

fn set_client_cert(
    s: &mut impl ComputeStore,
    options: &Resource<BackendBuilder>,
    cert: String,
    key: &Resource<SecretLookup>,
) -> wasmtime::Result<()> {
    s.with_ctx(|ctx| {
        let key = ctx.wasi_table.get(key)?.clone();
        ctx.wasi_table.get_mut(options)?.client_cert = Some((cert, key));
        Ok(())
    })
}

fn set_healthcheck(
    s: &mut impl ComputeStore,
    options: &Resource<BackendBuilder>,
    healthcheck: Resource<HealthcheckBuilder>,
) -> wasmtime::Result<()> {
    s.with_ctx(|ctx| {
        let healthcheck = ctx.wasi_table.delete(healthcheck)?;
        ctx.wasi_table.get_mut(options)?.healthcheck = Some(healthcheck);
        Ok(())
    })
}

pub(crate) fn new_healthcheck(
    s: &mut impl ComputeStore,
    host: String,
) -> Result<Resource<HealthcheckBuilder>, TrappableError> {
    let healthcheck = HealthcheckBuilder::new(host)?;
    Ok(s.with_ctx(|ctx| ctx.wasi_table.push(healthcheck))?)
}

/// Sets a healthcheck option with `f`.
fn set_healthcheck_option(
    s: &mut impl ComputeStore,
    healthcheck: &Resource<HealthcheckBuilder>,
    f: impl FnOnce(&mut HealthcheckBuilder) -> Result<(), HealthcheckCreationError>,
) -> Result<(), TrappableError> {
    s.with_ctx(|ctx| Ok(f(ctx.wasi_table.get_mut(healthcheck)?)?))
}

fn set_healthcheck_path(
    s: &mut impl ComputeStore,
    healthcheck: &Resource<HealthcheckBuilder>,
    path: String,
) -> Result<(), TrappableError> {
    let path = PathAndQuery::from_maybe_shared(path).map_err(Error::from)?;
    set_healthcheck_option(s, healthcheck, |h| h.try_set_path(path))
}

/// The `backend` methods that query a backend, named after them.
pub(crate) mod getters {
    use super::*;

    macro_rules! getters {
        ($($name:ident -> $ty:ty;)*) => {
            $(
                pub(crate) fn $name(
                    s: &mut impl ComputeStore,
                    backend: &Resource<String>,
                ) -> Result<$ty, TrappableError> {
                    query(s, backend, super::$name)
                }
            )*
        };
    }

    getters! {
        is_healthy -> backend::BackendHealth;
        is_dynamic -> bool;
        get_port -> u16;
        get_connect_timeout_ms -> u32;
        get_first_byte_timeout_ms -> u32;
        get_between_bytes_timeout_ms -> u32;
        is_tls -> bool;
        get_tls_min_version -> Option<http_types::TlsVersion>;
        get_tls_max_version -> Option<http_types::TlsVersion>;
        get_http_keepalive_time -> backend::TimeoutMs;
        get_tcp_keepalive_enable -> bool;
        get_tcp_keepalive_interval -> backend::TimeoutSecs;
        get_tcp_keepalive_probes -> backend::ProbeCount;
        get_tcp_keepalive_time -> backend::TimeoutSecs;
    }

    pub(crate) fn get_host(
        s: &mut impl ComputeStore,
        backend: &Resource<String>,
        max_len: u64,
    ) -> Result<String, TrappableError> {
        query(s, backend, |sandbox, name| {
            super::get_host(sandbox, name, max_len)
        })
    }

    pub(crate) fn get_override_host(
        s: &mut impl ComputeStore,
        backend: &Resource<String>,
        max_len: u64,
    ) -> Result<Option<Vec<u8>>, TrappableError> {
        query(s, backend, |sandbox, name| {
            super::get_override_host(sandbox, name, max_len)
        })
    }
}

/// The `dynamic-backend-options` setters, named after them.
pub(crate) mod dynamic_backend_options {
    use super::*;

    macro_rules! setters {
        ($($set:ident: $name:ident($value:ident: $ty:ty) => $field:ident = $expr:expr;)*) => {
            $(
                pub(crate) fn $name(
                    s: &mut impl ComputeStore,
                    options: &Resource<BackendBuilder>,
                    $value: $ty,
                ) -> wasmtime::Result<()> {
                    $set(s, options, |o| o.$field = $expr)
                }
            )*
        };
    }

    setters! {
        set_option: override_host(value: String) => host_override = Some(value);
        set_option: connect_timeout(value: u32) => connect_timeout = value;
        set_option: first_byte_timeout(value: u32) => first_byte_timeout = value;
        set_option: between_bytes_timeout(value: u32) => between_bytes_timeout = value;
        set_option: use_tls(value: bool) => use_tls = value;
        set_option: tls_min_version(value: TlsVersion) => tls_min_version = Some(value);
        set_option: tls_max_version(value: TlsVersion) => tls_max_version = Some(value);
        set_option: cert_hostname(value: String) => cert_hostname = Some(value);
        set_option: ca_certificate(value: String) => ca_cert = Some(value);
        set_option: tls_ciphers(value: String) => ciphers = Some(value);
        set_option: sni_hostname(value: String) => sni_hostname = Some(value);
        set_keepalive_option: http_keepalive_time_ms(value: u32) => http_keepalive_time_ms = value;
        set_keepalive_option: tcp_keepalive_enable(value: u32) => tcp_keepalive_enable = value;
        set_keepalive_option: tcp_keepalive_interval_secs(value: u32) => tcp_keepalive_interval_secs = value;
        set_keepalive_option: tcp_keepalive_probes(value: u32) => tcp_keepalive_probes = value;
        set_keepalive_option: tcp_keepalive_time_secs(value: u32) => tcp_keepalive_time_secs = value;
        set_option: pooling(value: bool) => pooling = value;
        set_option: grpc(value: bool) => grpc = value;
        set_option: max_connections(value: u32) => max_connections = value;
        set_option: max_use(value: u32) => max_use = NonZeroUsize::new(value as usize);
        set_option: max_lifetime_ms(value: u32) => max_lifetime = Duration::from_millis(value.into());
        set_option: prefer_ipv6(value: bool) => prefer_ipv6 = value;
    }

    pub(crate) fn client_cert(
        s: &mut impl ComputeStore,
        options: &Resource<BackendBuilder>,
        cert: String,
        key: &Resource<SecretLookup>,
    ) -> wasmtime::Result<()> {
        set_client_cert(s, options, cert, key)
    }

    pub(crate) fn healthcheck(
        s: &mut impl ComputeStore,
        options: &Resource<BackendBuilder>,
        healthcheck: Resource<HealthcheckBuilder>,
    ) -> wasmtime::Result<()> {
        set_healthcheck(s, options, healthcheck)
    }
}

/// The `healthcheck-options` setters, named after them.
pub(crate) mod healthcheck_options {
    use super::*;

    macro_rules! setters {
        ($($name:ident($ty:ty) => $try_set:ident;)*) => {
            $(
                pub(crate) fn $name(
                    s: &mut impl ComputeStore,
                    healthcheck: &Resource<HealthcheckBuilder>,
                    value: $ty,
                ) -> Result<(), TrappableError> {
                    set_healthcheck_option(s, healthcheck, |h| h.$try_set(value))
                }
            )*
        };
    }

    setters! {
        host(String) => try_set_host;
        method(String) => try_set_method;
        expected_status(u16) => try_set_status;
        window(u32) => try_set_window;
        threshold(u32) => try_set_threshold;
        initial(u32) => try_set_initial;
        interval_ms(u64) => try_set_interval;
        timeout_ms(u64) => try_set_timeout;
    }

    pub(crate) fn path(
        s: &mut impl ComputeStore,
        healthcheck: &Resource<HealthcheckBuilder>,
        value: String,
    ) -> Result<(), TrappableError> {
        set_healthcheck_path(s, healthcheck, value)
    }
}
