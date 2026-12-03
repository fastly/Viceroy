//! The `fastly:compute/shielding` hostcalls, written once over [`ComputeStore`].

use crate::component::bindings::fastly::compute::types;
use crate::component::bridge::{AsyncComputeStore, ComputeStore};
use crate::config::Backend;
use crate::error::Error;
use crate::sandbox::Sandbox;
use http::Uri;
use std::{str::FromStr, time::Duration};
use wasmtime::component::{Resource, ResourceTable};

#[derive(Default)]
pub struct ShieldBackendOptions {
    pub first_byte_timeout_ms: Option<u32>,
    pub between_bytes_timeout_ms: Option<u32>,
}

pub(crate) async fn shield_info(
    s: &mut impl AsyncComputeStore,
    name: String,
    max_len: u64,
) -> Result<String, types::Error> {
    // Map lookups, which don't wait, so they run in the store.
    s.with_ctx(|ctx| {
        let running_on = ctx.sandbox.shielding_sites().is_local(&name);
        let unencrypted = ctx
            .sandbox
            .shielding_sites()
            .get_unencrypted(&name)
            .map(|x| x.to_string())
            .unwrap_or_default();
        let encrypted = ctx
            .sandbox
            .shielding_sites()
            .get_encrypted(&name)
            .map(|x| x.to_string())
            .unwrap_or_default();

        if !running_on && unencrypted.is_empty() {
            return Err(Error::InvalidArgument.into());
        }

        let mut output = String::new();

        output.push(if running_on { '\x01' } else { '\0' });
        output += unencrypted.as_str();
        output.push('\0');
        output += encrypted.as_str();
        output.push('\0');

        let target_len = output.len() as u64;

        if target_len > max_len {
            return Err(Error::BufferLengthError {
                buf: "shielding_info",
                len: "info.len()",
            }
            .into());
        }

        Ok(output)
    })
}

pub(crate) async fn backend_for_shield(
    s: &mut impl AsyncComputeStore,
    target_shield: String,
    options: Option<Resource<ShieldBackendOptions>>,
) -> Result<Resource<String>, types::Error> {
    s.with_ctx(|ctx| {
        // `u64::MAX` because we don't need to impose any extra constraints
        // on the length of the backend name string here.
        let name = register_shield_backend(
            &mut ctx.sandbox,
            &mut ctx.wasi_table,
            &target_shield,
            options,
            u64::MAX,
        )?;
        Ok(ctx.wasi_table.push(name)?)
    })
}

pub(crate) fn new_options(
    s: &mut impl ComputeStore,
) -> wasmtime::Result<Resource<ShieldBackendOptions>> {
    Ok(s.with_ctx(|ctx| ctx.wasi_table.push(ShieldBackendOptions::default()))?)
}

pub(crate) fn set_first_byte_timeout(
    s: &mut impl ComputeStore,
    options: Resource<ShieldBackendOptions>,
    timeout_ms: u32,
) -> wasmtime::Result<()> {
    s.with_ctx(|ctx| {
        ctx.wasi_table.get_mut(&options)?.first_byte_timeout_ms = Some(timeout_ms);
        Ok(())
    })
}

pub(crate) fn set_between_bytes_timeout(
    s: &mut impl ComputeStore,
    options: Resource<ShieldBackendOptions>,
    timeout_ms: u32,
) -> wasmtime::Result<()> {
    s.with_ctx(|ctx| {
        ctx.wasi_table.get_mut(&options)?.between_bytes_timeout_ms = Some(timeout_ms);
        Ok(())
    })
}

/// Viceroy has no cache in front of a shield, so the key is ignored.
pub(crate) fn set_cache_key(
    _s: &mut impl ComputeStore,
    _options: Resource<ShieldBackendOptions>,
    _cache_key: String,
) -> wasmtime::Result<()> {
    Ok(())
}

pub(crate) fn drop_options(
    s: &mut impl ComputeStore,
    options: Resource<ShieldBackendOptions>,
) -> wasmtime::Result<()> {
    s.with_ctx(|ctx| ctx.wasi_table.delete(options))?;
    Ok(())
}

fn register_shield_backend(
    sandbox: &mut Sandbox,
    table: &mut ResourceTable,
    name: &str,
    options: Option<Resource<ShieldBackendOptions>>,
    max_len: u64,
) -> Result<String, types::Error> {
    let shield_uri = name;
    let options = options.map(|x| table.get_mut(&x)).transpose()?;

    let Ok(uri) = Uri::from_str(shield_uri) else {
        return Err(Error::InvalidArgument.into());
    };

    let first_byte_timeout = options.as_ref().and_then(|x| {
        x.first_byte_timeout_ms
            .map(|ms| Duration::from_millis(ms as u64))
    });
    let between_bytes_timeout = options.and_then(|x| {
        x.between_bytes_timeout_ms
            .map(|ms| Duration::from_millis(ms as u64))
    });

    let new_name = format!("******{uri}*****");
    let new_backend = Backend {
        uri,
        override_host: None,
        cert_host: None,
        use_sni: false,
        grpc: false,
        first_byte_timeout,
        between_bytes_timeout,
        client_cert: None,
        ca_certs: Vec::new(),
        health: crate::config::BackendHealth::Unknown,
    };

    if !sandbox.add_backend(&new_name, new_backend) {
        return Err(Error::BackendNameRegistryError(new_name).into());
    }

    let target_len = new_name.len() as u64;

    if target_len > max_len {
        return Err(Error::BufferLengthError {
            buf: "shielding_backend",
            len: "name.len()",
        }
        .into());
    }

    Ok(new_name)
}
