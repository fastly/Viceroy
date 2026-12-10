//! The `fastly:compute/erl` hostcalls, written once over [`ComputeStore`].
//!
//! Viceroy doesn't limit rates: counters count nothing and penalty boxes hold no one.

use crate::component::trappable::{TrappableError, TrappableOpenError};
use {
    crate::component::bridge::{AsyncComputeStore, ComputeStore},
    wasmtime::component::Resource,
};

/// Opens a rate counter or penalty box, which is its name in the resource table.
pub(crate) fn open(
    s: &mut impl ComputeStore,
    name: String,
) -> Result<Resource<String>, TrappableOpenError> {
    Ok(s.with_ctx(|ctx| ctx.wasi_table.push(name).unwrap()))
}

pub(crate) fn get_name(s: &mut impl ComputeStore, h: Resource<String>) -> wasmtime::Result<String> {
    Ok(s.get_resource(&h)?)
}

pub(crate) fn drop_name(s: &mut impl ComputeStore, h: Resource<String>) -> wasmtime::Result<()> {
    s.with_ctx(|ctx| ctx.wasi_table.delete(h))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn check_rate(
    s: &mut impl AsyncComputeStore,
    rc: Resource<String>,
    _entry: String,
    _delta: u32,
    _window: u32,
    _limit: u32,
    pb: Resource<String>,
    _ttl: u32,
) -> Result<bool, TrappableError> {
    s.with_ctx(|ctx| {
        ctx.wasi_table.get(&rc)?;
        ctx.wasi_table.get(&pb)?;
        Ok(false)
    })
}

pub(crate) async fn increment(
    s: &mut impl AsyncComputeStore,
    rc: Resource<String>,
    _entry: String,
    _delta: u32,
) -> Result<(), TrappableError> {
    s.get_resource(&rc)?;
    Ok(())
}

pub(crate) async fn lookup_rate(
    s: &mut impl AsyncComputeStore,
    rc: Resource<String>,
    _entry: String,
    _window: u32,
) -> Result<u32, TrappableError> {
    s.get_resource(&rc)?;
    Ok(0)
}

pub(crate) async fn lookup_count(
    s: &mut impl AsyncComputeStore,
    rc: Resource<String>,
    _entry: String,
    _duration: u32,
) -> Result<u32, TrappableError> {
    s.get_resource(&rc)?;
    Ok(0)
}

pub(crate) async fn add(
    s: &mut impl AsyncComputeStore,
    pb: Resource<String>,
    _entry: String,
    _ttl: u32,
) -> Result<(), TrappableError> {
    s.get_resource(&pb)?;
    Ok(())
}

pub(crate) async fn has(
    s: &mut impl AsyncComputeStore,
    pb: Resource<String>,
    _entry: String,
) -> Result<bool, TrappableError> {
    s.get_resource(&pb)?;
    Ok(false)
}
