//! The `fastly:compute/acl` hostcalls, written once over [`ComputeStore`].

use crate::component::trappable::{TrappableAclError, TrappableOpenError};
use {
    crate::component::{
        bindings::fastly::compute::{acl, types},
        bridge::{AsyncComputeStore, ComputeStore},
    },
    std::sync::Arc,
    wasmtime::component::Resource,
};

/// An open ACL, which the resource table holds until the guest drops it.
pub type AclRef = Arc<crate::acl::Acl>;

pub(crate) fn open(
    s: &mut impl ComputeStore,
    acl_name: String,
) -> Result<Resource<AclRef>, TrappableOpenError> {
    s.with_ctx(|ctx| {
        let acl = ctx
            .sandbox
            .acl_by_name(&acl_name)
            .ok_or(types::OpenError::NotFound)?;
        ctx.wasi_table
            .push(Arc::clone(acl))
            .map_err(|_| types::OpenError::LimitExceeded.into())
    })
}

pub(crate) async fn lookup<S: AsyncComputeStore>(
    s: &mut S,
    acl: Resource<AclRef>,
    ip_addr: types::IpAddress,
) -> Result<Option<S::Body>, TrappableAclError> {
    // The ACL is shared, so the lookup runs without holding the store.
    let acl = s.get_resource(&acl).unwrap();
    match acl.lookup(ip_addr.into()) {
        Some(entry) => {
            let body =
                serde_json::to_vec_pretty(&entry).map_err(|_| acl::AclError::GenericError)?;
            Ok(Some(
                s.body_from_bytes(body)
                    .map_err(|_| acl::AclError::GenericError)?,
            ))
        }
        None => Ok(None),
    }
}

pub(crate) fn drop_acl(s: &mut impl ComputeStore, acl: Resource<AclRef>) -> wasmtime::Result<()> {
    s.with_ctx(|ctx| ctx.wasi_table.delete(acl))?;
    Ok(())
}
