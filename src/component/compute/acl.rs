use crate::component::trappable::{TrappableAclError, TrappableOpenError};
use {
    crate::component::{
        acl as shared,
        bindings::fastly::compute::{acl, http_body},
    },
    crate::linking::ComponentCtx,
    wasmtime::component::Resource,
};

impl acl::Host for ComponentCtx {
    fn convert_acl_error(&mut self, err: TrappableAclError) -> wasmtime::Result<acl::AclError> {
        err.into_guest_error()
    }
}

impl acl::HostAcl for ComponentCtx {
    fn open(&mut self, acl_name: String) -> Result<Resource<acl::Acl>, TrappableOpenError> {
        shared::open(self, acl_name)
    }

    async fn lookup(
        &mut self,
        acl_handle: Resource<acl::Acl>,
        ip_addr: acl::IpAddress,
    ) -> Result<Option<Resource<http_body::Body>>, TrappableAclError> {
        shared::lookup(self, acl_handle, ip_addr).await
    }

    fn drop(&mut self, acl_handle: Resource<acl::Acl>) -> wasmtime::Result<()> {
        shared::drop_acl(self, acl_handle)
    }
}
