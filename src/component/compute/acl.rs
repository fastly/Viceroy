use {
    crate::component::{
        acl as shared,
        bindings::fastly::compute::{acl, http_body, types},
    },
    crate::linking::ComponentCtx,
    wasmtime::component::Resource,
};

impl acl::Host for ComponentCtx {}

impl acl::HostAcl for ComponentCtx {
    fn open(&mut self, acl_name: String) -> Result<Resource<acl::Acl>, types::OpenError> {
        shared::open(self, acl_name)
    }

    async fn lookup(
        &mut self,
        acl_handle: Resource<acl::Acl>,
        ip_addr: acl::IpAddress,
    ) -> Result<Option<Resource<http_body::Body>>, acl::AclError> {
        shared::lookup(self, acl_handle, ip_addr).await
    }

    fn drop(&mut self, acl_handle: Resource<acl::Acl>) -> wasmtime::Result<()> {
        shared::drop_acl(self, acl_handle)
    }
}
