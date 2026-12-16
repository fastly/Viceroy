use crate::component::trappable::{TrappableError, TrappableOpenError};
use {
    crate::component::{bindings::fastly::compute::secret_store, secret_store as shared},
    crate::{linking::ComponentCtx, secret_store::SecretLookup},
    wasmtime::component::Resource,
};

impl secret_store::Host for ComponentCtx {}

impl secret_store::HostStore for ComponentCtx {
    fn open(&mut self, name: String) -> Result<Resource<String>, TrappableOpenError> {
        shared::open(self, name)
    }

    fn get(
        &mut self,
        store: Resource<secret_store::Store>,
        key: String,
    ) -> Result<Option<Resource<SecretLookup>>, TrappableError> {
        shared::get(self, store, key)
    }

    fn drop(&mut self, store: Resource<secret_store::Store>) -> wasmtime::Result<()> {
        shared::drop_store(self, store)
    }
}

impl secret_store::HostSecret for ComponentCtx {
    async fn plaintext(
        &mut self,
        secret: Resource<secret_store::Secret>,
        max_len: u64,
    ) -> Result<Vec<u8>, TrappableError> {
        shared::plaintext(self, secret, max_len).await
    }

    fn from_bytes(&mut self, plaintext: Vec<u8>) -> Result<Resource<SecretLookup>, TrappableError> {
        shared::from_bytes(self, plaintext)
    }

    fn drop(&mut self, secret: Resource<secret_store::Secret>) -> wasmtime::Result<()> {
        shared::drop_secret(self, secret)
    }
}
