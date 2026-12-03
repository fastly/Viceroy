use {
    crate::component::{
        bindings::fastly::compute::{secret_store, types},
        secret_store as shared,
    },
    crate::{linking::ComponentCtx, secret_store::SecretLookup},
    wasmtime::component::Resource,
};

impl secret_store::Host for ComponentCtx {}

impl secret_store::HostStore for ComponentCtx {
    fn open(&mut self, name: String) -> Result<Resource<String>, types::OpenError> {
        shared::open(self, name)
    }

    fn get(
        &mut self,
        store: Resource<secret_store::Store>,
        key: String,
    ) -> wasmtime::Result<Result<Option<Resource<SecretLookup>>, types::Error>> {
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
    ) -> Result<Vec<u8>, types::Error> {
        shared::plaintext(self, secret, max_len).await
    }

    fn from_bytes(
        &mut self,
        plaintext: Vec<u8>,
    ) -> wasmtime::Result<Result<Resource<SecretLookup>, types::Error>> {
        shared::from_bytes(self, plaintext)
    }

    fn drop(&mut self, secret: Resource<secret_store::Secret>) -> wasmtime::Result<()> {
        shared::drop_secret(self, secret)
    }
}
