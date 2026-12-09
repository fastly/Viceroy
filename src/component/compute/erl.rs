use {
    crate::component::{
        bindings::fastly::compute::{erl, types},
        erl as shared,
    },
    crate::linking::ComponentCtx,
    wasmtime::component::Resource,
};

impl erl::Host for ComponentCtx {}

impl erl::HostRateCounter for ComponentCtx {
    fn open(&mut self, name: String) -> Result<Resource<String>, types::OpenError> {
        shared::open(self, name)
    }

    fn get_name(&mut self, rc: Resource<String>) -> String {
        shared::get_name(self, rc).unwrap()
    }

    async fn check_rate(
        &mut self,
        rc: Resource<String>,
        entry: String,
        delta: u32,
        window: u32,
        limit: u32,
        pb: Resource<String>,
        ttl: u32,
    ) -> Result<bool, types::Error> {
        shared::check_rate(self, rc, entry, delta, window, limit, pb, ttl).await
    }

    async fn increment(
        &mut self,
        rc: Resource<String>,
        entry: String,
        delta: u32,
    ) -> Result<(), types::Error> {
        shared::increment(self, rc, entry, delta).await
    }

    async fn lookup_rate(
        &mut self,
        rc: Resource<String>,
        entry: String,
        window: u32,
    ) -> Result<u32, types::Error> {
        shared::lookup_rate(self, rc, entry, window).await
    }

    async fn lookup_count(
        &mut self,
        rc: Resource<String>,
        entry: String,
        duration: u32,
    ) -> Result<u32, types::Error> {
        shared::lookup_count(self, rc, entry, duration).await
    }

    fn drop(&mut self, ratecounter: Resource<String>) -> wasmtime::Result<()> {
        shared::drop_name(self, ratecounter)
    }
}

impl erl::HostPenaltyBox for ComponentCtx {
    fn open(&mut self, name: String) -> Result<Resource<String>, types::OpenError> {
        shared::open(self, name)
    }

    fn get_name(&mut self, pb: Resource<String>) -> String {
        shared::get_name(self, pb).unwrap()
    }

    async fn add(
        &mut self,
        pb: Resource<String>,
        entry: String,
        ttl: u32,
    ) -> Result<(), types::Error> {
        shared::add(self, pb, entry, ttl).await
    }

    async fn has(&mut self, pb: Resource<String>, entry: String) -> Result<bool, types::Error> {
        shared::has(self, pb, entry).await
    }

    fn drop(&mut self, penaltybox: Resource<String>) -> wasmtime::Result<()> {
        shared::drop_name(self, penaltybox)
    }
}
