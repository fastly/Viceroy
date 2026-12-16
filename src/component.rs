use {
    crate::linking::ComponentCtx,
    wasmtime::component::{self, HasSelf},
};

pub(crate) mod bindings {
    wasmtime::component::bindgen!({
        path: "wasm_abi/wit",
        world: "fastly:adapter/adapter-service",
        imports: {
            default: tracing | trappable,

            "fastly:compute/http-body.append": async | tracing | trappable,
            "fastly:compute/kv-store.await-delete": async | tracing | trappable,
            "fastly:compute/cache.await-entry": async | tracing | trappable,
            "fastly:compute/kv-store.await-insert": async | tracing | trappable,
            "fastly:compute/kv-store.await-list": async | tracing | trappable,
            "fastly:compute/kv-store.await-lookup": async | tracing | trappable,
            "fastly:compute/http-downstream.await-request": async | tracing | trappable,
            "fastly:compute/http-req.await-response": async | tracing | trappable,
            "fastly:compute/http-req.[method]request.redirect-to-grip-proxy": async | tracing | trappable,
            "fastly:compute/http-req.[method]request.redirect-to-websocket-proxy": async | tracing | trappable,
            "fastly:compute/http-resp.send-downstream": async | tracing | trappable,
            "fastly:compute/http-resp.send-downstream-streaming": async | tracing | trappable,
            "fastly:compute/http-resp.send-downstream-pending": async | tracing | trappable,
            "fastly:compute/cache.close-entry": async | tracing | trappable,
            "fastly:compute/cache.close-replace-entry": async | tracing | trappable,
            "fastly:compute/cache.insert": async | tracing | trappable,
            "fastly:compute/cache.[static]replace-entry.replace": async | tracing | trappable,
            "fastly:compute/cache.[method]replace-entry.get-age-ns": async | tracing | trappable,
            "fastly:compute/cache.[method]replace-entry.get-body": async | tracing | trappable,
            "fastly:compute/cache.[method]replace-entry.get-hits": async | tracing | trappable,
            "fastly:compute/cache.[method]replace-entry.get-length": async | tracing | trappable,
            "fastly:compute/cache.[method]replace-entry.get-max-age-ns": async | tracing | trappable,
            "fastly:compute/cache.[method]replace-entry.get-stale-while-revalidate-ns": async | tracing | trappable,
            "fastly:compute/cache.[method]replace-entry.get-state": async | tracing | trappable,
            "fastly:compute/cache.[method]replace-entry.get-user-metadata": async | tracing | trappable,
            "fastly:compute/cache.replace-insert": async | tracing | trappable,
            "fastly:compute/cache.[method]entry.get-age-ns": async | tracing | trappable,
            "fastly:compute/cache.[method]entry.get-body": async | tracing | trappable,
            "fastly:compute/cache.[method]entry.get-hits": async | tracing | trappable,
            "fastly:compute/cache.[method]entry.get-length": async | tracing | trappable,
            "fastly:compute/cache.[method]entry.get-max-age-ns": async | tracing | trappable,
            "fastly:compute/cache.[method]entry.get-stale-while-revalidate-ns": async | tracing | trappable,
            "fastly:compute/cache.[method]entry.get-state": async | tracing | trappable,
            "fastly:compute/cache.[method]entry.get-user-metadata": async | tracing | trappable,
            "fastly:compute/cache.[method]entry.transaction-cancel": async | tracing | trappable,
            "fastly:compute/cache.[method]entry.transaction-insert": async | tracing | trappable,
            "fastly:compute/cache.[method]entry.transaction-insert-and-stream-back": async | tracing | trappable,
            "fastly:compute/cache.[method]entry.transaction-update": async | tracing | trappable,
            "fastly:compute/kv-store.[method]store.delete": async | tracing | trappable,
            "fastly:compute/kv-store.[method]store.delete-async": async | tracing | trappable,
            "fastly:compute/kv-store.[method]store.insert": async | tracing | trappable,
            "fastly:compute/kv-store.[method]store.insert-async": async | tracing | trappable,
            "fastly:compute/kv-store.[method]store.list": async | tracing | trappable,
            "fastly:compute/kv-store.[method]store.list-async": async | tracing | trappable,
            "fastly:compute/kv-store.[method]store.lookup": async | tracing | trappable,
            "fastly:compute/kv-store.[method]store.lookup-async": async | tracing | trappable,
            "fastly:compute/http-downstream.next-request": async | tracing | trappable,
            "fastly:compute/http-body.read": async | tracing | trappable,
            "fastly:compute/backend.register-dynamic-backend": async | tracing | trappable,
            "fastly:compute/async-io.select": async | tracing | trappable,
            "fastly:compute/async-io.select-with-timeout": async | tracing | trappable,
            "fastly:compute/http-req.send": async | tracing | trappable,
            "fastly:compute/http-req.send-async": async | tracing | trappable,
            "fastly:compute/http-req.send-async-streaming": async | tracing | trappable,
            "fastly:compute/http-req.send-async-uncached": async | tracing | trappable,
            "fastly:compute/http-req.send-async-uncached-streaming": async | tracing | trappable,
            "fastly:compute/http-req.send-uncached": async | tracing | trappable,
            "fastly:compute/cache.[static]entry.lookup": async | tracing | trappable,
            "fastly:compute/cache.[static]entry.transaction-lookup": async | tracing | trappable,
            "fastly:compute/cache.[static]entry.transaction-lookup-async": async | tracing | trappable,
            "fastly:compute/http-body.write": async | tracing | trappable,
            "fastly:compute/http-body.write-front": async | tracing | trappable,
            "fastly:compute/geo.lookup": async | tracing | trappable,
            "fastly:compute/device-detection.lookup": async | tracing | trappable,
            "fastly:compute/dictionary.[method]dictionary.lookup": async | tracing | trappable,
            "fastly:compute/erl.[method]rate-counter.check-rate": async | tracing | trappable,
            "fastly:compute/erl.[method]rate-counter.increment": async | tracing | trappable,
            "fastly:compute/erl.[method]rate-counter.lookup-rate": async | tracing | trappable,
            "fastly:compute/erl.[method]rate-counter.lookup-count": async | tracing | trappable,
            "fastly:compute/erl.[method]penalty-box.add": async | tracing | trappable,
            "fastly:compute/erl.[method]penalty-box.has": async | tracing | trappable,
            "fastly:compute/purge.purge-surrogate-key": async | tracing | trappable,
            "fastly:compute/purge.purge-surrogate-key-verbose": async | tracing | trappable,
            "fastly:compute/secret-store.[method]secret.plaintext": async | tracing | trappable,
            "fastly:compute/shielding.shield-info": async | tracing | trappable,
            "fastly:compute/shielding.backend-for-shield": async | tracing | trappable,
            "fastly:compute/acl.[method]acl.lookup": async | tracing | trappable,
            "fastly:compute/http-downstream.fastly-key-is-valid": async | tracing | trappable,

            // Match the `wasmtime-wasi` crate's bindings.
            "wasi:io/streams.[method]output-stream.blocking-write-and-flush": async | tracing | trappable,
            "wasi:io/streams.[method]output-stream.blocking-flush": async | tracing | trappable,
            "wasi:io/streams.[method]output-stream.blocking-write-zeroes-and-flush": async | tracing | trappable,
            "wasi:io/streams.[method]output-stream.blocking-splice": async | tracing | trappable,
            "wasi:io/streams.[drop]output-stream": async | tracing | trappable,
            "wasi:io/streams.[method]input-stream.blocking-read": async | tracing | trappable,
            "wasi:io/streams.[drop]input-stream": async | tracing | trappable,
            "wasi:io/streams.[method]input-stream.blocking-skip": async | tracing | trappable,
            "wasi:io/poll.poll": async | tracing | trappable,
            "wasi:io/poll.[method]pollable.block": async | tracing | trappable,
            "wasi:io/poll.[method]pollable.ready": async | tracing | trappable,
        },
        exports: {
            default: tracing,
            "fastly:compute/http-incoming.handle": async | tracing,
        },
        with: {
            // Match the `wasmtime-wasi` crate's bindings.
            "wasi:io/poll.pollable": wasmtime_wasi::p2::DynPollable,
            "wasi:io/streams.input-stream": wasmtime_wasi::p2::DynInputStream,
            "wasi:io/streams.output-stream": wasmtime_wasi::p2::DynOutputStream,
            "wasi:io/error.error": wasmtime_wasi_io::streams::Error,

            "fastly:compute/kv-store.store": crate::object_store::ObjectStoreKey,
            "fastly:compute/kv-store.entry": crate::component::kv_store::Entry,
            "fastly:compute/config-store.store": crate::config::LoadedDictionary,
            "fastly:compute/backend.dynamic-backend-options": crate::component::backend::BackendBuilder,
            "fastly:compute/backend.healthcheck-options": crate::component::backend::HealthcheckBuilder,
            "fastly:compute/backend.backend": String,
            "fastly:compute/acl.acl": crate::component::acl::AclRef,
            "fastly:compute/http-cache.entry": crate::wiggle_abi::types::HttpCacheHandle,
            "fastly:compute/secret-store.store": String,
            "fastly:compute/secret-store.secret": crate::secret_store::SecretLookup,
            "fastly:compute/dictionary.dictionary": crate::config::LoadedDictionary,
            "fastly:compute/purge.extra-purge-options": crate::component::purge::ExtraPurgeOptions,
            "fastly:compute/security.extra-inspect-options": crate::component::security::ExtraInspectOptions,
            "fastly:compute/image-optimizer.extra-image-optimizer-transform-options": crate::component::image_optimizer::ExtraImageOptimizerTransformOptions,
            "fastly:compute/cache.replace-entry": crate::wiggle_abi::types::CacheReplaceHandle,
            "fastly:compute/cache.extra-lookup-options": crate::component::cache::ExtraLookupOptions,
            "fastly:compute/cache.extra-write-options": crate::component::cache::ExtraWriteOptions,
            "fastly:compute/cache.extra-get-body-options": crate::component::cache::ExtraGetBodyOptions,
            "fastly:compute/cache.extra-replace-options": crate::component::cache::ExtraReplaceOptions,
            "fastly:compute/http-cache.suggested-write-options": crate::component::http_cache::SuggestedWriteOptions,
            "fastly:compute/http-cache.extra-write-options": crate::component::http_cache::ExtraWriteOptions,
            "fastly:compute/http-cache.extra-lookup-options": crate::component::http_cache::ExtraLookupOptions,
            "fastly:compute/erl.rate-counter": String,
            "fastly:compute/erl.penalty-box": String,
            "fastly:compute/http-downstream.extra-bot-category": crate::component::http_downstream::ExtraBotCategory,
            "fastly:compute/compute-runtime.products": crate::component::compute::compute_runtime::Products,
            "fastly:compute/shielding.shield-backend-options": crate::component::shielding::ShieldBackendOptions,
            "fastly:compute/http-req.extra-cache-override-details": crate::component::http_req::ExtraCacheOverrideDetails,
        },

        trappable_error_type: {
            // Match the wasmtime-wasi crate's bindings.
            "wasi:io/streams.stream-error" => wasmtime_wasi::p2::StreamError,

            "fastly:compute/types.error" => crate::component::trappable::TrappableError,
            "fastly:compute/types.open-error" => crate::component::trappable::TrappableOpenError,
            "fastly:compute/acl.acl-error" => crate::component::trappable::TrappableAclError,
            "fastly:compute/http-body.trailer-error" => crate::component::trappable::TrappableTrailerError,
            "fastly:compute/http-req.error-with-detail" => crate::component::trappable::TrappableErrorWithDetail,
            "fastly:compute/kv-store.kv-error" => crate::component::trappable::TrappableKvError,
        },
    });
}

pub fn link_host_functions(linker: &mut component::Linker<ComponentCtx>) -> anyhow::Result<()> {
    let options = bindings::LinkOptions::default();

    // Add the Viceroy host implementations.
    bindings::AdapterService::add_to_linker::<_, HasSelf<_>>(linker, &options, |x| x)?;

    Ok(())
}

pub mod acl;
pub mod adapter;
pub mod backend;
pub mod bridge;
pub mod cache;
pub mod compute;
pub mod device_detection;
pub mod dictionary;
pub mod erl;
pub mod geo;
pub mod handles;
pub mod http_cache;
pub mod http_downstream;
pub mod http_req;
pub mod http_resp;
pub mod image_optimizer;
pub mod kv_store;
pub mod purge;
pub mod secret_store;
pub mod security;
pub mod shielding;
pub mod trappable;
pub mod wasi;
