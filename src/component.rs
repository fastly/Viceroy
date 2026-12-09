use {
    crate::linking::ComponentCtx,
    wasmtime::component::{self, HasSelf},
};

pub(crate) mod bindings {
    wasmtime::component::bindgen!({
        path: "wasm_abi/wit",
        world: "fastly:adapter/adapter-service",
        imports: {
            default: tracing,

            "fastly:compute/backend.[constructor]dynamic-backend-options": tracing | trappable,
            "fastly:compute/shielding.[constructor]shield-backend-options": tracing | trappable,
            "fastly:compute/cache.[constructor]extra-lookup-options": tracing | trappable,
            "fastly:compute/cache.[constructor]extra-replace-options": tracing | trappable,
            "fastly:compute/cache.[constructor]extra-write-options": tracing | trappable,
            "fastly:compute/http-req.[static]extra-cache-override-details.new": tracing | trappable,

            // The trap-test test depends on being able to induce an artificial
            // trap in `get-header-values`.
            "fastly:compute/http-resp.[method]response.get-header-values": tracing | trappable,
            "fastly:compute/shielding.[method]shield-backend-options.set-first-byte-timeout": tracing | trappable,
            "fastly:compute/shielding.[method]shield-backend-options.set-between-bytes-timeout": tracing | trappable,

            "fastly:compute/http-body.append": async | tracing,
            "fastly:compute/kv-store.await-delete": async | tracing,
            "fastly:compute/cache.await-entry": async | tracing,
            "fastly:compute/kv-store.await-insert": async | tracing,
            "fastly:compute/kv-store.await-list": async | tracing,
            "fastly:compute/kv-store.await-lookup": async | tracing | trappable,
            "fastly:compute/http-downstream.await-request": async | tracing,
            "fastly:compute/http-req.await-response": async | tracing,
            "fastly:compute/http-req.[method]request.redirect-to-grip-proxy": async | tracing,
            "fastly:compute/http-req.[method]request.redirect-to-websocket-proxy": async | tracing,
            "fastly:compute/http-req.[method]extra-cache-override-details.set-lookup-timeout": tracing | trappable,
            "fastly:compute/http-resp.send-downstream": async | tracing,
            "fastly:compute/http-resp.send-downstream-streaming": async | tracing,
            "fastly:compute/http-resp.send-downstream-pending": async | tracing,
            "fastly:compute/cache.close-entry": async | tracing,
            "fastly:compute/cache.close-replace-entry": async | tracing,
            "fastly:compute/cache.insert": async | tracing,
            "fastly:compute/cache.[static]replace-entry.replace": async | tracing,
            "fastly:compute/cache.[method]replace-entry.get-age-ns": async | tracing,
            "fastly:compute/cache.[method]replace-entry.get-body": async | tracing,
            "fastly:compute/cache.[method]replace-entry.get-hits": async | tracing,
            "fastly:compute/cache.[method]replace-entry.get-length": async | tracing,
            "fastly:compute/cache.[method]replace-entry.get-max-age-ns": async | tracing,
            "fastly:compute/cache.[method]replace-entry.get-stale-while-revalidate-ns": async | tracing,
            "fastly:compute/cache.[method]replace-entry.get-state": async | tracing,
            "fastly:compute/cache.[method]replace-entry.get-user-metadata": async | tracing,
            "fastly:compute/cache.[method]replace-entry.step": tracing | trappable,
            "fastly:compute/cache.replace-insert": async | tracing,
            "fastly:compute/cache.[method]entry.get-age-ns": async | tracing,
            "fastly:compute/cache.[method]entry.get-body": async | tracing,
            "fastly:compute/cache.[method]entry.get-hits": async | tracing,
            "fastly:compute/cache.[method]entry.get-length": async | tracing,
            "fastly:compute/cache.[method]entry.get-max-age-ns": async | tracing,
            "fastly:compute/cache.[method]entry.get-stale-while-revalidate-ns": async | tracing,
            "fastly:compute/cache.[method]entry.get-state": async | tracing,
            "fastly:compute/cache.[method]entry.get-user-metadata": async | tracing,
            "fastly:compute/cache.[method]entry.step": tracing | trappable,
            "fastly:compute/cache.[method]entry.transaction-cancel": async | tracing,
            "fastly:compute/cache.[method]entry.transaction-insert": async | tracing,
            "fastly:compute/cache.[method]entry.transaction-insert-and-stream-back": async | tracing,
            "fastly:compute/cache.[method]entry.transaction-update": async | tracing,
            "fastly:compute/http-cache.[method]entry.step": tracing | trappable,
            "fastly:compute/kv-store.[method]store.delete": async | tracing,
            "fastly:compute/kv-store.[method]store.delete-async": async | tracing,
            "fastly:compute/kv-store.[method]store.insert": async | tracing,
            "fastly:compute/kv-store.[method]store.insert-async": async | tracing,
            "fastly:compute/kv-store.[method]store.list": async | tracing,
            "fastly:compute/kv-store.[method]store.list-async": async | tracing,
            "fastly:compute/kv-store.[method]store.lookup": async | tracing,
            "fastly:compute/kv-store.[method]store.lookup-async": async | tracing,
            "fastly:compute/http-downstream.next-request": async | tracing,
            "fastly:compute/http-body.read": async | tracing,
            "fastly:compute/backend.[method]backend.clone": tracing | trappable,
            "fastly:compute/backend.register-dynamic-backend": async | tracing,
            "fastly:compute/async-io.select": async | tracing | trappable,
            "fastly:compute/async-io.select-with-timeout": async | tracing,
            "fastly:compute/http-req.send": async | tracing,
            "fastly:compute/http-req.send-async": async | tracing,
            "fastly:compute/http-req.send-async-streaming": async | tracing,
            "fastly:compute/http-req.send-async-uncached": async | tracing,
            "fastly:compute/http-req.send-async-uncached-streaming": async | tracing,
            "fastly:compute/http-req.send-uncached": async | tracing,
            "fastly:compute/cache.[static]entry.lookup": async | tracing,
            "fastly:compute/cache.[static]entry.transaction-lookup": async | tracing,
            "fastly:compute/cache.[static]entry.transaction-lookup-async": async | tracing,
            "fastly:compute/http-body.write": async | tracing,
            "fastly:compute/http-body.write-front": async | tracing,
            "fastly:compute/log.[method]endpoint.clone": tracing | trappable,
            "fastly:compute/compute-runtime.[static]products.new": tracing | trappable,
            "fastly:compute/geo.lookup": async | tracing,
            "fastly:compute/device-detection.lookup": async | tracing,
            "fastly:compute/dictionary.[method]dictionary.lookup": async | tracing,
            "fastly:compute/erl.[method]rate-counter.check-rate": async | tracing,
            "fastly:compute/erl.[method]rate-counter.increment": async | tracing,
            "fastly:compute/erl.[method]rate-counter.lookup-rate": async | tracing,
            "fastly:compute/erl.[method]rate-counter.lookup-count": async | tracing,
            "fastly:compute/erl.[method]penalty-box.add": async | tracing,
            "fastly:compute/erl.[method]penalty-box.has": async | tracing,
            "fastly:compute/purge.purge-surrogate-key": async | tracing,
            "fastly:compute/purge.purge-surrogate-key-verbose": async | tracing,
            "fastly:compute/secret-store.[method]secret.plaintext": async | tracing,
            // These trap if the resource table is full, as the secret goes in it.
            "fastly:compute/secret-store.[method]store.get": tracing | trappable,
            "fastly:compute/secret-store.[static]secret.from-bytes": tracing | trappable,
            "fastly:compute/shielding.shield-info": async | tracing,
            "fastly:compute/shielding.backend-for-shield": async | tracing,
            "fastly:compute/acl.[method]acl.lookup": async | tracing,
            "fastly:compute/http-downstream.fastly-key-is-valid": async | tracing,

            // Match the `wasmtime-wasi` crate's bindings.
            "wasi:io/streams.[method]output-stream.write": tracing | trappable,
            "wasi:io/streams.[method]output-stream.blocking-write-and-flush": async | tracing | trappable,
            "wasi:io/streams.[method]output-stream.flush": tracing | trappable,
            "wasi:io/streams.[method]output-stream.blocking-flush": async | tracing | trappable,
            "wasi:io/streams.[method]output-stream.check-write": tracing | trappable,
            "wasi:io/streams.[method]output-stream.write-zeroes": tracing | trappable,
            "wasi:io/streams.[method]output-stream.blocking-write-zeroes-and-flush": async | tracing | trappable,
            "wasi:io/streams.[method]output-stream.splice": tracing | trappable,
            "wasi:io/streams.[method]output-stream.blocking-splice": async | tracing | trappable,
            "wasi:io/streams.[drop]output-stream": async | tracing,
            "wasi:io/streams.[method]input-stream.read": tracing | trappable,
            "wasi:io/streams.[method]input-stream.blocking-read": async | tracing | trappable,
            "wasi:io/streams.[drop]input-stream": async | tracing,
            "wasi:io/streams.[method]input-stream.skip": tracing | trappable,
            "wasi:io/streams.[method]input-stream.blocking-skip": async | tracing | trappable,
            "wasi:io/poll.poll": async | tracing,
            "wasi:io/poll.[method]pollable.block": async | tracing,
            "wasi:io/poll.[method]pollable.ready": async | tracing,
            "wasi:cli/exit.exit": tracing | trappable,
            "wasi:cli/exit.exit-with-code": tracing | trappable,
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
pub mod wasi;
