use crate::component::trappable::TrappableError;
use {
    crate::component::bindings::fastly::compute::{http_body, http_cache},
    crate::{error::Error, linking::ComponentCtx},
    wasmtime::component::Resource,
};

impl http_cache::Host for ComponentCtx {
    fn is_request_cacheable(
        &mut self,
        _req_handle: Resource<http_cache::Request>,
    ) -> Result<bool, TrappableError> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }

    fn get_suggested_cache_key(
        &mut self,
        _req_handle: Resource<http_cache::Request>,
        _max_len: u64,
    ) -> Result<Vec<u8>, TrappableError> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }

    fn close_entry(&mut self, _handle: Resource<http_cache::Entry>) -> Result<(), TrappableError> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }
}

impl http_cache::HostSuggestedWriteOptions for ComponentCtx {
    fn get_max_age_ns(
        &mut self,
        _rep: Resource<http_cache::SuggestedWriteOptions>,
    ) -> wasmtime::Result<http_cache::DurationNs> {
        wasmtime::bail!("HTTP Cache API primitives not yet supported")
    }

    fn get_vary_rule(
        &mut self,
        _rep: Resource<http_cache::SuggestedWriteOptions>,
        _max_len: u64,
    ) -> Result<String, TrappableError> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }

    fn get_initial_age_ns(
        &mut self,
        _rep: Resource<http_cache::SuggestedWriteOptions>,
    ) -> wasmtime::Result<http_cache::DurationNs> {
        wasmtime::bail!("HTTP Cache API primitives not yet supported")
    }

    fn get_stale_while_revalidate_ns(
        &mut self,
        _rep: Resource<http_cache::SuggestedWriteOptions>,
    ) -> wasmtime::Result<http_cache::DurationNs> {
        wasmtime::bail!("HTTP Cache API primitives not yet supported")
    }

    fn get_stale_if_error_ns(
        &mut self,
        _rep: Resource<http_cache::SuggestedWriteOptions>,
    ) -> wasmtime::Result<http_cache::DurationNs> {
        wasmtime::bail!("HTTP Cache API primitives not yet supported")
    }

    fn get_surrogate_keys(
        &mut self,
        _rep: Resource<http_cache::SuggestedWriteOptions>,
        _max_len: u64,
    ) -> Result<String, TrappableError> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }

    fn get_length(
        &mut self,
        _rep: Resource<http_cache::SuggestedWriteOptions>,
    ) -> wasmtime::Result<Option<http_cache::ObjectLength>> {
        wasmtime::bail!("HTTP Cache API primitives not yet supported")
    }

    fn get_sensitive_data(
        &mut self,
        _rep: Resource<http_cache::SuggestedWriteOptions>,
    ) -> wasmtime::Result<bool> {
        wasmtime::bail!("HTTP Cache API primitives not yet supported")
    }

    fn drop(&mut self, _rep: Resource<http_cache::SuggestedWriteOptions>) -> wasmtime::Result<()> {
        Ok(())
    }
}

impl http_cache::HostExtraWriteOptions for ComponentCtx {
    fn drop(&mut self, _h: Resource<http_cache::ExtraWriteOptions>) -> wasmtime::Result<()> {
        Ok(())
    }
}

impl http_cache::HostExtraLookupOptions for ComponentCtx {
    fn drop(&mut self, _h: Resource<http_cache::ExtraLookupOptions>) -> wasmtime::Result<()> {
        Ok(())
    }
}

impl http_cache::HostEntry for ComponentCtx {
    fn transaction_lookup(
        &mut self,
        _req_handle: Resource<http_cache::Request>,
        _options: http_cache::LookupOptions,
    ) -> Result<Resource<http_cache::Entry>, TrappableError> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }

    fn transaction_insert(
        &mut self,
        _handle: Resource<http_cache::Entry>,
        _resp_handle: Resource<http_cache::Response>,
        _options: http_cache::WriteOptions,
    ) -> Result<Resource<http_cache::Body>, TrappableError> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }

    fn transaction_insert_and_stream_back(
        &mut self,
        _handle: Resource<http_cache::Entry>,
        _resp_handle: Resource<http_cache::Response>,
        _options: http_cache::WriteOptions,
    ) -> Result<(Resource<http_cache::Body>, Resource<http_cache::Entry>), TrappableError> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }

    fn transaction_update(
        &mut self,
        _handle: Resource<http_cache::Entry>,
        _resp_handle: Resource<http_cache::Response>,
        _options: http_cache::WriteOptions,
    ) -> Result<(), TrappableError> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }

    fn transaction_update_and_return_fresh(
        &mut self,
        _handle: Resource<http_cache::Entry>,
        _resp_handle: Resource<http_cache::Response>,
        _options: http_cache::WriteOptions,
    ) -> Result<Resource<http_cache::Entry>, TrappableError> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }

    fn transaction_record_not_cacheable(
        &mut self,
        _handle: Resource<http_cache::Entry>,
        _options: http_cache::WriteOptions,
    ) -> Result<(), TrappableError> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }

    fn get_suggested_backend_request(
        &mut self,
        _handle: Resource<http_cache::Entry>,
    ) -> Result<Resource<http_cache::Request>, TrappableError> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }

    fn get_suggested_write_options(
        &mut self,
        _handle: Resource<http_cache::Entry>,
        _response: Resource<http_cache::Response>,
    ) -> Result<Resource<http_cache::SuggestedWriteOptions>, TrappableError> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }

    fn prepare_response_for_storage(
        &mut self,
        _handle: Resource<http_cache::Entry>,
        _response: Resource<http_cache::Response>,
    ) -> Result<(http_cache::StorageAction, Resource<http_cache::Response>), TrappableError> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }

    fn get_found_response(
        &mut self,
        _handle: Resource<http_cache::Entry>,
        _transform_for_client: u32,
    ) -> Result<Option<(Resource<http_cache::Response>, Resource<http_body::Body>)>, TrappableError>
    {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }

    fn get_state(
        &mut self,
        _handle: Resource<http_cache::Entry>,
    ) -> Result<http_cache::LookupState, TrappableError> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }

    fn get_length(
        &mut self,
        _handle: Resource<http_cache::Entry>,
    ) -> Result<Option<http_cache::ObjectLength>, TrappableError> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }

    fn get_max_age_ns(
        &mut self,
        _handle: Resource<http_cache::Entry>,
    ) -> Result<Option<http_cache::DurationNs>, TrappableError> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }

    fn get_stale_while_revalidate_ns(
        &mut self,
        _handle: Resource<http_cache::Entry>,
    ) -> Result<Option<http_cache::DurationNs>, TrappableError> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }

    fn get_stale_if_error_ns(
        &mut self,
        _rep: Resource<http_cache::Entry>,
    ) -> Result<Option<http_cache::DurationNs>, TrappableError> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }

    fn get_age_ns(
        &mut self,
        _handle: Resource<http_cache::Entry>,
    ) -> Result<Option<http_cache::DurationNs>, TrappableError> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }

    fn get_hits(
        &mut self,
        _handle: Resource<http_cache::Entry>,
    ) -> Result<Option<http_cache::CacheHitCount>, TrappableError> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }

    fn get_sensitive_data(
        &mut self,
        _handle: Resource<http_cache::Entry>,
    ) -> Result<Option<bool>, TrappableError> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }

    fn get_surrogate_keys(
        &mut self,
        _handle: Resource<http_cache::Entry>,
        _max_len: u64,
    ) -> Result<Option<String>, TrappableError> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }

    fn get_vary_rule(
        &mut self,
        _handle: Resource<http_cache::Entry>,
        _max_len: u64,
    ) -> Result<Option<String>, TrappableError> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }

    fn transaction_abandon(
        &mut self,
        _handle: Resource<http_cache::Entry>,
    ) -> Result<(), TrappableError> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }

    fn transaction_choose_stale(
        &mut self,
        _handle: Resource<http_cache::Entry>,
    ) -> Result<(), TrappableError> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }

    fn drop(&mut self, _handle: Resource<http_cache::Entry>) -> wasmtime::Result<()> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }

    fn step(
        &mut self,
        _entry: Resource<http_cache::Entry>,
    ) -> wasmtime::Result<Option<Resource<http_cache::Pollable>>> {
        Err(Error::Unsupported {
            msg: "HTTP Cache API primitives not yet supported",
        }
        .into())
    }
}
