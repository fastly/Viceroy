use {
    crate::{
        component::bindings::fastly::compute::{http_body, http_req, http_resp, types},
        downstream::DownstreamMetadata,
        handoff::HandoffRequestInfo,
        linking::ComponentCtx,
    },
    wasmtime::component::{Resource, ResourceTableError},
};

/// The request resource of a [`ComputeStore`] (`ComputeStore::Request`), for the hostcalls written
/// over it.
pub trait HostRequest: Sized + 'static {
    fn downstream_metadata(
        ctx: &ComponentCtx,
        h: Resource<Self>,
    ) -> Result<&DownstreamMetadata, types::Error>;

    /// Like [`HostRequest::downstream_metadata`], but `None` for any failure, including a bad
    /// handle.
    fn try_downstream_metadata(
        ctx: &ComponentCtx,
        h: Resource<Self>,
    ) -> Option<&DownstreamMetadata>;

    fn check_fastly_key(ctx: &ComponentCtx, h: Resource<Self>) -> Result<bool, types::Error>;

    fn get_uri(ctx: &ComponentCtx, h: Resource<Self>) -> Result<String, types::Error>;

    fn set_uri(ctx: &mut ComponentCtx, h: Resource<Self>, uri: String) -> Result<(), types::Error>;

    fn version(ctx: &ComponentCtx, h: Resource<Self>) -> Result<http::Version, types::Error>;

    fn set_version(
        ctx: &mut ComponentCtx,
        h: Resource<Self>,
        version: http::Version,
    ) -> Result<(), types::Error>;

    /// The request's extensions, where Viceroy keeps its own data about the request.
    fn extensions_mut(
        ctx: &mut ComponentCtx,
        h: Resource<Self>,
    ) -> Result<&mut http::Extensions, types::Error>;

    /// The request's details for a handoff, or `None` if `h` isn't a request.
    fn handoff_info(ctx: &ComponentCtx, h: Resource<Self>) -> Option<HandoffRequestInfo>;

    fn headers(ctx: &ComponentCtx, h: Resource<Self>) -> Result<http::HeaderMap, types::Error>;
}

impl HostRequest for http_req::Request {
    fn downstream_metadata(
        ctx: &ComponentCtx,
        h: Resource<Self>,
    ) -> Result<&DownstreamMetadata, types::Error> {
        Ok(ctx
            .sandbox
            .downstream_metadata(h.into())?
            .ok_or(crate::error::Error::MissingDownstreamMetadata)?)
    }

    fn try_downstream_metadata(
        ctx: &ComponentCtx,
        h: Resource<Self>,
    ) -> Option<&DownstreamMetadata> {
        ctx.sandbox.downstream_metadata(h.into()).ok()?
    }

    fn check_fastly_key(ctx: &ComponentCtx, h: Resource<Self>) -> Result<bool, types::Error> {
        ctx.sandbox.check_fastly_key(h.into()).map_err(Into::into)
    }

    fn get_uri(ctx: &ComponentCtx, h: Resource<Self>) -> Result<String, types::Error> {
        let req = ctx.sandbox.request_parts(h.into())?;
        Ok(req.uri.to_string())
    }

    fn set_uri(ctx: &mut ComponentCtx, h: Resource<Self>, uri: String) -> Result<(), types::Error> {
        let req = ctx.sandbox.request_parts_mut(h.into())?;
        req.uri = http::Uri::try_from(uri.as_bytes())?;
        Ok(())
    }

    fn version(ctx: &ComponentCtx, h: Resource<Self>) -> Result<http::Version, types::Error> {
        let req = ctx.sandbox.request_parts(h.into())?;
        Ok(req.version)
    }

    fn set_version(
        ctx: &mut ComponentCtx,
        h: Resource<Self>,
        version: http::Version,
    ) -> Result<(), types::Error> {
        let req = ctx.sandbox.request_parts_mut(h.into())?;
        req.version = version;
        Ok(())
    }

    fn extensions_mut(
        ctx: &mut ComponentCtx,
        h: Resource<Self>,
    ) -> Result<&mut http::Extensions, types::Error> {
        Ok(&mut ctx.sandbox.request_parts_mut(h.into())?.extensions)
    }

    fn handoff_info(ctx: &ComponentCtx, h: Resource<Self>) -> Option<HandoffRequestInfo> {
        // This function can legitimately be called with an invalid request handle;
        // this may happen when the guest uses a legacy API for pushpin redirection.
        // The legacy behavior is equivalent to simply using None.
        ctx.sandbox
            .request_parts(h.into())
            .ok()
            .map(HandoffRequestInfo::from_parts)
    }

    fn headers(ctx: &ComponentCtx, h: Resource<Self>) -> Result<http::HeaderMap, types::Error> {
        let parts = ctx.sandbox.request_parts(h.into())?;
        Ok(parts.headers.clone())
    }
}

/// The response resource of a [`ComputeStore`] (`ComputeStore::Response`), for the hostcalls
/// written over it.
pub trait HostResponse: Sized + 'static {
    fn version(ctx: &ComponentCtx, h: Resource<Self>) -> Result<http::Version, types::Error>;

    fn set_version(
        ctx: &mut ComponentCtx,
        h: Resource<Self>,
        version: http::Version,
    ) -> Result<(), types::Error>;

    /// The response's extensions, where Viceroy keeps its own data about the response.
    fn extensions(ctx: &ComponentCtx, h: Resource<Self>)
    -> Result<&http::Extensions, types::Error>;

    /// Like [`HostResponse::extensions`], mutably.
    fn extensions_mut(
        ctx: &mut ComponentCtx,
        h: Resource<Self>,
    ) -> Result<&mut http::Extensions, types::Error>;

    /// Returns the reason phrase stored on the response (set by the guest or received from a
    /// backend), and empty if there is none.
    fn reason_phrase(ctx: &ComponentCtx, h: Resource<Self>) -> Result<Vec<u8>, types::Error>;
}

impl HostResponse for http_resp::Response {
    fn version(ctx: &ComponentCtx, h: Resource<Self>) -> Result<http::Version, types::Error> {
        let resp = ctx.sandbox.response_parts(h.into())?;
        Ok(resp.version)
    }

    fn set_version(
        ctx: &mut ComponentCtx,
        h: Resource<Self>,
        version: http::Version,
    ) -> Result<(), types::Error> {
        let resp = ctx.sandbox.response_parts_mut(h.into())?;
        resp.version = version;
        Ok(())
    }

    fn extensions(
        ctx: &ComponentCtx,
        h: Resource<Self>,
    ) -> Result<&http::Extensions, types::Error> {
        Ok(&ctx.sandbox.response_parts(h.into())?.extensions)
    }

    fn extensions_mut(
        ctx: &mut ComponentCtx,
        h: Resource<Self>,
    ) -> Result<&mut http::Extensions, types::Error> {
        Ok(&mut ctx.sandbox.response_parts_mut(h.into())?.extensions)
    }

    fn reason_phrase(ctx: &ComponentCtx, h: Resource<Self>) -> Result<Vec<u8>, types::Error> {
        let resp = ctx.sandbox.response_parts(h.into())?;
        Ok(crate::http::get_reason_phrase(resp).to_vec())
    }
}

/// The store a `fastly:compute` hostcall runs against, so that each hostcall can be written once,
/// over this trait, and an ABI's trait impl only converts arguments and calls it.
///
/// A hostcall touches the store only inside [`ComputeStore::with_ctx`], and does any waiting
/// outside it. For the P2 store, `&mut ComponentCtx`, `with_ctx` is a direct call.
pub trait ComputeStore {
    /// A body the host gives the guest.
    type Body;
    /// A body the guest passes in. Dropping it gives it up.
    type GuestBody;
    type Request: HostRequest;
    type Response: HostResponse;

    fn with_ctx<R>(&mut self, f: impl FnOnce(&mut ComponentCtx) -> R) -> R;

    fn body_from_bytes(&mut self, bytes: Vec<u8>) -> wasmtime::Result<Self::Body>;

    fn validate_inspect_inputs(
        &mut self,
        req: Resource<Self::Request>,
        body: &Self::GuestBody,
    ) -> Result<(), types::Error>;

    /// Gives up the request `req`, which the guest handed over but the hostcall won't send.
    ///
    /// A P2 request stays in the sandbox until the instance ends.
    fn discard_request(&mut self, req: Resource<Self::Request>);

    /// Whether the guest still has the body it was last given of the cached object `found`.
    fn cache_body_in_use(&mut self, found: &crate::cache::Found) -> bool;

    /// Gives the guest `body`, of the cached object `found`, and remembers it for
    /// [`ComputeStore::cache_body_in_use`].
    fn give_cache_body(
        &mut self,
        found: &mut crate::cache::Found,
        body: crate::body::Body,
    ) -> Result<Self::Body, types::Error>;

    #[inline]
    fn get_resource<T: Clone + Send + 'static>(
        &mut self,
        res: &Resource<T>,
    ) -> Result<T, ResourceTableError> {
        self.with_ctx(|ctx| ctx.wasi_table.get(res).cloned())
    }
}

/// A [`ComputeStore`] that hostcalls can wait on.
pub trait AsyncComputeStore: ComputeStore {
    /// Reads all of `body`.
    fn read_body(
        &mut self,
        body: Self::GuestBody,
    ) -> impl std::future::Future<Output = Result<Vec<u8>, crate::error::Error>> + Send;
}

impl AsyncComputeStore for ComponentCtx {
    fn read_body(
        &mut self,
        body: Self::GuestBody,
    ) -> impl std::future::Future<Output = Result<Vec<u8>, crate::error::Error>> + Send {
        let taken = self.sandbox.take_body(body.into());
        async move { taken?.read_into_vec().await }
    }
}

impl ComputeStore for ComponentCtx {
    type Body = Resource<http_body::Body>;
    type GuestBody = Resource<http_body::Body>;
    type Request = http_req::Request;
    type Response = http_resp::Response;

    #[inline]
    fn with_ctx<R>(&mut self, f: impl FnOnce(&mut ComponentCtx) -> R) -> R {
        f(self)
    }

    #[inline]
    fn body_from_bytes(&mut self, bytes: Vec<u8>) -> wasmtime::Result<Self::Body> {
        Ok(self.sandbox.insert_body(bytes.into()).into())
    }

    fn validate_inspect_inputs(
        &mut self,
        req: Resource<Self::Request>,
        body: &Self::GuestBody,
    ) -> Result<(), types::Error> {
        let _ = self.sandbox.request_parts(req.into())?;
        let _ = self.sandbox.body(Resource::new_borrow(body.rep()).into())?;
        Ok(())
    }

    fn discard_request(&mut self, _req: Resource<Self::Request>) {}

    fn cache_body_in_use(&mut self, found: &crate::cache::Found) -> bool {
        found
            .last_body_handle
            .is_some_and(|h| self.sandbox.body(h).is_ok())
    }

    fn give_cache_body(
        &mut self,
        found: &mut crate::cache::Found,
        body: crate::body::Body,
    ) -> Result<Self::Body, types::Error> {
        let handle = self.sandbox.insert_body(body);
        // Finalize by committing the handle as "the last read".
        found.last_body_handle = Some(handle);
        Ok(handle.into())
    }
}
