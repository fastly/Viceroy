//! The `fastly:compute/purge` hostcalls, written once over [`AsyncComputeStore`].

use crate::component::trappable::TrappableError;
use {
    crate::component::{bindings::fastly::compute::purge, bridge::AsyncComputeStore},
    crate::error::Error,
};

pub struct ExtraPurgeOptions;

pub(crate) async fn purge_surrogate_key(
    s: &mut impl AsyncComputeStore,
    surrogate_key: String,
    options: purge::PurgeOptions,
) -> Result<(), TrappableError> {
    let soft_purge = options.soft_purge;
    let surrogate_key = surrogate_key.parse()?;
    // The cache is shared, so the purge runs without holding the store.
    let cache = s.with_ctx(|ctx| ctx.sandbox.cache().clone());
    let purged = cache.purge(surrogate_key, soft_purge);
    tracing::debug!("{purged} variants purged");
    Ok(())
}

pub(crate) async fn purge_surrogate_key_verbose(
    _s: &mut impl AsyncComputeStore,
    _surrogate_key: String,
    _options: purge::PurgeOptions,
    _max_len: u64,
) -> Result<String, TrappableError> {
    Err(Error::Unsupported {
        msg: "purge.purge-surrogate-key-verbose is not supported in Viceroy",
    }
    .into())
}
