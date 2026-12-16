use std::{collections::HashSet, path::PathBuf};
use {
    http::{Request, StatusCode},
    viceroy_lib::{ExecuteCtx, ProfilingConfig, body::Body, default_wasm_features},
};

/// A catch-all error, so we can easily use `?` in test cases.
pub type Error = Box<dyn std::error::Error + Send + Sync>;

/// Handy alias for the return type of async Tokio tests
pub type TestResult = Result<(), Error>;

async fn fatal_error_traps_impl(adapt_core_wasm: bool) -> TestResult {
    let mut module_path = PathBuf::from(test_fixtures_artifacts::FIXTURE_DIR);
    module_path.push("rust");
    module_path.push("wasm32-wasip1");
    module_path.push("debug");
    module_path.push("response.wasm");
    let ctx = ExecuteCtx::new(
        module_path,
        ProfilingConfig::None,
        HashSet::new(),
        viceroy_lib::config::UnknownImportBehavior::LinkError,
        adapt_core_wasm,
        default_wasm_features(),
    )?;
    let req = Request::get("http://127.0.0.1:7676/").body(Body::empty())?;
    let local = "127.0.0.1:80".parse().unwrap();
    let remote = "127.0.0.1:0".parse().unwrap();
    let resp = ctx
        .handle_request_with_runtime_error(req, local, remote)
        .await?;

    // The Guest was terminated and so should return a 500.
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

    // Examine the cause in the body and assert that it is the expected
    // Trap error supplied by the Guest.

    let body = resp.into_body().read_into_string().await?;
    let needle = "Fatal error: [A fatal error occurred in the test-only implementation of header_values_get]";
    assert!(
        body.contains(needle),
        "body missing expected string: {body}"
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn fatal_error_traps() -> TestResult {
    fatal_error_traps_impl(false).await
}

#[tokio::test(flavor = "multi_thread")]
async fn fatal_error_traps_component() -> TestResult {
    fatal_error_traps_impl(true).await
}
