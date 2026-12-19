## Unreleased

- Allow shared CLI options before explicit `serve` and `run` subcommands. ([#358](https://github.com/fastly/Viceroy/issues/358))

- Support loading wasm from bytes and improve import trap behavior ([#797](https://github.com/fastly/Viceroy/pull/797))

- Update to Wasmtime 48.

- Enable the same Wasm proposals as production, including disabling those
  enabled by default in upstream wasmtime.

- Component hostcalls trap instead of panicking on unexpected host errors, such as a full
  resource table or a handle the host can't find.

- Extract shared component layer for eventual code-sharing between
  p2 and p3 ABI surfaces.
  ([#789](https://github.com/fastly/Viceroy/pull/789))

- Add no-op stubs for the `fastly_http_resp::transport_cwnd_hint_set` and
  `fastly_http_resp::transport_cc_algo_hint_set` hostcalls.

- Add a `--gdbstub [ADDR:]PORT` flag for debugging guests at the Wasm level with LLDB, like
  `wasmtime run -g`: each guest execution (each request, for `serve`) starts paused until a
  Wasm-enabled LLDB connects with `process connect --plugin wasm connect://127.0.0.1:PORT`, and can
  then be stepped through with breakpoints and source-level variables. Viceroy builds Wasmtime's
  gdbstub debugger component from a vendored copy in `wasm_abi/gdbstub`.

## 0.23.0 (2026-12-01)

- Support `fastly_http_resp::reason_phrase_get` for reading backend HTTP/1 reason phrases.

- Update hyper to 1.12.0. ([#770](https://github.com/fastly/Viceroy/pull/770))
- Write guest profiles of core Wasm modules with offsets into the Wasm binary instead of offsets
  into the compiled native code, so tools can symbolize them from the module's DWARF without
  reproducing Viceroy's compilation.

- Add a `--compilation-cache-dir` flag that configures wasmtime's `wasmtime::Cache` for the engine.
  This allows reusing native code for guests across multiple runs of Viceroy.

- Add a `--disable-symbolization` flag that skips symbolizing guest backtraces, like
  `WASMTIME_BACKTRACE_DETAILS=0`, and let `WASMTIME_BACKTRACE_DETAILS` control symbolization when
  it is set. Both make guests that start many threads or tasks much faster.

- Fix the Core Cache when the writer of an insert abandons the body, or drops it without
  `finish()`. Lookups no longer find that entry, and the next transaction lookup must insert or
  update. Before this fix, lookups found a usable entry whose body could not be read.

- Fix two panics in cached bodies that do not complete. A reader panicked when the body failed
  after the reader got some data. The body collector panicked when it got more data after the
  body was longer than its declared length.

- Support custom page size in `viceroy adapt`. ([#714](https://github.com/fastly/Viceroy/pull/714))

## 0.22.0 (2026-10-27)

- Provide `fastly_compute_runtime::has_{domain_inspector,image_optimizer,origin_inspector}`
  hostcall stubs, which report every product as disabled.
  ([#753](https://github.com/fastly/Viceroy/pull/753))

- Remove lint config from rust source, tighten CI.
  ([#750](https://github.com/fastly/Viceroy/pull/750))

- Fix `async_io` test.
  See [#286](https://github.com/fastly/Viceroy/issues/286).
  ([#739](https://github.com/fastly/Viceroy/pull/739))

- Report NotFound for delete_wait of missing key.
  See [#722](https://github.com/fastly/Viceroy/issues/722).
  ([#736](https://github.com/fastly/Viceroy/pull/736))

- Restore clippy linting in CI. ([#737](https://github.com/fastly/Viceroy/pull/737))

- Build the WASI p1-to-p2 component adapter automatically, instead of checking in non-reproducible
  binaries that risk going stale. Now we compile them using a build script and release packaging
  ensures they're present for `cargo package`. Building `viceroy-lib` from crates.io still needs
  no wasm toolchain, since the binaries are built at publish time and included in the package.
  See [#536](https://github.com/fastly/Viceroy/issues/536).

- Update to Wasmtime 46. ([#642](https://github.com/fastly/Viceroy/pull/642))
- Implement the synchronous kv-store WIT API. ([#702](https://github.com/fastly/Viceroy/pull/702))

- Return an empty result from `geo.lookup` on the component ABI for an address without geolocation
  data, instead of erroring. This matches the witx ABI and the Compute platform.
  See [#721](https://github.com/fastly/Viceroy/issues/721) and
  [#734](https://github.com/fastly/Viceroy/pull/734).

- Build adapater automatically instead of requiring it be kept checked-in.
  See [#720](https://github.com/fastly/Viceroy/pull/720)

## 0.21.1 (2026-09-15)

- Support generating native debug info for the guest, via the new `-g`/`--debug-info` flag and
  `ExecuteCtxBuilder::with_debug_info`, so that guests can be inspected with `lldb` or `gdb`. This
  remains off by default: it costs compile time and only helps when the guest itself was built with
  debug info. See [#52](https://github.com/fastly/Viceroy/issues/52).
  ([#708](https://github.com/fastly/Viceroy/pull/708))

- Map a body read that ends early to `error.http-incomplete` on the component ABI, which previously
  answered `error.generic-error` even though the witx ABI mapped it. A truncated body does not
  satisfy `hyper::Error::is_incomplete_message`, so the cause needs a downcast, and the component
  mapping had no equivalent of the one in `src/error.rs`. See [#289](https://github.com/fastly/Viceroy/issues/289).

- Avoid using bindings::sync functions in WASI implementations. ([#700](https://github.com/fastly/Viceroy/pull/700))
- Implement cache_override_v3_set in the component adapter. ([#703](https://github.com/fastly/Viceroy/pull/703))
- Update to the latest WITs. ([#701](https://github.com/fastly/Viceroy/pull/701))
- Update test-fixtures to fastly 0.13.1. ([#707](https://github.com/fastly/Viceroy/pull/707))
- Internal unification of native/guest profiling config. (#[597](https://github.com/fastly/Viceroy/pull/597))
- Remove the warning about Wasm Component support. ([#709](https://github.com/fastly/Viceroy/pull/709))

## 0.21.0 (2026-08-25)

- Enable support for the wide-arithmetic feature. ([#679](https://github.com/fastly/Viceroy/pull/679))

- Implement `backend.get-host` on the component ABI, which previously always returned
  `error.unsupported` even though the witx ABI implemented it, and report the required buffer
  length from the component `get-host`/`get-override-host` accessors. ([#677](https://github.com/fastly/Viceroy/pull/677))

- Report Fanout as `unsupported` to the guest when it is not enabled, instead of failing after
  the guest has returned.

  Previously, calling `redirect_to_grip_proxy` (or `_v2`) without
  `--local-pushpin-proxy-port` succeeded from the guest's point of view, and Viceroy then
  generated a plain-text 500 that the guest had no part in producing. The hostcall now returns
  `FastlyStatus::Unsupported` before the handoff is signaled, matching the behavior of a
  deployed service that does not have Fanout enabled, so that SDK-level error handling can run.
  ([#678](https://github.com/fastly/Viceroy/pull/678))

- Add `--enable-local-websocket-passthrough=<true|false>` (default `true`), to simulate a
  service that does not have the WebSockets feature enabled.

  When set to `false`, `redirect_to_websocket_proxy` (and `_v2`) reports
  `FastlyStatus::Unsupported` to the guest rather than proxying the request, which makes the
  "WebSockets not enabled" path testable locally for the first time.
  ([#678](https://github.com/fastly/Viceroy/pull/678))

- Future-proofed cache override hostcall ([#659](https://github.com/fastly/Viceroy/pull/659))

## 0.20.1 (2026-07-16)

- Fix wiggle abi implementation for bot detection mocking. ([#664](https://github.com/fastly/Viceroy/pull/664))

## 0.20.0 (2026-07-09)

- Always use an `unsafe` block to `unsafe_main_ptr`. ([#643](https://github.com/fastly/Viceroy/pull/643))
- Add support for healthchecking dynamic backends ([#635](https://github.com/fastly/Viceroy/pull/635))

## 0.19.0 (2026-06-16)

- Fix adapter codegen to avoid memory shift overflow, and support SIMD instructions. ([#629](https://github.com/fastly/Viceroy/pull/629))
- Add support for sending `PendingRequestHandle` downstream ([#631](https://github.com/fastly/Viceroy/pull/631))
- Update to the latest WITs and adapter. ([#637](https://github.com/fastly/Viceroy/pull/637))
- Fix to correctly apply TLS when using `wss:` URL schema with WebSockets passthrough ([#636](https://github.com/fastly/Viceroy/pull/636))
- Add support for `first_byte_timeout` and `between_bytes_timeout` on backends ([#622](https://github.com/fastly/Viceroy/pull/622))
- Add cargo-binstall metadata so `cargo binstall viceroy` can fetch a prebuilt binary ([#625](https://github.com/fastly/Viceroy/pull/625))
- Snapshot cache `Found` length at lookup time so `poll_known_length` matches production Compute behavior ([#630](https://github.com/fastly/Viceroy/pull/630))
- Add `release-lto-stripped` cargo profile, reducing the size of release binaries ([#632](https://github.com/fastly/Viceroy/pull/632))

## 0.18.0 (2026-05-21)

- Fix noshift adapter selection for wit-bindgen library components. ([#618](https://github.com/fastly/Viceroy/pull/618))
- Rename 'session' to 'sandbox' since that is the preferred term in public documentation. ([#617](https://github.com/fastly/Viceroy/pull/617))
- Add support for "WebSockets passthrough" ([#621](https://github.com/fastly/Viceroy/pull/621))
- Provide extra context in error messages for backend connection failures ([#613](https://github.com/fastly/Viceroy/pull/613))
- Update to wit-component 0.250.0, picking up a bug fix. ([#623](https://github.com/fastly/Viceroy/pull/623))

## 0.17.0 (2026-04-27)

- Add stub implementations for resvpnproxy hostcalls. ([#596](https://github.com/fastly/Viceroy/pull/596))
- Add `fake_valid_fastly_keys` config parameter to allow testing `fastly_key_is_valid` hostcall with fake valid keys. ([#599](https://github.com/fastly/Viceroy/pull/599))
- Add `health` config parameter for backends to mock backend health status in testing. ([#605](https://github.com/fastly/Viceroy/pulls/606))
- Use `cargo clippy` to lint code in CI. ([#603](https://github.com/fastly/Viceroy/pull/603))
- Rename `Error::InvalidAlpnRepsonse` to correct a typo ([#612](https://github.com/fastly/Viceroy/pull/612))
- Upgrade to Rust 1.95 ([#604](https://github.com/fastly/Viceroy/pull/604))
- Add options for experimenting with wasm gc and exceptions. ([#601](https://github.com/fastly/Viceroy/pull/601))
- Improve TLS certificate loading, handling and validation ([#478](https://github.com/fastly/Viceroy/pull/478))

## 0.16.5 (2026-03-23)

- Remove most adapter-only interfaces from the Viceroy component adapter. ([#583](https://github.com/fastly/Viceroy/pull/583))
- Add support for "library" components which don't export `http_incoming`. ([#529](https://github.com/fastly/Viceroy/pull/529))
- Add non-shift adapter when user module is using wit-bindgen. ([#582](https://github.com/fastly/Viceroy/pull/582))
- Update to Wasmtime 39 ([#584](https://github.com/fastly/Viceroy/pull/584))
- Remove unused WIT files from the source tree. ([#580](https://github.com/fastly/Viceroy/pull/580))
- Refactor the CLI, with each subcommand in its own file. ([#581](https://github.com/fastly/Viceroy/pull/581))
- Make "viceroy adapt" add "produced-by" metadata to its output. ([#586](https://github.com/fastly/Viceroy/pull/586))
- Update to Rust 2024 Edition. ([#588](https://github.com/fastly/Viceroy/pull/588))
- Add stub implementations for bot detection hostcalls. ([#592](https://github.com/fastly/Viceroy/pull/592))
- Add no-op implementations for stale-if-error hostcalls ([#591](https://github.com/fastly/Viceroy/pull/591))
- Guest profiling support added for components. ([#593](https://github.com/fastly/Viceroy/pull/593))
- Add `manifest_version` validation to fastly.toml parsing. ([#590](https://github.com/fastly/Viceroy/pull/590))

## 0.16.4 (2026-01-26)

- Update to the latest WITs (0.1.0—no more "prerelease") and adapter. ([#574](https://github.com/fastly/Viceroy/pull/574))

## 0.16.3 (2026-01-20)

- Implement `fastly_compute_runtime::get_heap_mib` hostcall ([#572](https://github.com/fastly/Viceroy/pull/572))
- Update to latest `moka` release to fix use-after-free bug ([#569](https://github.com/fastly/Viceroy/pull/569))
- Fix manual framing headers logic to avoid falling back to automatic framing headers ([#571](https://github.com/fastly/Viceroy/pull/571))

## 0.16.2 (2025-12-10)

- Update to the latest WITs and adapter. ([#564](https://github.com/fastly/Viceroy/pull/564))

  This applies version "0.0.0-prerelease.0" to wasm_abi/wit/deps/fastly/compute.wit.
  As a prerelease, this version is not guaranteed to be supported long-term, however
  from this point forward, changes will be described by version number bumps.

- fix: use original static backend host ([#549](https://github.com/fastly/Viceroy/pull/549))
- Return InvalidArgument for bad arguments to register_dynamic_backend ([#563](https://github.com/fastly/Viceroy/pull/563))

## 0.16.1 (2025-11-25)

- Fix off-by-one error in reusable sandboxes limit ([#561](https://github.com/fastly/Viceroy/pull/561))
- Add stubs for new dynamic backend config options ([#560](https://github.com/fastly/Viceroy/pull/560))
- Fix yaml syntax in rust.yml ([#559](https://github.com/fastly/Viceroy/pull/559))
- Add a CI script to test different Rust versions ([#556](https://github.com/fastly/Viceroy/pull/556))
- Return `InvalidArgument` for non-103 1xx status codes ([#557](https://github.com/fastly/Viceroy/pull/557))
- Fix test for 103 Early Hints ([#558](https://github.com/fastly/Viceroy/pull/558))

## 0.16.0 (2025-11-10)

- Add rudimentary support for 103 responses ([#550](https://github.com/fastly/Viceroy/pull/550))
- Add support for manual HTTP framing headers ([#551](https://github.com/fastly/Viceroy/pull/551))
- Core cache: Only return `FOUND` if the object is not expired ([#552](https://github.com/fastly/Viceroy/pull/552))

## 0.15.0 (2025-10-27)

- fix: don't throw error when exit code is 0 ([#537](https://github.com/fastly/Viceroy/pull/537))
- Update adapter with the memory shift fix ([#538](https://github.com/fastly/Viceroy/pull/538))
- Enable relaxed-simd-deterministic for Viceroy. ([#539](https://github.com/fastly/Viceroy/pull/539))
- Return 5XX for requests that land in a reused session that crashes ([#540](https://github.com/fastly/Viceroy/pull/540))
- Update to the latest WITs and adapter. ([#543](https://github.com/fastly/Viceroy/pull/543))
- Allow components to have multiple memories. ([#545](https://github.com/fastly/Viceroy/pull/545))

## 0.14.4 (2025-10-01)

- Enable loading Secret Store configuration through environment variables ([#527](https://github.com/fastly/Viceroy/pull/527))
- Remove deprecated `macos-13` runners from CI matrix ([#528](https://github.com/fastly/Viceroy/pull/528))
- Remove now-unneeded adapter profiles from the top-level Cargo.toml. ([#530](https://github.com/fastly/Viceroy/pull/530))
- Fix double borrows in `get_with_by_ref()` calls ([#532](https://github.com/fastly/Viceroy/pull/532))
- Fix warnings due to SDK deprecations ([#532](https://github.com/fastly/Viceroy/pull/532))
- Update references of `wasm32-wasi` to `wasm32-wasip1` in README ([#533](https://github.com/fastly/Viceroy/pull/533))

## 0.14.3 (2025-09-17)

- Upgrade to wasmtime v35 ([#513](https://github.com/fastly/Viceroy/pull/513))
- Fix implementation of `downstream_compliance_region` hostcall ([#519](https://github.com/fastly/Viceroy/pull/519))
- Fix warnings due to `mismatched_lifetime_syntaxes` lint in Rust 1.89 ([#522](https://github.com/fastly/Viceroy/pull/522))
- Enable tracing in WIT bindings ([#521](https://github.com/fastly/Viceroy/pull/521))
- Support overriding client IP with `inspect` hostcall ([#523](https://github.com/fastly/Viceroy/pull/523))
- Add stub for `downstream_client_tls_servername` hostcall ([#524](https://github.com/fastly/Viceroy/pull/524))

## 0.14.2 (2025-08-12)

- Upgrade to wasmtime v28

## 0.14.1 (2025-08-08)

- Fix Cargo.lock file to allow publication on crates.io

## 0.14.0 (2025-08-08)

- Fix for shielding support ([#503](https://github.com/fastly/Viceroy/pull/503))

  Shielding support in 0.13.0 was, alas, slightly broken: the `toml` settings were
  not passed through to the main library.

- Add support for integrating with a local Pushpin instance ([#497](https://github.com/fastly/Viceroy/pull/497))

  Viceroy can be invoked with `--local-pushpin-proxy-port=<port>` to cause
  requests that invoke the `fastly_http_req.redirect_to_grip_proxy` and `_v2`
  hostcalls to be proxied through a local Pushpin instance running on the
  specified port. This enables developers to locally test Fanout (real-time
  messaging) features like HTTP streaming or WebSockets-over-HTTP.

  Requests forwarded this way will be replayed:
  - Method, headers, path, and query of the forwarded request will be based on
    the request whose handle is passed to `redirect_to_grip_proxy_v2` (or from
    the downstream request if `redirect_to_grip_proxy` was called).
  - The request header `pushpin-route` will be added, its value set to the backend name.
  - Request body of the forwarded request will contain the full body of the
    downstream request.

  This mechanism expects Pushpin to be configured with `accept_pushpin_route`
  to be set to `true` and for its routes to be set up properly. This is
  configured automatically if Viceroy is called through the Fastly CLI's
  `fastly compute serve` command.

- Support the simple cache API ([#487](https://github.com/fastly/Viceroy/issues/487)) and core cache API

  The [simple cache API](https://docs.rs/fastly/latest/fastly/cache/simple/index.html) is fully supported in Viceroy.
  The [core cache API](https://docs.rs/fastly/latest/fastly/cache/core/index.html) is also supported, with the exception of the "replace" family of calls ([#495](https://github.com/fastly/Viceroy/issues/495)).

  Both of these use an in-memory store for cached data; restarting Viceroy flushes the cache.

  The HTTP cache layer (readthrough cache) is not supported at this time ([#496](https://github.com/fastly/Viceroy/issues/496)).

- Experimental support for reusable sessions

  The default behavior for Viceroy (and Fastly Compute) is to launch a new WASM instance
  for each inbound HTTP request.

  This default behavior remains unchanged. However, this release adds experimental
  hostcalls that allow a WASM instance to receive and respond to additional HTTP requests
  after the first.

  This is an experimental feature (not yet available through any SDK),
  and requires an opt-in (using the new hostcalls).
  Fastly may modify or remove this feature in the future- don't rely on it (yet)!

- Make `SecretStore` public ([#486](https://github.com/fastly/Viceroy/pull/486))

  Make the `SecretStore` type public, so it can be configured in integration tests that use `viceroy-lib`.

## 0.13.0 (2025-04-25)

- Add support for shielding primitives in Viceroy ([#455](https://github.com/fastly/Viceroy/pull/455))

  Shielding definitions can be creating inside `fastly.toml` using the
  `local-server.shielding_sites` key. These definitions are just a normal TOML
  dictionary mapping shield sites (e.g., "pdx-or-us", "bfi-wa-us", etc.) to
  either the string "Local" (meaning that Viceroy should pretend to be operating
  in that POP), or a dictionary mapping "unencrypted" and "encrypted" to target
  URLs (to mimic operating off the shield POP). For example:

  ```
  [local_server.shielding_sites]
  "pdx-or-us" = "Local"
  "bfi-wa-us".unencrypted = "http://localhost"
  "bfi-wa-us".encrypted = "https://localhost"
  ```

  This snippet defines two shield POPs: "pdx-or-us", which Viceroy should
  pretend to be running on, and "bfi-wa-us", which is remote. If the guest
  program asks for a backend to "bfi-wa-us", Viceroy will use `localhost`
  as the target server, using HTTPS for encrypted traffic and HTTP for
  unencrypted traffic.

## 0.12.4 (2025-04-07)

- Add support for `file` entries in KV Stores defined using "file"/"format" ([#463](https://github.com/fastly/Viceroy/pull/463))

## 0.12.3 (2025-03-28)

- Add `downstream_client_ddos_detected` hostcall stub ([#460](https://github.com/fastly/Viceroy/pull/460))
- Add support for metadata in local_server.kv_stores ([#459](https://github.com/fastly/Viceroy/pull/459))
- Add support for the Image Optimizer hostcalls ([#458](https://github.com/fastly/Viceroy/pull/458))
- Guest Profile sample period configuration support ([#456](https://github.com/fastly/Viceroy/pull/456))
- Fix cache key type in component interface ([#453](https://github.com/fastly/Viceroy/pull/453))
- Remove ubuntu-20.04 from CI ([#451](https://github.com/fastly/Viceroy/pull/451))
- Allow environment variable tests to pass based on validity, rather than their value ([#450](https://github.com/fastly/Viceroy/pull/450))
- Add `FASTLY_IS_STAGING` environment variable ([#449](https://github.com/fastly/Viceroy/pull/449))
- Update KV Store key naming restrictions ([#447](https://github.com/fastly/Viceroy/pull/447))
- Fixes to CI ([#448](https://github.com/fastly/Viceroy/pull/448))
- Update to 0.11.1 of the Fastly Rust SDK ([#445](https://github.com/fastly/Viceroy/pull/445))
- Update CI to remove tests for macOS 12 and add tests for macOS 15 ([#436](https://github.com/fastly/Viceroy/pull/436))

## 0.12.2 (2024-12-02)

- Add support for the `on_behalf_of` hostcalls ([#440](https://github.com/fastly/Viceroy/pull/440))
- Add new `lookup_wait_v2` to fix generation parsing bug ([#439](https://github.com/fastly/Viceroy/pull/439))
- Add `fastly_acl` hostcalls ([#438](https://github.com/fastly/Viceroy/pull/438))

## 0.12.1 (2024-10-04)

- Stub new HTTP cache hostcalls ([#433](https://github.com/fastly/Viceroy/pull/433))
- Add support for reading secrets from a JSON file ([#428](https://github.com/fastly/Viceroy/pull/428))
- Added hostcalls for the new builder api hostcalls ([#427](https://github.com/fastly/Viceroy/pull/427))

## 0.12.0 (2024-09-03)

- Add ReplaceHandle hostcall stubs for upcoming SDK release ([#424](https://github.com/fastly/Viceroy/pull/424))
- Add keepalive options for dynamic backends ([#423](https://github.com/fastly/Viceroy/pull/423))
- Fix bug in `inspect` implementation and add a test ([#422](https://github.com/fastly/Viceroy/pull/422))
- Add the missing adapter calls for new cache operations ([#419](https://github.com/fastly/Viceroy/pull/419))
- Implement component traits on ComponentCtx ([#421](https://github.com/fastly/Viceroy/pull/421))
- Split info spans when logging request IDs ([#420](https://github.com/fastly/Viceroy/pull/420))
- Rename the kv-store interface to object-store in compute.wit ([#415](https://github.com/fastly/Viceroy/pull/415))

## 0.11.0 (2024-08-20)

- Add support for JSON files in `local_server.kv_stores` ([#365](https://github.com/fastly/Viceroy/pull/365))
- Add `get_vcpu_ms` hostcall ([#412](https://github.com/fastly/Viceroy/pull/412))
- Add `inspect` hostcall ([#417](https://github.com/fastly/Viceroy/pull/417))
- Add `downstream_compliance_region` hostcall ([#403](https://github.com/fastly/Viceroy/pull/403))
- Emit the status code for responses, in addition to other stats ([#416](https://github.com/fastly/Viceroy/pull/416))
- Update `compute.wit` and the adapter for some api fixes ([#414](https://github.com/fastly/Viceroy/pull/414))
- Use `mozilla-actions/sccache-action` for caching builds ([#411](https://github.com/fastly/Viceroy/pull/411))

## 0.10.2 (2024-07-22)

- Add support for supplying client certificates in fastly.toml, through the use of the
  `client_cert_info` table, which must have one of a "certificate" or "certificate_file"
  key, as well as one of a "key" and "key_file" key. The "\_file" variants can be used to
  point to certificate/key files on disk, whereas the non-"\_file" variants should be
  multi-line string constants in the toml. In all cases, they should be in PEM format.
- Restore compatibility with older glibc versions in release artifacts

## 0.10.1 (2024-07-11)

- Revert a CI configuration change that inadvertently prevented builds being created for amd64 macOS endpoints ([#405](https://github.com/fastly/Viceroy/pull/405))

## 0.10.0 (2024-07-09)

- Add `get_addr_dest_{ip,port}` hostcalls ([#402](https://github.com/fastly/Viceroy/pull/402))
- Add `downstream_server_ip_addr` hostcall ([#401](https://github.com/fastly/Viceroy/pull/401))
- Support `wat` files when adapting core wasm ([#399](https://github.com/fastly/Viceroy/pull/399))
- Add support for environment variables in the adapter ([#400](https://github.com/fastly/Viceroy/pull/400))
- Run tests as components ([#396](https://github.com/fastly/Viceroy/pull/396))
- Remove some unused memory management code in the adapter ([#398](https://github.com/fastly/Viceroy/pull/398))
- Allow capturing logging endpoint messages ([#397](https://github.com/fastly/Viceroy/pull/397))
- Support cli args in the adapter ([#394](https://github.com/fastly/Viceroy/pull/394))
- Rework component testing support to make test updates easier ([#395](https://github.com/fastly/Viceroy/pull/395))
- Populate the guest cli args ([#393](https://github.com/fastly/Viceroy/pull/393))
- Update to wasmtime 22.0.0 ([#392](https://github.com/fastly/Viceroy/pull/392))
- Populate `nwritten_out` when errors occur in config-store::get or dictionary::get ([#389](https://github.com/fastly/Viceroy/pull/389))
- Switch to using the on-demand allocator, instead of the pooling allocator ([#391](https://github.com/fastly/Viceroy/pull/391))
- Explicitly test the dictionary host calls in the dictionary fixture ([#390](https://github.com/fastly/Viceroy/pull/390))
- Enable the config-store-lookup tests ([#387](https://github.com/fastly/Viceroy/pull/387))
- Run the `request` tests as a component ([#386](https://github.com/fastly/Viceroy/pull/386))
- Update Ubuntu and macOS runners to latest (and non-EOL) versions ([#388](https://github.com/fastly/Viceroy/pull/388))
- Fix trap handling when running components ([#382](https://github.com/fastly/Viceroy/pull/382))
- fix(wiggle_abi): write the result's length, not the guest buffer's ([#385](https://github.com/fastly/Viceroy/pull/385))
- Add adaptive buffer support for geo + device detection lookups ([#383](https://github.com/fastly/Viceroy/pull/383))
- Fix buffer-len handling in the component adapter ([#381](https://github.com/fastly/Viceroy/pull/381))
- Switch to reading dictionaries during the `fastly_dictionary_open` call ([#379](https://github.com/fastly/Viceroy/pull/379))
- Support adapting core wasm to components ([#374](https://github.com/fastly/Viceroy/pull/374))

## 0.9.7 (2024-05-24)

- Update to wasmtime-21.0.0 ([#369](https://github.com/fastly/Viceroy/pull/369))
- Initial WebAssembly component support ([#367](https://github.com/fastly/Viceroy/pull/367))
- Add stubs for new busy-handle hostcalls ([#373](https://github.com/fastly/Viceroy/pull/373))

## 0.9.6 (2024-04-08)

- Return a ValueAbsent for all the downstream-tls related functions instead of a NotAvailable ([#315](https://github.com/fastly/Viceroy/pull/315))

## 0.9.5 (2024-03-15)

- Bug fix: Honor CA certificates when they are supplied, either as part of a dynamic backend
  definition or as part of a backend defined in fastly.toml. (In the latter case, CA certificates
  can be added using the "ca_certificate" key.) ([#305](https://github.com/fastly/Viceroy/pull/305))

- Consistently use Error::NotAvailable instead of Unsupported ([#349](https://github.com/fastly/Viceroy/pull/349))

## 0.9.4 (2024-02-22)

- Added `delete_async` hostcall for KV stores ([#332](https://github.com/fastly/Viceroy/pull/332))
- Added `known_length` hostcall for body handles ([#344](https://github.com/fastly/Viceroy/pull/344))
- Added stubs for new functionality available in production Compute ([#333](https://github.com/fastly/Viceroy/pull/333), [#337](https://github.com/fastly/Viceroy/pull/337), [#344](https://github.com/fastly/Viceroy/pull/344))
- Fixed inconsistent behavior for not-found geolocation lookups compared to production Compute ([#341](https://github.com/fastly/Viceroy/pull/341))

## 0.9.3 (2023-11-09)

- Renamed Compute@Edge to Compute. ([#328](https://github.com/fastly/Viceroy/pull/328))
- Added asynchronous versions of the KV store `lookup` and `insert` operations. ([#329](https://github.com/fastly/Viceroy/pull/329))
- Added support for device detection. ([#330](https://github.com/fastly/Viceroy/pull/330))

## 0.9.2 (2023-10-23)

- Warn instead of fail when certificates can't be loaded ([#325](https://github.com/fastly/Viceroy/pull/325))

- Add support for trailers. Trailer modification calls should be considered experimental,
  as we finalize interfaces ([#327](https://github.com/fastly/Viceroy/pull/327))

## 0.9.1 (2023-10-09)

- Match the number of memories to the number of core instances ([#322](https://github.com/fastly/Viceroy/pull/322))

## 0.9.0 (2023-10-09)

- Add options to customize behavior of unknown Wasm imports ([#313](https://github.com/fastly/Viceroy/pull/313))
- Lower Hostcall error log level to DEBUG ([#314](https://github.com/fastly/Viceroy/pull/314))
- Add perfmap profiling strategy ([#316](https://github.com/fastly/Viceroy/pull/316))
- Update to wasmtime-13.0.0 ([#317](https://github.com/fastly/Viceroy/pull/317))
- Revamp profile handling CLI flags ([#318](https://github.com/fastly/Viceroy/pull/318))

## 0.8.1 (2023-09-18)

- Fix a bug in which static backends were marked as GRPC by default ([#311](https://github.com/fastly/Viceroy/pull/311))

## 0.8.0 (2023-09-15)

- Make `viceroy_lib::Error` non-exhaustive
- Support the gRPC flag for dynamic backends ([#308](https://github.com/fastly/Viceroy/pull/308))
- Update ABI definitions and stub out some hostcalls ([#307](https://github.com/fastly/Viceroy/pull/307))

## 0.7.0 (2023-08-14)

- Add --profile-guest support to serve mode. ([#301](https://github.com/fastly/Viceroy/pull/301))
- Use a ResourceLimiter for tracking allocations. ([#300](https://github.com/fastly/Viceroy/pull/300))
- Support the new mTLS features for dynamic backends, allowing two-way authentication for backend connections. ([#297](https://github.com/fastly/Viceroy/pull/297))

## 0.6.1 (2023-08-03)

- Support the new config store hostcalls. ([#296](https://github.com/fastly/Viceroy/pull/296))
- Bump to wasmtime-11.0.1 ([#295](https://github.com/fastly/Viceroy/pull/295))
- Unblock Secret::from_bytes test by upgrading the fastly crate dependency. ([#294](https://github.com/fastly/Viceroy/pull/294))
- Map Error::UnknownBackend to FastlyStatus::Inval ([#293](https://github.com/fastly/Viceroy/pull/293))
- When an upstream body is unexpectedly closed, return Httpincomplete ([#290](https://github.com/fastly/Viceroy/pull/290))
- Error::ValueAbsent should map to FastlyStatus::None, not Inval ([#291](https://github.com/fastly/Viceroy/pull/280))
- Switch default log level to "error", add -v to run ([#288](https://github.com/fastly/Viceroy/pull/288))
- Update rustls and various dependencies ([#278](https://github.com/fastly/Viceroy/pull/278))
- Change default port from 7878 to 7676, which is what the Fastly CLI defaults to ([#287](https://github.com/fastly/Viceroy/pull/287))

## 0.6.0 (2023-07-12)

- ⏱️ Add cross-platform ability to profile guest code in run mode ([#280](https://github.com/fastly/Viceroy/pull/280))
- pin to hyper 0.14.26 for the time being ([#285](https://github.com/fastly/Viceroy/pull/285))
- 😯 Add support for the new secret from_bytes extension. ([#283](https://github.com/fastly/Viceroy/pull/283))
- feat: Add a stub for downstream_client_h2_fingerprint ([#277](https://github.com/fastly/Viceroy/pull/277))
- Fill downstream_client_request_id in ([#282](https://github.com/fastly/Viceroy/pull/282))
- Bump to wasmtime-10.0.0 ([#279](https://github.com/fastly/Viceroy/pull/279))
- Add a stub for downstream_client_request_id ([#276](https://github.com/fastly/Viceroy/pull/276))
- Fix various warnings ([#271](https://github.com/fastly/Viceroy/pull/271))
- ⛽ -> ⏲️ Switch from fuel to epoch interruptions. ([#273](https://github.com/fastly/Viceroy/pull/273))
- Bump wasmtime dependencies to 9.0.1 ([#272](https://github.com/fastly/Viceroy/pull/272))
- ⏩ none should not be defined in cache_override_tag witx ([#269](https://github.com/fastly/Viceroy/pull/269))
- in single run mode, keep the response receiver alive during execution ([#270](https://github.com/fastly/Viceroy/pull/270))
- Return appropriate exit code in run-mode, rather than just 0 or 1 ([#224](https://github.com/fastly/Viceroy/pull/224))

## 0.5.1 (2023-05-17)

- Update crates and add http_keepalive_mode_set ([#266](https://github.com/fastly/Viceroy/pull/266))

## 0.5.0 (2023-05-11)

- 🚧 Add stubs for Cache API primitives ([#260](https://github.com/fastly/Viceroy/pull/260))
- Make is_healthy always return Unknown instead of an unsupporte…
- 🕷️ Rework integration tests to allow parallel test execution ([#257](https://github.com/fastly/Viceroy/pull/257))
- Add KVStore async lookup ([#253](https://github.com/fastly/Viceroy/pull/253))
- Update to Wasmtime 8 ([#251](https://github.com/fastly/Viceroy/pull/251))
- Add documentation explaining how to run rust unit tests w/ viceroy ([#242](https://github.com/fastly/Viceroy/pull/242))

## 0.4.5 (2023-04-13)

- Remove validation on config store and dictionary names ([#248](https://github.com/fastly/Viceroy/pull/248))

## 0.4.4 (2023-04-11)

- feat: Allow local KV Stores to be defined using `[local_server.kv_stores]` ([#245](https://github.com/fastly/Viceroy/pull/245))

## 0.4.3 (2023-04-04)

- Add the `fastly_backend` module to the wiggle abi ([#243](https://github.com/fastly/Viceroy/pull/243))

## 0.4.2 (2023-03-30)

- Allow config-stores to be defined using `[local_server.config_stores]` ([#240](https://github.com/fastly/Viceroy/pull/240))

## 0.4.1 (2023-03-23)

- Add `fastly_backend` interfaces for backend introspection ([#236](https://github.com/fastly/Viceroy/pull/236))

## 0.4.0 (2023-03-17)

- Add a run-mode that executes the input program once and then exits ([#211](https://github.com/fastly/Viceroy/pull/211))
- Update to Wasmtime 6.0.0 ([#226](https://github.com/fastly/Viceroy/pull/226))
- Make object and secret store config names consistent ([#206](https://github.com/fastly/Viceroy/pull/206))
- Remove dictionary count limit ([#227](https://github.com/fastly/Viceroy/pull/227))
- Split out run-mode and serve mode into subcommands ([#229](https://github.com/fastly/Viceroy/pull/229))

## 0.3.5 (2023-01-20)

- Add support for Secret Store ([#210](https://github.com/fastly/Viceroy/pull/210))

## 0.3.4 (2023-01-19)

- Update to Wasmtime 4.0.0
  ([#217](https://github.com/fastly/Viceroy/pull/217))
- Set fixed release build images to improve compatibility of precompiled release artifacts
  ([#216](https://github.com/fastly/Viceroy/pull/216))

## 0.3.3 (2023-01-18)

- Support the streaming body `finish()` method introduced in version 0.9.0 of the Rust SDK
  ([#203](https://github.com/fastly/Viceroy/pull/203))
- Update to wasmtime 3.0.0 and enable experimental wasi-nn interface
  ([#209](https://github.com/fastly/Viceroy/pull/209))

## 0.3.2 (2022-11-17)

- Add geolocation implementation to Viceroy
  ([#165](https://github.com/fastly/Viceroy/pull/165))
- Implement async select hostcalls for Viceroy
  ([#188](https://github.com/fastly/Viceroy/pull/188))
- Update wasmtime dependency to 2.0
  ([#194](https://github.com/fastly/Viceroy/pull/194))
- Return a FastlyStatus::Inval when opening a non-existant object-store
  ([#196](https://github.com/fastly/Viceroy/pull/196))
- Add limit exceeded variant to fastly_status witx definition
  ([#199](https://github.com/fastly/Viceroy/pull/199))

## 0.3.1 (2022-10-11)

- Add stubs for fastly purge
  ([#184](https://github.com/fastly/Viceroy/pull/184))
- Add stubs for mTLS information
  ([#186](https://github.com/fastly/Viceroy/pull/186))
- Allow to enable wasmtime's profiling support
  ([#181](https://github.com/fastly/Viceroy/pull/181))
- Add stubs for `redirect_to_`
  ([#187](https://github.com/fastly/Viceroy/pull/187))

## 0.3.0 (2022-10-11)

- Tagged but not released due to invalid metadata added in
  [#173](https://github.com/fastly/Viceroy/pull/189). See
  [#189](https://github.com/fastly/Viceroy/pull/189) for more details

## 0.2.15 (2022-08-19)

- Add support for `ObjectStore`
  ([#167](https://github.com/fastly/Viceroy/pull/167))
- Add support for dynamic backends
  ([#163](https://github.com/fastly/Viceroy/pull/163))
- Extend backend TLS configuration with cert host and SNI
  ([#168](https://github.com/fastly/Viceroy/pull/168))

## 0.2.14 (2022-05-23)

- Add support for inline TOML dictionaries ([#150](https://github.com/fastly/Viceroy/pull/150))

## 0.2.13 (2022-05-03)

- Add stubs for JA3 hashes and WebSocket upgrades ([#153](https://github.com/fastly/Viceroy/pull/153))

## 0.2.12 (2022-03-08)

- Add stubs for framing header controls, now available on Compute ([#139](https://github.com/fastly/Viceroy/pull/139))

## 0.2.11 (2022-02-15)

- Implement automatic decompression of gzip backend responses ([#125](https://github.com/fastly/Viceroy/pull/125))
- Remove excess logging for programs that exit with a zero exit code ([#128](https://github.com/fastly/Viceroy/pull/128))

## 0.2.10 (2022-02-08)

- Add telemetry for wall-clock duration ([#121](https://github.com/fastly/Viceroy/pull/121))
- Bump various runtime limits ([#123](https://github.com/fastly/Viceroy/pull/123))

## 0.2.9 (2022-01-11)

- Do not panic when `auto_decompress_response_set` is called ([#116](https://github.com/fastly/Viceroy/pull/116))

## 0.2.8 (2022-01-07)

- Allow partial CA store to be loaded ([#104](https://github.com/fastly/Viceroy/pull/104))
- Update ABI and stub out new function ([#113](https://github.com/fastly/Viceroy/pull/104))

## 0.2.7 (2021-12-01)

- Disable ALPN by using rustls more directly ([#100](https://github.com/fastly/Viceroy/pull/100))

## 0.2.6 (2021-11-15)

- Catch interrupt signals ([#85](https://github.com/fastly/Viceroy/pull/85))
- Include aarch64 tarballs for Linux and macOS ([#88](https://github.com/fastly/Viceroy/pull/88))
- Align URI and Host header semantics with production Compute ([#90](https://github.com/fastly/Viceroy/pull/90))

## 0.2.5 (2021-10-21)

- Replaced `hyper-tls` with `hyper-rustls`. ([#75](https://github.com/fastly/Viceroy/pull/75))
- Unknown dictionary items are now logged at debug level. ([#80](https://github.com/fastly/Viceroy/pull/80))
- Windows releases are now built in CI. ([#82](https://github.com/fastly/Viceroy/pull/82))

## 0.2.4 (2021-09-08)

- Improved error messages when a file could not be read. ([#70](https://github.com/fastly/Viceroy/pull/70))
- Fixed a bug for dictionary lookups that returned and error rather than `None`. ([#69](https://github.com/fastly/Viceroy/pull/69))

## 0.2.3 (2021-08-23)

### Additions

- Added the close functionality for `RequestHandle`, `ResponseHandle`,
  `BodyHandle`, and `StreamingBodyHandle` in the upcoming Rust Compute `0.8.0` SDK
  release ([#65](https://github.com/fastly/Viceroy/pull/65))
- Added local dictionary support so that Compute programs that need dictionaries can work in Viceroy ([#61](https://github.com/fastly/Viceroy/pull/61))
- Added the ability to do host overrides from the TOML configuration ([#48](https://github.com/fastly/Viceroy/pull/48))

### Changes

- Viceroy now tracks the latest stable Rust which as of this release is 1.54.0

## 0.2.2 (2021-07-15)

### Enhancements

- Renamed `viceroy-cli` package to `viceroy`, in preparation for `cargo install viceroy` ([#41](https://github.com/fastly/Viceroy/pull/41)).
- Improved UI for traces and errors ([#37](https://github.com/fastly/Viceroy/pull/37)).
- Increase limit on functions per wasm module ([#33](https://github.com/fastly/Viceroy/pull/33)).
- Be more flexible with wasm module input, allowing for WAT input as well ([#32](https://github.com/fastly/Viceroy/pull/32)).

### Fixes

- Correctly pull in wasi tokio bindings ([#44](https://github.com/fastly/Viceroy/pull/44)).
- Correct `--help` output for `--addr` ([#34](https://github.com/fastly/Viceroy/pull/34)).

## 0.2.1 (2021-07-12)

### Fixes

- Changed release artifacts naming format.

## 0.2.0 (2021-07-09)

- Initial release.
