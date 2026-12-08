## 0.23.0

### Added

- Custom page sizes in viceroy adapt ([#714](https://github.com/fastly/Viceroy/pull/714) by [@chenyan2002](https://github.com/chenyan2002))

  `viceroy adapt` now supports core modules that use the Wasm custom page sizes proposal, and Viceroy enables custom page sizes at runtime.
- Cache compiled guest code between runs ([#778](https://github.com/fastly/Viceroy/pull/778) by [@WhiteAbeLincoln](https://github.com/WhiteAbeLincoln))

  A new `--compilation-cache-dir` flag points Viceroy at a directory where it caches the native code it compiles for your guest. When you run Viceroy again on the same Wasm binary, it reuses the cached code instead of compiling the guest from scratch.

  ```console
  $ viceroy serve --compilation-cache-dir ~/.cache/viceroy bin/main.wasm
  ```
- Faster guests with --disable-symbolization ([#767](https://github.com/fastly/Viceroy/pull/767) by [@dgryski](https://github.com/dgryski))

  A new `--disable-symbolization` flag stops Viceroy from resolving guest backtraces to source locations. Wasmtime captures a backtrace every time a guest thread or task exits, and symbolizing it from the guest's debug info can dominate request time for guests that start many threads or tasks, such as TinyGo programs. With the flag set, traps still show function names, but not file and line numbers.

  Viceroy also now respects the `WASMTIME_BACKTRACE_DETAILS` environment variable when it is set: `WASMTIME_BACKTRACE_DETAILS=1` symbolizes frames, and any other value does not. When neither the flag nor the variable is set, behaviour is unchanged and traps show symbolized frames.
- Read backend HTTP/1 reason phrases ([#777](https://github.com/fastly/Viceroy/pull/777) by [@ulyssa](https://github.com/ulyssa))

  Viceroy now supports the `fastly_http_resp::reason_phrase_get` hostcall, so guests can read the reason phrase (for example, the `Not Found` in `HTTP/1.1 404 Not Found`) that a backend sent with an HTTP/1 response. This matches the support added in version 0.13.3 of the Rust SDK.

### Changed

- Guest profiles use Wasm binary offsets ([#776](https://github.com/fastly/Viceroy/pull/776) by [@dgryski](https://github.com/dgryski))

  Guest profiles (`--profile=guest`) of core Wasm modules now record addresses as offsets into the Wasm binary, rather than into the native code Viceroy compiled for it. Tools can symbolize these profiles directly from the module's own DWARF debug info without reproducing Viceroy's exact compilation. For example, TinyGo's `wasmprof` tool can turn them into pprof profiles with file and line information.

  Function names still resolve in the Firefox Profiler; only the displayed addresses change. Profiles of components, including those adapted with `--adapt`, are unchanged.
- Update hyper to 1.12.0 ([#770](https://github.com/fastly/Viceroy/pull/770) by [@WhiteAbeLincoln](https://github.com/WhiteAbeLincoln))

### Fixed

- Fix panics in cached bodies that do not complete ([#773](https://github.com/fastly/Viceroy/pull/773) by [@harmony7](https://github.com/harmony7))

  Fixed two panics in cached bodies that never complete. A reader panicked when the body failed after the reader had already received some data, and the body collector panicked when it received more data than the body's declared length.
- Abandoned Core Cache inserts are no longer served ([#771](https://github.com/fastly/Viceroy/pull/771) by [@harmony7](https://github.com/harmony7))

  When the writer of a Core Cache insert abandoned the body, or dropped it without calling `finish()`, lookups could still find the entry, but its body could not be read. Lookups now ignore that entry, and the next transactional lookup is asked to insert or update it, matching the Compute platform.

## 0.22.0

### Added

- Product availability hostcalls ([#753](https://github.com/fastly/Viceroy/pull/753) by [@ulyssa](https://github.com/ulyssa))

  Viceroy now provides the `fastly_compute_runtime::has_domain_inspector`, `has_image_optimizer`, and `has_origin_inspector` hostcalls used by upcoming SDK releases. Viceroy does not emulate these products, so each hostcall reports the product as disabled.
- Synchronous KV Store API for components ([#702](https://github.com/fastly/Viceroy/pull/702) by [@dgohman-fastly](https://github.com/dgohman-fastly))

  Components can now use the synchronous `list`, `insert`, `lookup`, and `delete` functions of the KV Store interface in the Compute WIT API, backed by the same local KV Store as the existing asynchronous functions.

### Changed

- Build the component adapter from source ([#720](https://github.com/fastly/Viceroy/pull/720) by [@WhiteAbeLincoln](https://github.com/WhiteAbeLincoln))

  The WASI p1-to-p2 component adapter is now compiled by a build script instead of being checked in as non-reproducible binaries that risk going stale. Release packaging ensures the binaries are present for `cargo package`, so building `viceroy-lib` from crates.io still needs no Wasm toolchain. See [#536](https://github.com/fastly/Viceroy/issues/536).
- Restore clippy linting in CI and stop denying lints in Rust source ([#737](https://github.com/fastly/Viceroy/pull/737), [#750](https://github.com/fastly/Viceroy/pull/750) by [@WhiteAbeLincoln](https://github.com/WhiteAbeLincoln))

  Clippy runs in CI again, and `deny` lint attributes are no longer set in the crates' source, so new compiler releases that deprecate a lint cannot break downstream builds.
- Update to Wasmtime 46 ([#642](https://github.com/fastly/Viceroy/pull/642) by [@dgohman-fastly](https://github.com/dgohman-fastly))

  Viceroy now runs guests on Wasmtime 46.

### Fixed

- Fix the async_io test ([#739](https://github.com/fastly/Viceroy/pull/739) by [@WhiteAbeLincoln](https://github.com/WhiteAbeLincoln))

  See [#286](https://github.com/fastly/Viceroy/issues/286).
- geo.lookup returns an empty result for unknown addresses ([#734](https://github.com/fastly/Viceroy/pull/734) by [@WhiteAbeLincoln](https://github.com/WhiteAbeLincoln))

  On the component ABI, `geo.lookup` now returns an empty result for an address with no geolocation data instead of an error. This matches the witx ABI and the Compute platform. See [#721](https://github.com/fastly/Viceroy/issues/721).
- KV Store delete of a missing key reports NotFound ([#736](https://github.com/fastly/Viceroy/pull/736) by [@WhiteAbeLincoln](https://github.com/WhiteAbeLincoln))

  On the witx ABI, deleting a key that does not exist from a KV Store now reports `NotFound` instead of succeeding. This matches the Compute platform and the component ABI. See [#722](https://github.com/fastly/Viceroy/issues/722).

---

Older releases are documented in the [previous changelog](https://github.com/fastly/Viceroy/blob/v0.21.1/CHANGELOG.md).
