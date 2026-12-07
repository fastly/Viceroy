---
type: changed-feature
github_prs: [776]
author_github_usernames: [dgryski]
---

# Guest profiles use Wasm binary offsets

Guest profiles (`--profile=guest`) of core Wasm modules now record addresses as offsets into the Wasm binary, rather than into the native code Viceroy compiled for it. Tools can symbolize these profiles directly from the module's own DWARF debug info without reproducing Viceroy's exact compilation. For example, TinyGo's `wasmprof` tool can turn them into pprof profiles with file and line information.

Function names still resolve in the Firefox Profiler; only the displayed addresses change. Profiles of components, including those adapted with `--adapt`, are unchanged.
