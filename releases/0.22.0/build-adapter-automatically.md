---
type: changed-feature
internal: true
github_prs: [720]
author_github_usernames: [WhiteAbeLincoln]
---

# Build the component adapter from source

The WASI p1-to-p2 component adapter is now compiled by a build script instead of being checked in as non-reproducible binaries that risk going stale. Release packaging ensures the binaries are present for `cargo package`, so building `viceroy-lib` from crates.io still needs no Wasm toolchain. See [#536](https://github.com/fastly/Viceroy/issues/536).
