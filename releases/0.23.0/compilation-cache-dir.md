---
type: new-feature
github_prs: [778]
author_github_usernames: [WhiteAbeLincoln]
---

# Cache compiled guest code between runs

A new `--compilation-cache-dir` flag points Viceroy at a directory where it caches the native code it compiles for your guest. When you run Viceroy again on the same Wasm binary, it reuses the cached code instead of compiling the guest from scratch.

```console
$ viceroy serve --compilation-cache-dir ~/.cache/viceroy bin/main.wasm
```
