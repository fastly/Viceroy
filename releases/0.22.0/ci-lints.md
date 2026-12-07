---
type: changed-feature
internal: true
github_prs: [737, 750]
author_github_usernames: [WhiteAbeLincoln]
---

# Restore clippy linting in CI and stop denying lints in Rust source

Clippy runs in CI again, and `deny` lint attributes are no longer set in the crates' source, so new compiler releases that deprecate a lint cannot break downstream builds.
