---
type: new-feature
github_prs: [702]
author_github_usernames: [dgohman-fastly]
---

# Synchronous KV Store API for components

Components can now use the synchronous `list`, `insert`, `lookup`, and `delete` functions of the KV Store interface in the Compute WIT API, backed by the same local KV Store as the existing asynchronous functions.
