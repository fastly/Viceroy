---
type: bugfix
github_prs: [736]
author_github_usernames: [WhiteAbeLincoln]
---

# KV Store delete of a missing key reports `NotFound`

On the witx ABI, deleting a key that does not exist from a KV Store now reports `NotFound` instead of succeeding. This matches the Compute platform and the component ABI. See [#722](https://github.com/fastly/Viceroy/issues/722).
