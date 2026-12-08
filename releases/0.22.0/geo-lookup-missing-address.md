---
type: bugfix
github_prs: [734]
author_github_usernames: [WhiteAbeLincoln]
---

# `geo.lookup` returns an empty result for unknown addresses

On the component ABI, `geo.lookup` now returns an empty result for an address with no geolocation data instead of an error. This matches the witx ABI and the Compute platform. See [#721](https://github.com/fastly/Viceroy/issues/721).
