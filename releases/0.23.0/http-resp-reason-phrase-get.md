---
type: new-feature
github_prs: [777]
author_github_usernames: [ulyssa]
---

# Read backend HTTP/1 reason phrases

Viceroy now supports the `fastly_http_resp::reason_phrase_get` hostcall, so guests can read the reason phrase (for example, the `Not Found` in `HTTP/1.1 404 Not Found`) that a backend sent with an HTTP/1 response. This matches the support added in version 0.13.3 of the Rust SDK.
