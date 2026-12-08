---
type: new-feature
github_prs: [788]
author_github_usernames: [WhiteAbeLincoln]
---

# Transport hint hostcalls

Viceroy now provides the `fastly_http_resp::transport_cwnd_hint_set` and `fastly_http_resp::transport_cc_algo_hint_set` hostcalls, so guests that set congestion window and congestion control algorithm hints on downstream responses run in Viceroy. These hints only affect the Compute platform's network stack, so in Viceroy they are accepted and have no effect.
