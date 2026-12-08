---
type: new-feature
github_prs: [753]
author_github_usernames: [ulyssa]
---

# Product availability hostcalls

Viceroy now provides the `fastly_compute_runtime::has_domain_inspector`, `has_image_optimizer`, and `has_origin_inspector` hostcalls used by upcoming SDK releases. Viceroy does not emulate these products, so each hostcall reports the product as disabled.
