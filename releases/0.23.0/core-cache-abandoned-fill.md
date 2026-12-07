---
type: bugfix
github_prs: [771]
author_github_usernames: [harmony7]
---

# Abandoned Core Cache inserts are no longer served

When the writer of a Core Cache insert abandoned the body, or dropped it without calling `finish()`, lookups could still find the entry, but its body could not be read. Lookups now ignore that entry, and the next transactional lookup is asked to insert or update it, matching the Compute platform.
