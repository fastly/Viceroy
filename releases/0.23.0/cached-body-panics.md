---
type: bugfix
github_prs: [773]
author_github_usernames: [harmony7]
---

# Fix panics in cached bodies that do not complete

Fixed two panics in cached bodies that never complete. A reader panicked when the body failed after the reader had already received some data, and the body collector panicked when it received more data than the body's declared length.
