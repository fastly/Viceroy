---
type: new-feature
github_prs: [767]
author_github_usernames: [dgryski]
---

# Faster guests with `--disable-symbolization`

A new `--disable-symbolization` flag stops Viceroy from resolving guest backtraces to source locations. Wasmtime captures a backtrace every time a guest thread or task exits, and symbolizing it from the guest's debug info can dominate request time for guests that start many threads or tasks, such as TinyGo programs. With the flag set, traps still show function names, but not file and line numbers.

Viceroy also now respects the `WASMTIME_BACKTRACE_DETAILS` environment variable when it is set: `WASMTIME_BACKTRACE_DETAILS=1` symbolizes frames, and any other value does not. When neither the flag nor the variable is set, behaviour is unchanged and traps show symbolized frames.
