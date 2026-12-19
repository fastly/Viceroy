# gdbstub debugger component

This is a vendored copy of Wasmtime's gdbstub debugger component
(`crates/gdbstub-component` in the [Wasmtime repository][wasmtime]), plus the
`debug-main` WIT world it implements (`crates/debugger/wit`). Viceroy runs it
next to the guest when `--gdbstub` is given, and it serves the GDB remote
protocol that LLDB uses for Wasm guest debugging.

Wasmtime does not publish this component to crates.io (the published
`wasmtime-internal-gdbstub-component-artifact` crate is an empty stub outside
the Wasmtime source tree), so Viceroy carries the source and builds it itself
in `build.rs`, the same way as the component adapter. Published copies of
`viceroy-lib` ship the prebuilt binary in `wasm_abi/data` instead.

## Updating

The component talks to the host through `wasmtime-internal-debugger`, so it
must be kept on the same Wasmtime release as the rest of Viceroy. After bumping
Wasmtime in the top-level `Cargo.toml`, run:

```sh
wasm_abi/gdbstub/update.sh            # uses the pinned wasmtime-internal-debugger version
wasm_abi/gdbstub/update.sh 47.0.0     # or an explicit Wasmtime version
```

The script sparse-clones the Wasmtime release tag and:

1. Copies `crates/gdbstub-component/src` and `crates/debugger/wit` over `src/`
   and `wit/` here, and copies `LICENSE`.
2. Points the `wit_bindgen::generate!` `path` in `src/api.rs` at `"wit"`.
3. Regenerates `Cargo.toml`, resolving each `workspace = true` dependency
   against Wasmtime's `[workspace.dependencies]` (features are merged, and
   `default-features = true` overrides are applied as Cargo would), and sets
   `version`/`edition` from `[workspace.package]`.
4. Runs `cargo update` on this crate's lockfile (set `CARGO` to override the
   `cargo` binary).

The script fails loudly if upstream changes shape (the `path` in `api.rs`
changes, a new manifest section appears, or a workspace dependency is
multi-line or path/git-based); adjust the script in that case.

The code is licensed under the Apache License 2.0 with LLVM exception; see
`LICENSE`.

[wasmtime]: https://github.com/bytecodealliance/wasmtime
