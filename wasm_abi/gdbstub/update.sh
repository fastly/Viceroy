#!/bin/sh
# Re-vendor Wasmtime's gdbstub debugger component into this directory.
#
# Usage: wasm_abi/gdbstub/update.sh [WASMTIME_VERSION]
#
# WASMTIME_VERSION defaults to the `wasmtime-internal-debugger` version pinned
# in Viceroy's top-level Cargo.toml. The script:
#
#   1. Sparse-clones the matching Wasmtime release tag.
#   2. Replaces `src/` and `wit/` with `crates/gdbstub-component/src` and
#      `crates/debugger/wit`.
#   3. Points the `wit_bindgen::generate!` path in `src/api.rs` at `"wit"`.
#   4. Regenerates `Cargo.toml`, resolving `workspace = true` dependencies
#      against Wasmtime's `[workspace.dependencies]`.
#   5. Runs `cargo update` on this crate's lockfile.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)

version=${1:-$(sed -n 's/^wasmtime-internal-debugger = "=\{0,1\}\([^"]*\)".*/\1/p' "$root/Cargo.toml")}
if [ -z "$version" ]; then
    echo "error: could not determine the Wasmtime version; pass it as an argument" >&2
    exit 1
fi
version=${version#v}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
wt="$tmp/wasmtime"

echo "Fetching Wasmtime v$version..."
git clone --quiet --depth 1 --branch "v$version" --filter=blob:none --sparse \
    https://github.com/bytecodealliance/wasmtime "$wt"
git -C "$wt" sparse-checkout set --no-cone \
    /Cargo.toml /LICENSE /crates/gdbstub-component/ /crates/debugger/wit/

# Sources and WIT.
rm -rf "$here/src" "$here/wit"
cp -R "$wt/crates/gdbstub-component/src" "$here/src"
cp -R "$wt/crates/debugger/wit" "$here/wit"

# The upstream crate reaches into its sibling `debugger` crate for the WIT.
api="$here/src/api.rs"
if ! grep -q 'path: "../debugger/wit"' "$api"; then
    echo "error: expected 'path: \"../debugger/wit\"' in src/api.rs; upstream changed, update this script" >&2
    exit 1
fi
sed 's|path: "\.\./debugger/wit"|path: "wit"|' "$api" > "$api.tmp"
mv "$api.tmp" "$api"

# Cargo.toml, with workspace dependencies resolved.
awk '
function fail(msg) { print "error: " msg > "/dev/stderr"; failed = 1; exit 1 }
function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
function unquote(s) { s = trim(s); gsub(/^"|"$/, "", s); return s }

# Parse a dependency value (`"1.0"` or `{ k = v, ... }`) into kv.
function parse(s, kv,    n, i, c, depth, inq, cur, parts, eq) {
    split("", kv)
    s = trim(s)
    if (s ~ /^"/) { kv["version"] = s; return }
    if (s !~ /^\{.*\}$/) fail("unsupported dependency value: " s)
    s = substr(s, 2, length(s) - 2)
    n = 0; cur = ""; depth = 0; inq = 0
    for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (c == "\"") inq = !inq
        else if (!inq && c == "[") depth++
        else if (!inq && c == "]") depth--
        if (!inq && depth == 0 && c == ",") { parts[++n] = cur; cur = ""; continue }
        cur = cur c
    }
    if (trim(cur) != "") parts[++n] = cur
    for (i = 1; i <= n; i++) {
        eq = index(parts[i], "=")
        if (!eq) fail("cannot parse table entry: " parts[i])
        kv[trim(substr(parts[i], 1, eq - 1))] = trim(substr(parts[i], eq + 1))
    }
}

# Union of two TOML string arrays, keeping first-seen order.
function union(a, b,    s, items, n, i, x, seen, out) {
    s = a "," b
    gsub(/[\[\]]/, "", s)
    n = split(s, items, ",")
    out = ""
    for (i = 1; i <= n; i++) {
        x = trim(items[i])
        if (x == "" || (x in seen)) continue
        seen[x] = 1
        out = out (out == "" ? "" : ", ") x
    }
    return "[" out "]"
}

FNR == 1 { file++ }
/^\[/ { sec = trim($0); next }
/^[ \t]*(#|$)/ { next }

# Wasmtime workspace Cargo.toml.
file == 1 && sec == "[workspace.package]" && /^(version|edition) *=/ {
    eq = index($0, "="); wspkg[trim(substr($0, 1, eq - 1))] = unquote(substr($0, eq + 1))
}
file == 1 && sec == "[workspace.dependencies]" && /^[A-Za-z0-9_-]+ *=/ {
    eq = index($0, "=")
    name = trim(substr($0, 1, eq - 1)); val = trim(substr($0, eq + 1))
    if (val ~ /^\{/ && val !~ /\}$/) multiline[name] = 1
    else wsdep[name] = val
}

# gdbstub-component Cargo.toml.
file == 2 {
    if (sec != "[package]" && sec != "[lib]" && sec != "[dependencies]" && sec != "[lints]")
        fail("unexpected section " sec " in gdbstub-component/Cargo.toml; update this script")
    eq = index($0, "=")
    key = trim(substr($0, 1, eq - 1)); val = trim(substr($0, eq + 1))
    if (sec == "[package]" && key == "license") license = val
    if (sec == "[lib]") lib = lib $0 "\n"
    if (sec == "[dependencies]") { ndeps++; depname[ndeps] = key; depval[ndeps] = val }
}

END {
    if (failed) exit 1
    if (!("version" in wspkg) || !("edition" in wspkg)) fail("missing [workspace.package] version/edition")

    print "# Vendored copy of Wasmtime'"'"'s gdbstub debugger component"
    print "# (`crates/gdbstub-component` in the Wasmtime repository), at the Wasmtime"
    print "# release Viceroy is built against. Regenerate with update.sh; see README.md."
    print "[package]"
    print "name = \"viceroy-gdbstub-component\""
    print "version = \"" wspkg["version"] "\""
    print "edition = \"" wspkg["edition"] "\""
    print "license = " license
    print "publish = false"
    print ""
    print "[lib]"
    printf "%s", lib
    print ""
    print "[dependencies]"
    for (d = 1; d <= ndeps; d++) {
        name = depname[d]
        parse(depval[d], m)
        if (m["workspace"] == "true") {
            if (name in multiline) fail("multi-line workspace dependency " name "; update this script")
            if (!(name in wsdep)) fail("workspace dependency " name " not found")
            parse(wsdep[name], r)
            if (("path" in r) || ("git" in r)) fail("workspace dependency " name " is not a crates.io dependency")
            # Apply member overrides using Cargo rules: features are additive,
            # and a member can only turn default features back on.
            for (k in m) {
                if (k == "workspace") continue
                else if (k == "features") r[k] = ("features" in r) ? union(r[k], m[k]) : m[k]
                else if (k == "default-features") { if (m[k] == "true") delete r[k] }
                else r[k] = m[k]
            }
        } else {
            split("", r); for (k in m) r[k] = m[k]
        }
        if ("default-features" in r && r["default-features"] == "true") delete r["default-features"]

        n = 0; for (k in r) n++
        if (n == 1 && ("version" in r)) { print name " = " r["version"]; continue }
        out = ""
        split("version default-features features", order, " ")
        for (i = 1; i <= 3; i++) if (order[i] in r) { out = out (out == "" ? "" : ", ") order[i] " = " r[order[i]]; delete r[order[i]] }
        for (k in r) out = out (out == "" ? "" : ", ") k " = " r[k]
        print name " = { " out " }"
    }
    print ""
    print "# This is its own workspace, built for `wasm32-wasip2` by Viceroy'"'"'s `build.rs`."
    print "[workspace]"
}
' "$wt/Cargo.toml" "$wt/crates/gdbstub-component/Cargo.toml" > "$here/Cargo.toml.tmp"
mv "$here/Cargo.toml.tmp" "$here/Cargo.toml"

cp "$wt/LICENSE" "$here/LICENSE"

"${CARGO:-cargo}" update --quiet --manifest-path "$here/Cargo.toml"

echo "Updated wasm_abi/gdbstub to Wasmtime v$version. Review with: git diff -- wasm_abi/gdbstub"
