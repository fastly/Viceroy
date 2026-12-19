#!/usr/bin/env bash
#
# Automates the Viceroy release process described in doc/RELEASING.md.
#
# Run `scripts/release.sh --help` for usage.

set -euo pipefail

SCRIPT_NAME="$(basename "$0")"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

DRY_RUN=0
ASSUME_YES=0
REMOTE="origin"

usage() {
    cat <<EOF
Usage: $SCRIPT_NAME [OPTIONS]

Cut a Viceroy release using the version currently in the workspace Cargo.toml.

Steps performed:
  1. Read the version from [workspace.package] in Cargo.toml and confirm it.
  2. Create the branch release-<version>.
  3. Update CHANGELOG.md: rename "## Unreleased" to "## <version> (<date>)".
  4. Run 'make generate-lockfile'.
  5. Commit "🎁 Release v<version>" and push the branch.
  6. Tag that commit v<version> and push the tag (this starts the release build).
  7. Bump the workspace version and viceroy-lib dependency to the next patch,
     and add a fresh "## Unreleased" header to CHANGELOG.md.
  8. Run 'make generate-lockfile'.
  9. Commit "Prepare for future release" and push.

You are asked to confirm the version before any changes are made, and again
before each push.

Options:
  -h, --help           Show this help and exit.
  -n, --dry-run        Print what would be done without changing anything.
  -y, --yes            Do not prompt for confirmation; assume yes.
  -r, --remote NAME    Git remote to push to (default: $REMOTE).
EOF
}

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mwarning:\033[0m %s\n' "$*" >&2; }
die() {
    printf '\033[1;31merror:\033[0m %s\n' "$*" >&2
    exit 1
}

# Run a command, or print it in dry-run mode.
run() {
    if ((DRY_RUN)); then
        printf '[dry-run] %s\n' "$*"
    else
        "$@"
    fi
}

# Ask a yes/no question. Returns 0 on yes. Assumes yes with --yes or in dry-run.
confirm() {
    local prompt="$1"
    if ((ASSUME_YES)); then
        return 0
    fi
    if ((DRY_RUN)); then
        printf '[dry-run] would prompt: %s\n' "$prompt"
        return 0
    fi
    local reply
    read -r -p "$prompt [y/N] " reply </dev/tty || return 1
    [[ "$reply" =~ ^[Yy]([Ee][Ss])?$ ]]
}

# Abort before a push the user declined, explaining what was already done
# locally so they can finish by hand or clean up.
confirm_or_abort() {
    local prompt="$1" hint="$2"
    if ! confirm "$prompt"; then
        warn "aborted by user. $hint"
        exit 1
    fi
}

while (($#)); do
    case "$1" in
        -h | --help)
            usage
            exit 0
            ;;
        -n | --dry-run) DRY_RUN=1 ;;
        -y | --yes) ASSUME_YES=1 ;;
        -r | --remote)
            [[ $# -ge 2 ]] || die "$1 requires an argument"
            REMOTE="$2"
            shift
            ;;
        --remote=*) REMOTE="${1#*=}" ;;
        *)
            usage >&2
            die "unknown argument: $1"
            ;;
    esac
    shift
done

cd "$REPO_ROOT"

# --- Version helpers ---------------------------------------------------------

# Print the `version` from the [workspace.package] section of Cargo.toml.
workspace_version() {
    awk '
        /^\[/ { in_section = ($0 == "[workspace.package]") }
        in_section && /^version[[:space:]]*=/ {
            match($0, /"[^"]*"/)
            print substr($0, RSTART + 1, RLENGTH - 2)
            exit
        }
    ' Cargo.toml
}

# Print the pinned version of the viceroy-lib workspace dependency.
viceroy_lib_dep_version() {
    awk '
        /^\[/ { in_section = ($0 == "[workspace.dependencies]") }
        in_section && /^viceroy-lib[[:space:]]*=/ {
            if (match($0, /version[[:space:]]*=[[:space:]]*"=?[^"]*"/)) {
                v = substr($0, RSTART, RLENGTH)
                sub(/^version[[:space:]]*=[[:space:]]*"=?/, "", v)
                sub(/"$/, "", v)
                print v
            }
            exit
        }
    ' Cargo.toml
}

next_patch() {
    local major minor patch
    IFS=. read -r major minor patch <<<"$1"
    printf '%s.%s.%s\n' "$major" "$minor" "$((patch + 1))"
}

# Rewrite both version references in Cargo.toml from $1 to $2.
bump_cargo_toml() {
    local from="$1" to="$2" tmp
    tmp="$(mktemp)"
    awk -v from="$from" -v to="$to" '
        /^\[/ { section = $0 }
        section == "[workspace.package]" && $0 == "version = \"" from "\"" {
            $0 = "version = \"" to "\""
            n++
        }
        section == "[workspace.dependencies]" && /^viceroy-lib[[:space:]]*=/ {
            if (sub("version = \"=" from "\"", "version = \"=" to "\"")) n++
        }
        { print }
        END { if (n != 2) exit 1 }
    ' Cargo.toml >"$tmp" || {
        rm -f "$tmp"
        die "failed to update both versions in Cargo.toml"
    }
    mv "$tmp" Cargo.toml
}

# Rename the "## Unreleased" header to "## $1 ($2)".
release_changelog() {
    local version="$1" date="$2" tmp
    tmp="$(mktemp)"
    awk -v version="$version" -v date="$date" '
        !done && $0 == "## Unreleased" {
            print "## " version " (" date ")"
            done = 1
            next
        }
        { print }
        END { if (!done) exit 1 }
    ' CHANGELOG.md >"$tmp" || {
        rm -f "$tmp"
        die "no '## Unreleased' header found in CHANGELOG.md"
    }
    mv "$tmp" CHANGELOG.md
}

# Add a fresh "## Unreleased" header to the top of the changelog.
reopen_changelog() {
    local tmp
    tmp="$(mktemp)"
    {
        printf '## Unreleased\n\n'
        cat CHANGELOG.md
    } >"$tmp"
    mv "$tmp" CHANGELOG.md
}

# --- Preflight checks --------------------------------------------------------

VERSION="$(workspace_version)"
DEP_VERSION="$(viceroy_lib_dep_version)"

[[ -n "$VERSION" ]] || die "could not read [workspace.package] version from Cargo.toml"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
    die "workspace version '$VERSION' is not a plain MAJOR.MINOR.PATCH version"
[[ "$DEP_VERSION" == "$VERSION" ]] ||
    die "viceroy-lib workspace dependency version ('$DEP_VERSION') does not match workspace version ('$VERSION')"

NEXT_VERSION="$(next_patch "$VERSION")"
BRANCH="release-$VERSION"
TAG="v$VERSION"
DATE="$(date +%Y-%m-%d)"

grep -qx '## Unreleased' CHANGELOG.md || die "no '## Unreleased' header found in CHANGELOG.md"

[[ -z "$(git status --porcelain)" ]] || die "working tree is not clean; commit or stash your changes first"

git remote get-url "$REMOTE" >/dev/null 2>&1 || die "git remote '$REMOTE' does not exist"

if git show-ref --verify --quiet "refs/heads/$BRANCH"; then
    die "branch '$BRANCH' already exists locally"
fi
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
    die "tag '$TAG' already exists locally"
fi
if git ls-remote --exit-code --tags "$REMOTE" "refs/tags/$TAG" >/dev/null 2>&1; then
    die "tag '$TAG' already exists on '$REMOTE'"
fi
if git ls-remote --exit-code --heads "$REMOTE" "refs/heads/$BRANCH" >/dev/null 2>&1; then
    die "branch '$BRANCH' already exists on '$REMOTE'"
fi

CURRENT_BRANCH="$(git branch --show-current)"
if [[ "$CURRENT_BRANCH" != "main" ]]; then
    warn "you are on '$CURRENT_BRANCH', not 'main'"
    confirm "Continue releasing from '$CURRENT_BRANCH'?" || die "aborted"
fi

log "Found version $VERSION in Cargo.toml"
log "  release branch: $BRANCH"
log "  release tag:    $TAG ($DATE)"
log "  next version:   $NEXT_VERSION"
log "  remote:         $REMOTE"
((DRY_RUN)) && log "Dry run: no changes will be made"

confirm_or_abort "Create branch '$BRANCH' and commit release $TAG?" \
    "No changes were made."

# --- Release commit ----------------------------------------------------------

log "Creating branch $BRANCH"
run git switch -c "$BRANCH"

log "Updating CHANGELOG.md"
run release_changelog "$VERSION" "$DATE"

log "Regenerating lockfiles"
run make generate-lockfile

log "Committing release"
run git add -u
run git commit -m "🎁 Release $TAG"

confirm_or_abort "Push branch '$BRANCH' to '$REMOTE'?" \
    "The release commit exists locally on '$BRANCH'; nothing has been pushed."
run git push -u "$REMOTE" "$BRANCH"

log "Tagging $TAG"
run git tag "$TAG" HEAD

confirm_or_abort "Push tag '$TAG' to '$REMOTE'? This kicks off the release build and publishes to crates.io." \
    "Tag '$TAG' exists locally but was not pushed. Push it with: git push $REMOTE $TAG"
run git push "$REMOTE" "$TAG"

# --- Prepare for the next release --------------------------------------------

log "Bumping version to $NEXT_VERSION"
run bump_cargo_toml "$VERSION" "$NEXT_VERSION"

log "Adding a new Unreleased section to CHANGELOG.md"
run reopen_changelog

log "Regenerating lockfiles"
run make generate-lockfile

log "Committing version bump"
run git add -u
run git commit -m "Prepare for future release"

confirm_or_abort "Push branch '$BRANCH' to '$REMOTE'?" \
    "The 'Prepare for future release' commit exists locally on '$BRANCH' but was not pushed."
run git push "$REMOTE" "$BRANCH"

log "Done. Open a PR for '$BRANCH' and merge it with a merge commit (not a squash)"
log "so that the $TAG tag is contained in 'main'."
