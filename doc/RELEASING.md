# Releasing Viceroy

Below are the steps needed to do a Viceroy release:

> `scripts/release.sh` automates the branch, changelog, lockfile, commit, tag,
> and version-bump steps below. Run `scripts/release.sh --help` for details.

1. Make sure the Viceroy version has been bumped up to the current release
   version. You might need to bump the minor version (e.g. 0.2.0 to 0.3.0) if
   there are any semver breaking changes. Review the changes since the last
   release just to be sure.
1. Update the `Cargo.lock` files by running `make generate-lockfile`.
1. Create a local branch in the form `release-x.y.z` where `x`, `y`, and `z` are
   the major, minor, and patch versions of Viceroy, and push it.
1. Review the news fragments in `releases/unreleased/`; preview the result with
   `chronicle changelog --version unreleased`. Then run the **chronicle release**
   workflow (Actions → chronicle release → Run workflow) with version `x.y.z`
   and branch `release-x.y.z`. It moves the fragments into `releases/x.y.z/`,
   regenerates `CHANGELOG.md`, and commits both to the release branch. The
   rendered customer release notes are attached to the run as an artifact.
   (Locally, the equivalent is `chronicle release --version x.y.z && chronicle
   changelog -o CHANGELOG.md`.)
1. Run `make ci` locally to make sure that everything will pass before pushing
   the branch and opening up a PR.
1. After you get approval, run `git tag vx.y.z HEAD && git push origin vx.y.z`.
   Pushing this tag will kick off a build for all of the release artifacts, create
   a release on GitHub, and publish the crates to crates.io.
1. Now, we should return to our release PR.
    1. Update the version fields in `Cargo.toml` and `cli/Cargo.toml` to the
     next patch version (so `z + 1`).
    1. Update the dependency on `viceroy-lib` in `cli/Cargo.toml` to the next
     patch version.
    1. Update all the lockfiles by running `make generate-lockfile`.
1. Get another approval and do a merge commit (not a squash) when CI passes. We don't squash because we want the tagged commit to be contained within the `main` branch
