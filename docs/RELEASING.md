# Release process

A release starts with a reviewed pull request. The release workflow builds a draft. A maintainer reviews the files and publishes the release.

## Decide what the release can claim

Collect user-facing notes from merged PRs in the version's changelog section. The workflow reads that section. Treat PR descriptions as review input.

| Evidence | Supported statement |
| --- | --- |
| Demo replay and sockets CI | The tested CLI, parser and local integration paths passed. |
| EFA MR workload with hook events | The tested libfabric build exposed the observed registrations. |
| Two EFA workers with data verification and traces on both peers | The recorded configuration passed the message test. |
| Driver attachment, matched MR pairs and checked loss counters | The recorded driver and kernel exposed the observed MR lifetimes. |

Link hardware reports to the tested commit and configuration. Keep experimental builds marked as pre-releases while live coverage is incomplete. State which paths remain untested. Test GPU memory and NCCL separately before making claims about them.

Defer publication for a known disclosure of sensitive capture data, a broken replay compatibility promise, a failing required check or an asset mismatch. Record the fix and repeat the affected checks before publishing.

## Prepare the version

The v0.1.0 release restarted numbering after v0.8.0. Preserve all published tags and assets. For a release below the highest tag, pin the exact version in the installation guide and verify the GitHub latest release separately from Go's version selection.

1. Choose a patch version for a compatible fix or a minor version for a feature. Document breaking changes and migration steps. Version the capture schema separately.
2. Update `const Current` in `internal/version/version.go`, the README, the manual date and [validation results](VALIDATION.md). Add a section headed `## X.Y.Z` in [CHANGELOG.md](../CHANGELOG.md). Its text becomes the release notes.
3. Regenerate the demo to update the version in its pcapng header. Replace the example tag below with the proposed version.

```bash
make clean
make example
make check
RELEASE_TAG=v0.1.0 make dist
(cd dist && sha256sum -c SHA256SUMS)
```

Review the demo with `./bin/efadump -r examples/efadump-demo.pcapng`. Include it in the version PR. Follow the [review checklist](../CONTRIBUTING.md#review) and verify the CI run on `main` after merge.

## Create a draft

Choose one method for each version.

**GitHub Actions.** Open [Draft release](https://github.com/changhyuni/efadump/actions/workflows/release.yml), select **Run workflow**, choose `main` and enter a tag such as `v0.1.0`. If the tag exists, it must point to the selected commit.

**Annotated tag.** Fetch the latest history and check the commit against the reviewed PR.

```bash
git fetch origin main --tags
git show -s --format='%H %s' origin/main
```

Once the commit and version match, create and push the tag.

```bash
git tag -a v0.1.0 origin/main -m 'efadump v0.1.0'
git push origin refs/tags/v0.1.0
```

The workflow requires a numeric `vX.Y.Z` tag matching the source version and a commit reachable from `origin/main`. It reruns CI and builds Linux x86-64, macOS arm64 and macOS amd64 archives. The draft is marked as a pre-release. Only the draft job has write access. It verifies the checksum and creates the draft without executing repository code. A push to `main` runs CI only.

## Verify and publish

Check the target commit, release notes and hardware limitations in **Releases**. Download all three archives and `SHA256SUMS` into a clean directory and run the following checks.

```bash
sha256sum -c SHA256SUMS
tar -xzf efadump_0.1.0_linux_amd64.tar.gz
cd efadump_0.1.0_linux_amd64
./bin/efadump --version
./bin/efadump -r examples/efadump-demo.pcapng --count 'write retry'
./bin/efadump -r examples/sockets-loopback.pcapng --count cq
```

Expect the proposed version, one retry and four CQ entries. For a regular release, clear the pre-release flag and select **Set as the latest release** when appropriate. Keep experimental builds marked as pre-releases. Select **Publish release** and verify the public downloads.

## Promote a verified pre-release

Record the tested version, checksums, live results and remaining limitations in a documentation PR. Once it merges, edit the existing GitHub release. Update the notes and link to the retest on the documentation branch or its merged commit. Clear the pre-release flag and select the latest release when appropriate.

Keep the original tag, assets and image. Verify the public release status, target commit, asset hashes and image digest after promotion. Bundled documentation reflects the original build.

## Container image

Published GitHub releases trigger the [image workflow](https://github.com/changhyuni/efadump/actions/workflows/image.yml). It verifies the Linux archive checksum, checks the packaged version and pushes the version tag to `ghcr.io/changhyuni/efadump`. A draft does not push an image. Verify the package visibility and digest after publication. No floating tag is updated.

For a local check on Linux x86-64, use the static CLI built by Make.

```bash
make
docker build --network=none -f scripts/Dockerfile -t efadump:local bin
docker run --rm --network=none efadump:local -i demo --count write
docker run --rm --network=none --entrypoint aws efadump:local --version
```

Expect `2` and an AWS CLI v2 version string. The default image runs as UID 65532 and includes a digest-pinned AWS CLI for live security group checks. Check the upstream version and digest together when updating the base image. Use a separate client with kubectl and Python for live placement checks.

To build a smaller image with offline security group checks, add `--target minimal` to the build command. This target contains only the static efadump binary.

## Recovery

- **Failed CI.** Inspect the first failed job. Retry transient runner failures. Submit code fixes through a new PR.
- **Incomplete upload.** Inspect the existing draft and its assets before retrying.
- **Published defect.** Add a warning, direct users to the last verified version and issue a patch. Preserve published tags and assets. Follow the [security policy](../SECURITY.md) for private reports.
