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

1. Choose a patch version for a compatible fix or a minor version for a feature. Document breaking changes and migration steps. Version the capture schema separately.
2. Update `const Current` in `internal/version/version.go`, the README, the manual date and [validation results](VALIDATION.md). Add a section headed `## X.Y.Z` in [CHANGELOG.md](../CHANGELOG.md). Its text becomes the release notes.
3. Regenerate the demo to update the version in its pcapng header. Replace the example tag below with the proposed version.

```bash
make clean
make example
make check
RELEASE_TAG=v0.4.0 make dist
(cd dist && sha256sum -c SHA256SUMS)
```

Review the demo with `./bin/efadump -r examples/efadump-demo.pcapng`. Include it in the version PR. Follow the [review checklist](../CONTRIBUTING.md#review) and verify the CI run on `main` after merge.

## Create a draft

Choose one method for each version.

**GitHub Actions.** Open [Draft release](https://github.com/changhyuni/efadump/actions/workflows/release.yml), select **Run workflow**, choose `main` and enter a tag such as `v0.4.0`. If the tag exists, it must point to the selected commit.

**Annotated tag.** Fetch the latest history and check the commit against the reviewed PR.

```bash
git fetch origin main --tags
git show -s --format='%H %s' origin/main
```

Once the commit and version match, create and push the tag.

```bash
git tag -a v0.4.0 origin/main -m 'efadump v0.4.0'
git push origin refs/tags/v0.4.0
```

The workflow requires a numeric `vX.Y.Z` tag matching the source version and a commit reachable from `origin/main`. It reruns CI and builds a Linux x86-64 archive. Only the draft job has write access. It verifies the checksum and creates the draft without executing repository code. A push to `main` runs CI only.

## Verify and publish

Check the target commit, release notes and hardware limitations in **Releases**. Download both attached files into a clean directory and run the following checks.

```bash
sha256sum -c SHA256SUMS
tar -xzf efadump_0.4.0_linux_amd64.tar.gz
cd efadump_0.4.0_linux_amd64
./bin/efadump --version
./bin/efadump -r examples/efadump-demo.pcapng --count 'write retry'
./bin/efadump -r examples/sockets-loopback.pcapng --count cq
```

Expect the proposed version, one retry and four CQ entries. Mark experimental builds as pre-releases. Select **Publish release** and verify the public downloads.

## Recovery

- **Failed CI.** Inspect the first failed job. Retry transient runner failures. Submit code fixes through a new PR.
- **Incomplete upload.** Inspect the existing draft and its assets before retrying.
- **Published defect.** Add a warning, direct users to the last verified version and issue a patch. Preserve published tags and assets. Follow the [security policy](../SECURITY.md) for private reports.
