# Managing pull requests and releases

[Contributor guide](../CONTRIBUTING.md) · [CI](../.github/workflows/ci.yml) · [Draft release](../.github/workflows/release.yml) · [Changelog](../CHANGELOG.md)

## How a change reaches users

| Stage | Automation | Maintainer decision |
|---|---|---|
| Issue or PR | Bug, feature and PR templates collect a safe reproducer | Confirm the expected behavior and scope |
| PR opened or updated | Read-only CI tests Go, C, Wireshark, packaging and libfabric | Review the diff, hardware coverage, privacy and breaking changes |
| Merge | **Required checks** reports success only after both suites pass. A merge runs CI on `main` again | Resolve review threads and squash once the checks pass |
| Release candidate | Manual run on `main` or a `vX.Y.Z` tag validates the version and commit, reruns CI and builds a draft | Review the immutable commit, release notes and actual assets |
| Publication | No scheduled publication or automatic merge | A maintainer publishes the reviewed draft and verifies the public downloads |

The CI result is a status check. To enforce it, a repository owner can create a branch ruleset targeting `main`, require a pull request and select **Required checks** after its first run. Enable a required independent approval only when another maintainer is available. Restrict creation and deletion of `v*` tags to trusted maintainers. These settings live in GitHub and are separate from the workflows in this tree.

Dependabot checks Go modules and GitHub Actions monthly. Read the upstream changes, review permissions and rerun the same tests before merging dependency PRs.

## Prepare a version

1. Choose a patch release for a compatible fix and a minor release for new features during 0.x. Document breaking changes and migration steps. Manage the `efadump/1` event schema separately.
2. In a PR, update `const version` in `main.go`, both READMEs, validation evidence, the manual date and the first version heading in `CHANGELOG.md`. The heading must begin with `## X.Y.Z`. The workflow extracts that section as the draft notes.
3. Regenerate the demo because its pcapng section records the application version. Review the output and commit the fixture with the PR.

```bash
make clean
make example
make check
RELEASE_TAG=v0.4.0 make dist
(cd dist && sha256sum -c SHA256SUMS)
```

`make dist` builds a Linux x86-64 archive from an explicit set of files. It validates the version, extracts the archive, reads both sample captures and compares the generated demo with the fixture. The archive contains the CLI, manual, Lua plugin, personal installer, samples, guides, license and notices. Compare hashes for the same artifact. Different compiler versions may give different binaries.

## Create one draft

After the version PR lands, choose **one** method.

- **From the UI** — Open [Actions → Draft release](https://github.com/changhyuni/efadump/actions/workflows/release.yml), select **Run workflow**, choose `main` and enter the reviewed tag such as `v0.4.0`. The workflow targets the tested commit. If the tag is absent, confirm the target commit again before publishing the draft.
- **From a maintainer checkout** — Use an annotated tag on the reviewed commit. Replace the example version as needed.

```bash
git fetch origin main --tags
git show -s --format='%H %s' origin/main
# After checking the reviewed commit and version
git tag -a v0.4.0 origin/main -m 'efadump v0.4.0'
git push origin refs/tags/v0.4.0
```

Tag pushes require a tag that already exists upstream. The workflow accepts a three-part numeric version matching the source on a commit reachable from `origin/main`. Only the draft job has write access. It downloads the same run's artifact, verifies the checksum and calls `gh release create --draft`. It does not check out or run repository scripts. A push to `main` alone never creates a release.

## Review, publish and recover

- In **Releases**, inspect the draft version, target SHA and notes. Confirm the Linux archive and `SHA256SUMS` are both attached. Read the limitations, especially the live hardware status.
- Download the two attached assets together in a clean directory. Verify the checksum before running the extracted binary. A checksum detects file mismatches and is not an independent signature.

```bash
sha256sum -c SHA256SUMS
tar -xzf efadump_0.4.0_linux_amd64.tar.gz
cd efadump_0.4.0_linux_amd64
./bin/efadump --version
./bin/efadump -r examples/efadump-demo.pcapng --count 'write retry'  # 1
./bin/efadump -r examples/sockets-loopback.pcapng --count cq         # 4
```

- Mark experimental builds as pre-releases before choosing **Publish release**. Verify both downloads from the public release page.
- If CI fails, inspect the first failed job. Retry a transient runner failure. For a code fix, submit a new PR and use a fresh version if the tag is already published. A failed upload may leave a partial draft. Inspect it before retrying and avoid duplicate drafts.
- For a bad published release, add a visible warning, point users to the last verified version and ship a corrected patch. Keep the existing published tag and assets unchanged. Use the [security policy](../SECURITY.md) for private reports.

## 한국어 운영 요약

1. **PR이 올라오면** 재현 명령을 직접 실행하고 `build`와 `libfabric` 로그를 읽는다. 기여자가 변경한 워크플로와 설치 스크립트를 먼저 확인한다. 실제 장비에서 확인한 범위와 민감 정보가 출력될 가능성을 함께 검토한다.
2. **리뷰가 끝나면** 변경 요청을 해결하고 `Required checks`가 성공한 커밋을 병합한다. 병합 직후 `main` 검사까지 확인한다. 강제 적용은 소유자가 GitHub의 `Settings → Rules → Rulesets`에서 설정한다.
3. **배포를 준비할 때** 버전, 변경 이력, 사용 설명서와 데모 파일을 함께 갱신한다. 위의 `make check`와 `make dist`로 확인한 뒤 `main`에 반영한다.
4. **초안을 만들 때** Actions의 `Draft release`에서 `main`과 버전을 선택하거나, 검토한 커밋에 버전 태그를 한 번만 푸시한다. 두 방법 중 하나만 사용한다.
5. **공개 직전** 초안에서 커밋, 변경 사항, 두 첨부 파일을 확인한다. 압축을 풀고 위의 두 명령에서 1과 4가 나오는지 확인한다. 실험 버전은 Pre-release로 표시하고 담당자가 공개한다. 문제가 생기면 기존 태그를 유지하고 수정 버전을 새로 낸다.
