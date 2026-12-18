# Contributing to efadump

A demo or isolated sockets workload is enough for most changes. No AWS account is required. Read [capture handling](SECURITY.md) before sharing an example.

## Send a pull request

1. Check [issues](https://github.com/changhyuni/efadump/issues) and [open pull requests](https://github.com/changhyuni/efadump/pulls). A bug fix with a small reproducer can go straight to a PR. For a new probe or schema, describe the source of truth and privacy implications first.
2. Fork the repository, branch from current `main` and keep the patch focused. Include a regression test and a command that a reviewer can copy. Use a draft PR if feedback would help.
3. Follow the [build guide](README.md). Format changed Go files with `gofmt`. Run the relevant checks below. If you change an event field, review the Go reader and writer, fixtures, CLI filters, documentation and Lua fields together.
4. Open a PR against `main`. Link related issues and describe what you observed, what you could not test and any overhead. Use only synthetic values or public fixtures in the PR.
5. Respond to review on the same branch. Every update runs the checks again. If a conflict appears, update from `main` and rerun the affected tests.

## Test locally

```bash
make clean && make           # generates bpf/trace.o before Go embeds it
make test                    # Go, vet, native metadata and handler tests
go test -race ./...
make smoke                   # libfabric sockets, trace hook and MR workload
make test-wireshark test-extcap
make dist                    # builds, hashes, unpacks and tests the archive
```

`make check` runs the test suites, formatting and race checks together. Use an ordinary user for extcap. For capture format or version changes, run `make example` before testing and review the binary fixture diff with `./bin/efadump -r examples/efadump-demo.pcapng`. The real fixture is from an isolated sockets workload. Do not replace it with operational traces.

## Maintainer review

| Area | Review questions |
|---|---|
| Probes and ABI | Is the selected PID enforced? Are unsupported symbols, misses, races and drop counters covered? |
| Metadata and filters | Are unknown lengths distinct from zero? Can logs, keys, virtual addresses or application bytes reach any output? |
| Capture files | Does the parser reject malformed records? Can rotation overwrite an unrelated file? Does TShark agree on field values? |
| Compatibility | Do existing commands and `efadump/1` captures still work? Does an incompatible encoding have a new schema identifier and migration notes? |
| Dependencies and CI | Are action revisions pinned? Are PR jobs read-only and independent of maintainer secrets? |

Reproduce the example, check the test logs and request specific changes when necessary. For first-time contributors, inspect workflow and build-script changes before approving a pending run. Never execute a fork's code with release credentials. After **Required checks** passes and review is resolved, squash a focused PR with a clear title, link the issue and check the new `main` run. There is no automatic merge. A failing change can be reverted with a new PR. See [release management](docs/RELEASING.md).

Contributions use the project license with the existing SPDX alternatives preserved for the BPF sources.
