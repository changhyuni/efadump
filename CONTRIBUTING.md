# Contributing

Use the demo or an isolated libfabric sockets workload for most changes. Both work without an AWS account.

## Open a pull request

1. Check [issues](https://github.com/changhyuni/efadump/issues) and [pull requests](https://github.com/changhyuni/efadump/pulls) for related work. For a new probe, describe the data source and privacy implications.
2. Branch from `main`. Keep the change focused and add a regression test where possible.
3. Write all documentation in English. Use plain headings, concise instructions and reproducible examples. Omit emoji and decorative symbols.
4. Open a PR against `main`. Include the expected result, the tests you ran and any hardware limitations. Use synthetic values in examples. Keep production captures and raw logs private.

## Test locally

Follow the [build instructions](docs/USAGE.md#installation). Run the relevant checks as an ordinary Linux user.

```bash
make clean && make
make test
go test -race ./...
make smoke
make test-wireshark test-extcap
make dist
```

`make check` runs the test suites, formatting check and race detector together. `make dist` builds the release archive and tests the extracted CLI. For version or capture format changes, run `make example` before testing. Inspect the resulting capture with `./bin/efadump -r examples/efadump-demo.pcapng`.

## Review

| Area | Check |
| --- | --- |
| Probes | Verify PID scope, symbol coverage, missing metadata and loss counters. |
| Privacy | Check every output for raw addresses, transport keys and application data. |
| Files | Test malformed records, rotation and protection of existing files. |
| Compatibility | Check existing commands, fixtures, JSON fields and the Wireshark plugin. Document schema changes. |
| Automation | Review workflow permissions, pinned actions and build scripts before approving a run. |

The [CI workflow](https://github.com/changhyuni/efadump/actions/workflows/ci.yml) runs read-only checks when a PR opens or changes. **Required checks** succeeds when the build and libfabric jobs pass. Repository owners can enforce this status in the branch ruleset for `main`.

Reproduce the reported behavior, resolve review comments and check the latest commit before merging. Verify CI on `main` after the merge. Follow the [release process](docs/RELEASING.md) for versioned builds.

Dependabot checks Go modules and GitHub Actions monthly. Review upstream changes and permissions before merging updates.

Contributions follow the [project license](LICENSE). The BPF sources retain the alternatives in their SPDX declarations.
