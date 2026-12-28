# Contributing

Use the demo or an isolated libfabric sockets workload for most changes. Both work without an AWS account.

Review the [roadmap](docs/ROADMAP.md) and [code of conduct](docs/CODE_OF_CONDUCT.md) before getting started.

## Choose a contribution

- Fix a typo or add a small regression test directly in a pull request.
- For a new probe, change to capture fields, increase in privileges or breaking change, discuss the design in a feature request first. Explain the problem, alternatives, compatibility impact and test plan. Summarize the decision and its rationale in the issue so future contributors can find it.
- To help validate EFA support, run the [Kubernetes example](https://github.com/changhyuni/efadump/tree/main/examples/kubernetes) or the [host test](docs/VALIDATION.md#efa-hardware-test-plan). Choose **Hardware validation** when opening an issue. Share version numbers and aggregate results only.
- Report suspected vulnerabilities privately using the [security policy](SECURITY.md).

## Open a pull request

1. Check [issues](https://github.com/changhyuni/efadump/issues) and [pull requests](https://github.com/changhyuni/efadump/pulls) for related work. For a new probe, describe the data source and privacy implications.
2. Branch from `main`. Keep the change focused and add a regression test where possible.
3. Write all documentation in English. Use plain headings, concise instructions and reproducible examples. Omit emoji and decorative symbols.
4. Open a PR against `main`. Include the expected result, the tests you ran and any hardware limitations. Use synthetic values in examples. Keep production captures and raw logs private.

## Source layout

Start in `cmd/efadump/commands.go` to follow a command. Keep process setup and argument routing in `cmd/efadump`. Place implementation and unit tests together under `internal/`.

| Package | Responsibility |
| --- | --- |
| `capture` | Capture options, filters, hook input, MR summaries, pcapng, replay, rotation and extcap |
| `trace` | Live probes, provider symbols, event decoding, synthetic events and host probe checks |
| `host` | EFA inventory, hardware counters, PCI addresses and GPU topology |
| `nccl` | Startup logs, transport selection, plugin inspection and framework symbols |
| `placement` | Kubernetes resource allocation and read-only placement checks |
| `ec2` | EFA interface snapshots, security group rules and optional AWS CLI lookups |
| `version` | Version shared by the CLI, capture writer and extcap |
| `testutil` | Test helpers for commands and fixtures |

The capture pipeline passes an event handler to `trace.Live` or `trace.Demo`. Both feed the same filters and writers. Diagnostic packages can run independently of the capture pipeline.

Keep probe sources in `bpf/`, the Lua dissector in `wireshark/` and cross-component checks in `tests/`. Edit the placement collector in `examples/kubernetes/placement.py`. The Go module embeds that file directly. `go install ./cmd/efadump` uses the checked-in `internal/trace/trace_bpfel.o` and `internal/trace/peers_bpfel.o` on Linux x86-64. Linux source builds use `make` and the `efadump_local` build tag to compile and test fresh objects. For probe changes run `make clean && make CLANG=clang-19 LLVM_STRIP=llvm-strip-19 update-bpf` with the Debian 13 toolchain and review the binary diff with `llvm-objdump-19 -d`. Include each updated object with its corresponding C sources.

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

Anyone can review a change, reproduce a result or identify a missing test. The maintainer decides whether the change fits the project and can be released safely. Review correctness first, then check compatibility and release impact.

| Area | Check |
| --- | --- |
| Probes | Verify PID scope, symbol coverage, missing metadata and loss counters. |
| Privacy | Check every output for raw addresses, transport keys and application data. |
| Files | Test malformed records, rotation and protection of existing files. |
| Compatibility | Check existing commands, fixtures, JSON fields and the Wireshark plugin. Document schema changes. |
| Automation | Review workflow permissions, pinned actions and build scripts before approving a run. |

The [CI workflow](https://github.com/changhyuni/efadump/actions/workflows/ci.yml) runs read-only checks when a PR opens or changes. **Required checks** succeeds when the build and libfabric jobs pass. Wait for that result before merging into `main`.

Reproduce the reported behavior, resolve review comments and check the latest commit before merging. Verify CI on `main` after the merge. Follow the [release process](docs/RELEASING.md) for versioned builds.

## Maintainer workflow

The [maintainer](docs/MAINTAINERS.md) handles triage, merging and releases. Follow the [decision process](docs/GOVERNANCE.md#decisions) and keep the rationale on the issue or PR.

| When | Action |
| --- | --- |
| Weekly | Start with the oldest untriaged reports. Reproduce bugs, link duplicates and leave a concrete next step. Use `good first issue` for scoped work with a testable outcome. |
| Before merging | Check the latest diff, test evidence, compatibility and release note. Confirm **Required checks** passed on that revision. Keep untested paths explicit. |
| Monthly | Review Dependabot updates, stale examples and missing hardware evidence. Check action permissions and changes to the minimum Go version in `go.mod`. |
| Before publishing | Review unresolved blockers, verify the draft assets and record the exact scope of any hardware claims in the [release notes](docs/RELEASING.md). |

For a Go version increase, explain why it is needed and check the proposed minimum toolchain. Update the README, usage guide and Kubernetes example together. A successful build on the latest Go release only establishes that version's result.

### Triage labels

| Question | Labels |
| --- | --- |
| What changed? | `kind/bug`, `kind/feature`, `kind/docs` |
| Which components are affected? | `area/ebpf`, `area/cli`, `area/wireshark`, `area/kubernetes` |
| How urgent is it? | `priority/critical` for a blocker, `priority/important` for a candidate for the next release, `priority/backlog` for accepted work without a target |
| What is missing? | `needs-efa` for a hardware test, `needs-review` for a review |

Keep a reproducible hardware issue open while it awaits a test host. Add `needs-efa` and `help wanted` and describe the missing evidence. When results arrive, remove the waiting label and link the issue from the [validation record](docs/VALIDATION.md). Identify the version and configuration tested.

## License

Contributions follow the [project license](LICENSE). The BPF sources retain the alternatives in their SPDX declarations.
