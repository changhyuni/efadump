---
name: Hardware validation
about: Report an authorized EFA test using versions and aggregate counts.
title: "[Hardware] "
labels: "needs-review"
assignees: ""
---

Use this form for a real EFA test. Share only public version numbers and aggregate results. Omit captures, raw logs, addresses, keys, process IDs, hostnames, account IDs and cluster identifiers. For a suspected security problem, follow [SECURITY.md](https://github.com/changhyuni/efadump/blob/main/SECURITY.md) privately.

## Test environment

- efadump version or public commit
- Instance type, architecture, operating system and kernel version
- EFA driver and libfabric versions
- Host or Kubernetes version and allocation method, if applicable
- Test procedure and selected provider

## Observations

Use Pass, Fail, Inconclusive or Not run for each row. Replace the example prompts with aggregate results. An empty driver trace is inconclusive.

| Test | Result | Evidence |
| --- | --- | --- |
| EFA provider | Not run | Provider and endpoint type |
| MR workload | Not run | Successful registrations and closes |
| MR hook | Not run | Counts by buffer size |
| Two-worker baseline | Not run | Message size, iterations and data verification on both peers |
| Two-worker trace | Not run | Data verification and SEND, RECV and CQ counts per peer |
| Driver | Not run | Matched MR pairs, unmatched events and loss counters |

## Interpretation

Which result differed from the expected behavior? Which paths remain untested?
