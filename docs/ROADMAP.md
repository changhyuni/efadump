# Roadmap

efadump focuses on AWS Elastic Fabric Adapter (EFA). Device discovery, counter sampling and live probes target EFA. The sockets example provides a local test path. Generic InfiniBand and RoCE support is outside the project scope.

The current release supports live tracing on Linux x86-64 and offline analysis on Linux and macOS. The next priority is to reduce event loss during multi-rank OFI tracing. Future versions are planning targets.

| Target | Focus | Evidence for completion |
| --- | --- | --- |
| 0.4.0 preview | CLI, capture replay and Wireshark | Reproduce the demo, sockets tests and archive checks. Record gaps in the [validation guide](VALIDATION.md). |
| 0.5.0 | Live EFA validation | Document the kernel, driver and libfabric versions. Verify MR calls, paired driver events, event loss and a two-worker exchange. |
| 0.6.0 | Kubernetes diagnostics | Validate device plugin and DRA examples separately. Test container restarts and confirm that PID selection fails safely when a target changes. |
| 0.7.0 preview | Peer lifetimes and directional counters | [Two-worker validation](VALIDATION.md#h200-field-test) covered AH and QP lifetimes, peer mapping, write direction, overhead and loss on a subsequent main build. |
| 0.8.0 | Capture options and OFI diagnostics | The [H200 retest](VALIDATION.md#live-attachment-on-h200) found zero active unmatched returns in 18 late attachments. Eight-rank runs still lost trace events. |
| 0.1.0 | Release numbering restart | Retain the v0.8.0 tracing behavior and [verify replay](VALIDATION.md#010) of earlier captures. |
| 1.0.0 | CLI and capture compatibility | Define supported platforms, test older captures against the current reader and document migration and deprecation rules. |

## Next priority

Prototype bounded in-kernel counts and byte totals by PID and operation. Start with known request lengths and report unknown lengths, retries, failed requests and map pressure separately. The [eight-rank captures](VALIDATION.md#live-attachment-on-h200) motivate this work.

Compare live text, file output and aggregation using the same ranks, probe set, start time, ring size and capture interval. Verify counts against a workload with known request counts, then measure loss and NCCL bus bandwidth against an untraced baseline. Aggregation still incurs probe cost.

## Peer and operation diagnostics

Start with [AH and QP lifetime checks](VALIDATION.md#validate-peer-lifetimes-and-traffic-direction) and measured port counters. The following work depends on separate validation.

- Resolve an OFI operation through its address vector and local endpoint. Test handle reuse, multi-rail workloads, late attachment and missing debug information. Leave ambiguous mappings unknown.
- Correlate submissions with actual completion records, including errors and suppressed completions. A poll call alone cannot establish the result or latency of one operation.
- Add peer totals once the mapping is reliable. Report missing mappings explicitly.

Keep address display opt-in. Exclude payloads, memory addresses and MR keys. Validate each workload and provider build separately before claiming support.

## Help validate EFA

1. Run the [host test](VALIDATION.md#efa-hardware-test-plan) or [Kubernetes lab](https://github.com/changhyuni/efadump/tree/main/examples/kubernetes) on an authorized test system. Start with one process and host memory.
2. Separate the untraced baseline, libfabric hook and driver results. Mark missing or inconclusive results explicitly.
3. Submit a [hardware validation report](https://github.com/changhyuni/efadump/issues/new?template=hardware_validation.md). Share public version numbers and aggregate counts only. Keep captures and raw logs private.

Without hardware, you can improve a filter example, reproduce a replay issue or add a regression test. See [Contributing](../CONTRIBUTING.md).

## Propose a change

Open a [feature request](https://github.com/changhyuni/efadump/issues/new?template=feature_request.md) with the diagnostic question, expected output and a way to test it. The [maintainer](MAINTAINERS.md) records the decision in the issue and updates this roadmap when priorities change.
