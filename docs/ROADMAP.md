# Roadmap

efadump focuses on AWS Elastic Fabric Adapter (EFA). Device discovery, counter sampling and live probes target EFA. The sockets example provides a local test path. Generic InfiniBand and RoCE support is outside the project scope.

The current preview supports live tracing on Linux x86-64 and offline analysis on Linux and macOS. The next priority is repeatable hardware validation of the distributed binaries. The versions below are planning targets. Scope can change as test results arrive.

| Target | Focus | Evidence for completion |
| --- | --- | --- |
| 0.4.0 preview | CLI, capture replay and Wireshark | Reproduce the demo, sockets tests and archive checks. Record gaps in the [validation guide](VALIDATION.md). |
| 0.5.0 | Live EFA validation | Document the kernel, driver and libfabric versions. Verify MR calls, paired driver events, event loss and a two-worker exchange. |
| 0.6.0 | Kubernetes diagnostics | Validate device plugin and DRA examples separately. Test container restarts and confirm that PID selection fails safely when a target changes. |
| 0.7.0 preview | Peer lifetimes and directional counters | [Two-worker validation](VALIDATION.md#h200-field-test) covered AH and QP lifetimes, peer mapping, write direction, overhead and loss on a subsequent main build. |
| 0.8.0 preview | Capture options and OFI diagnostics | Compare late attachment with an early start using the release binary. Record transition counts, active unmatched returns and ring drops separately. |
| 1.0.0 | CLI and capture compatibility | Define supported platforms, test older captures against the current reader and document migration and deprecation rules. |

## Peer and operation diagnostics

Start with [AH and QP lifetime checks](VALIDATION.md#validate-peer-lifetimes-and-traffic-direction) and measured port counters. The following work depends on separate validation.

- Resolve an OFI operation through its address vector and local endpoint. Test handle reuse, multi-rail workloads, late attachment and missing debug information. Leave ambiguous mappings unknown.
- Correlate submissions with actual completion records, including errors and suppressed completions. A poll call alone cannot establish the result or latency of one operation.
- Compare a bounded in-kernel aggregate by process, peer and operation with a short full trace. Report missing mappings, map pressure and throughput overhead. Aggregation still incurs probe cost.

Keep address display opt-in. Exclude payloads, memory addresses and MR keys. Validate each workload and provider build separately before claiming support.

## Help validate EFA

1. Run the [host test](VALIDATION.md#efa-hardware-test-plan) or [Kubernetes lab](https://github.com/changhyuni/efadump/tree/main/examples/kubernetes) on an authorized test system. Start with one process and host memory.
2. Separate the untraced baseline, libfabric hook and driver results. Mark missing or inconclusive results explicitly.
3. Submit a [hardware validation report](https://github.com/changhyuni/efadump/issues/new?template=hardware_validation.md). Share public version numbers and aggregate counts only. Keep captures and raw logs private.

Without hardware, you can improve a filter example, reproduce a replay issue or add a regression test. See [Contributing](../CONTRIBUTING.md).

## Propose a change

Open a [feature request](https://github.com/changhyuni/efadump/issues/new?template=feature_request.md) with the diagnostic question, expected output and a way to test it. The [maintainer](MAINTAINERS.md) records the decision in the issue and updates this roadmap when priorities change.
