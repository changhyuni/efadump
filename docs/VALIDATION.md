# Validation

**Scope.** The tests cover Linux x86-64, synthetic EFA events and a local libfabric sockets workload. Live EFA attachment, kernel verifier acceptance and tracing overhead on a GPU job remain unverified.

## Test results

The December 19, 2026 development run passed 33 Go tests, race detection, native C handler tests and 12 offline Kubernetes tests. TShark verified the EFA status labels against 12 synthetic CQ errors, including other providers and unknown codes. The local sockets workload completed nine registrations and nine closes. Synthetic symbols, simulated sysfs trees, sample NCCL messages and mocked Kubernetes responses exercise the diagnostics without verifying any physical device.

Both C workloads passed syntax checks against eight libfabric header sets (`v2.1.0amzn5.0`, `v2.3.1amzn4.0`, `v2.4.0amzn5.0`, `v2.5.1`, `v2.6.0amzn1.0`, `v2.7.0amzn1.0`, `v2.7.0amzn2.0` and `v2.7.0amzn4.0`). Runtime compatibility on AWS remains open in [issue 6](https://github.com/changhyuni/efadump/issues/6).

The December 18, 2026 run used v0.4.0. The [pull request checks](https://github.com/changhyuni/efadump/actions/runs/50193292153) cover the initial implementation.

| Test | Result |
| --- | --- |
| Go and C | 25 Go tests and fuzz seeds passed. Native handler and metadata tests passed with helper stubs. |
| Capture reader | Both byte orders, multiple sections, early termination, malformed lengths and truncated input passed. A seven-second fuzz run found no crash. |
| File rotation | Size limits, event-time rotation, maximum file counts and file replacement checks passed. |
| MR tracking | One synthetic registration paired with one close. The observed interval was 3,698,000 ns. |
| Libfabric | The sockets test verified data for nine events. A separate workload completed nine registrations and nine closes. |
| Wireshark | TShark 4.4.19 selected two WRITE events. After conversion to classic pcap, replay returned one retry with `rc=-11`. |
| Extcap | TShark discovered both interfaces and captured six demo events. The environment restricted physical interface enumeration. |
| Packaging | SHA-256 verification, archive extraction, sample replay, staged installation, mandoc and actionlint passed. |

The [v0.3.0 tests](https://github.com/changhyuni/efadump/actions/runs/50075756703) established the original baseline on December 17, 2026. The local build used Go 1.24.11, Clang 19.1.7, libbpf 1.5.0 and cilium/ebpf 0.19.0. The ABI checks used libfabric 2.1.0 and 2.5.1 headers. An x86-64 BTF fixture resolved nine relocations across four programs. The symbol tests rejected mismatched build IDs and inodes.

## Reproduce locally

Run the following from a [source build](USAGE.md#installation) as an ordinary user. The full suite needs libfabric development files, the sockets provider, trace hook support, pkg-config, Python 3, GNU timeout, TShark with Lua and editcap.

```bash
make check
make dist
(cd dist && sha256sum -c SHA256SUMS)
```

The CO-RE test reads `/sys/kernel/btf/vmlinux` or the x86-64 BTF file in `EFADUMP_TEST_BTF`. It skips relocation checks if neither is available.

### Expected captures

| File | Expected observations |
| --- | --- |
| [efadump-demo.pcapng](../examples/efadump-demo.pcapng) | Six synthetic events, two WRITE calls and one retryable return. The CUDA declaration appears once. |
| [sockets-loopback.pcapng](../examples/sockets-loopback.pcapng) | One 64-byte MR, 64-byte RECV, 16-byte SEND, 48-byte WRITE, 32-byte READ and four CQ entries. |

The sockets trace uses second-resolution timestamps. Its four CQ entries are independent of the application records. The separate MR test registers 64 KiB, 1 MiB and 4 MiB buffers in three cycles.

The optional WebAssembly test checks the built-in JSON decoder and the Lua plugin. Only this test requires Node.js.

```bash
(
  set -e
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  npm install --prefix "$tmp" --ignore-scripts --no-audit --no-fund @goodtools/wiregasm@2.1.0
  NODE_PATH="$tmp/node_modules" node tests/wireshark-wasm.cjs
)
```

## EFA hardware test plan

The local environment lacked an EFA device, kernel BTF and BPF loading privileges. The EFA workload stopped at `fi_getinfo` with return code `-61`. The following steps are for a separate, authorized test host.

### Single node

Build the test workload from source. It registers process-owned system memory without requiring a GPU or remote peer.

```bash
make bin/efadump bin/mr-workload
fi_info -p efa -t FI_EP_RDM
ldd ./bin/mr-workload | grep libfabric
FI_PROVIDER=efa ./bin/mr-workload efa 30
```

In a second terminal, replace `12345` with the printed PID during the 30-second delay.

```bash
PID=12345
./bin/efadump doctor --pid "$PID"
sudo ./bin/efadump -i driver --pid "$PID" --duration 40s --mr-summary
```

Check successful `MR_REG` or `MR_DMABUF` returns against `MR_DEREG` events with the same tag. The workload issues nine registrations. Provider caching, internal buffers and the capture window can change the driver count. Record verifier messages, probe coverage and event loss separately.

For a provider comparison, run the next two commands **one at a time**. Use only fabrics advertised on the host. Confirm the printed fabric and repeat the steps in the second terminal with each new PID.

```bash
FI_PROVIDER=efa ./bin/mr-workload efa 30 efa
FI_PROVIDER=efa ./bin/mr-workload efa 30 efa-direct
```

```bash
PID=12345
./bin/efadump doctor --pid "$PID"
sudo ./bin/efadump -i both --pid "$PID" --duration 40s --mr-summary 'mr'
```

Record which of `efa_mr_`, `efa_mr_cache_` and `efa_rdm_mr_` have visible `regattr` functions. Check for nine successful OFI MR events at 64 KiB, 1 MiB and 4 MiB repeated three times. Compare driver counts separately. A symbol match cannot establish which table was used. Record unsupported fabrics, missing symbols and empty traces explicitly. Share only aggregate evidence in [issue 6](https://github.com/changhyuni/efadump/issues/6).

### Two nodes

1. Record the instance type, AMI, kernel, EFA driver, libfabric, aws-ofi-nccl and container image digest. Confirm the selected provider in the application log.
2. Hold GPU count, rank placement, message size, warm-up and iteration count constant.
3. Run the baseline, driver trace and combined trace separately. Repeat each at least three times. Compare median throughput, latency and dropped events.
4. Check API retries, call duration, CQ entries and port counter deltas independently. Hardware work can bypass CPU probes, and libfabric can emulate RMA operations.

Test DMA-BUF, CUDA memory, device-initiated transfers and container PID visibility separately. Record versions and aggregate counts only. Follow the [capture policy](../SECURITY.md) before sharing results.

### Optional vLLM and NIXL experiment

Use a dedicated prefill and decode pair with a confirmed [NIXL LIBFABRIC backend](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/efa-start-nixl.html). Check the installed vLLM version against its [connector metrics](https://docs.vllm.ai/en/latest/features/nixl_connector_usage/). Keep request count, prompt length, batching and placement fixed.

1. Measure an idle window. Repeat with a fixed request batch and no tracer. On each worker, run `./bin/efadump counters --all-efa --interval 1s --samples 30 --json` over each window.
2. Compare the same 30 seconds of `vllm:nixl_post_time_seconds` and `vllm:nixl_xfer_time_seconds` per worker. For a classic histogram, divide the change in `_sum` by the change in `_count` only when the count increased and the process did not restart. Record the change in `vllm:nixl_bytes_transferred_sum` and any increase in the failed transfer counter.
3. Repeat with a short single-PID trace. Compare workload latency, per-port bytes, retransmissions and capture losses. Discard intervals with resets or missing required counters. Report extra overhead separately.

This experiment compares time windows. Shared ports and asynchronous work prevent assigning a counter delta to an individual KV transfer. efadump does not collect vLLM metrics or trace NIXL directly.

## References

- [EFA driver](https://codebrowser.dev/linux/linux/drivers/infiniband/hw/efa/efa_verbs.c.html), [libfabric memory regions](https://ofiwg.github.io/libfabric/main/man/fi_mr.3.html), [RMA operations](https://ofiwg.github.io/libfabric/main/man/fi_rma.3.html) and [EFA provider](https://ofiwg.github.io/libfabric/main/man/fi_efa.7.html)
- [Trace hook implementation](https://github.com/ofiwg/libfabric/blob/v2.1.0/prov/hook/trace/src/hook_trace.c), [EFA tracepoints](https://github.com/ofiwg/libfabric/blob/v2.5.1/prov/efa/docs/lttng.md) and [device-initiated networking](https://github.com/aws/aws-ofi-nccl/blob/master/doc/gin-getting-started.md)
- [AWS EFA monitoring](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/efa-working-monitor.html) and [EFA with NCCL](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/efa-start-nccl.html)
- [Wireshark Exported PDU](https://wiki.wireshark.org/Protocols/exported_pdu) and [extcap](https://www.wireshark.org/docs/wsdg_html_chunked/ChCaptureExtcap.html)
