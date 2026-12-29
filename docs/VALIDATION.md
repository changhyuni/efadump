# Validation

**Scope.** The Linux x86-64 test suite covers synthetic events, simulated sysfs and local libfabric sockets. For each release, repeat attachment, probe coverage, event loss and overhead checks on an authorized EFA worker.

## Test results

### 0.1.0

Release numbering restarted at v0.1.0. The only Go source change since [v0.8.0](https://github.com/changhyuni/efadump/releases/tag/v0.8.0) is the version constant used by the CLI, Wireshark extcap and pcapng writer. The probes, event schema and reader are unchanged. The [H200 measurements](#live-attachment-on-h200) used the v0.8.0 binary. The rebuilt v0.1.0 binary has a different checksum.

To check compatibility, set `OLD_CAPTURE` to the path of the v0.8.0 demo. Both commands should print `1`.

```bash
./bin/efadump -r "$OLD_CAPTURE" --count 'write retry'
./bin/efadump -r examples/efadump-demo.pcapng --count 'write retry'
```

### 0.8.0

#### Live attachment on H200

A contributor verified that the tracer container on the EFA worker ran the same binary as the [v0.8.0 Linux amd64 archive](https://github.com/changhyuni/efadump/releases/tag/v0.8.0). The executable in the archive and the published image has SHA-256 `7d6854feacad6f2cf17820903cc333b13d9f4324040e91f503d01a05dcec39c8`.

All 18 captures started during a 4 GiB NCCL all-reduce exited successfully. Every traced PID reported `orphan_exits=0`. All 17 single-rank captures reported `ring_dropped=0`.

The first five runs used `efadump -i ofi --pid "$PID" -Q out --duration 5s`. The table gives approximate event counts per run and ranges for the two transition counters. The last row gives total events across eight ranks and transition counts per PID.

| Late attachment | Runs | Events | `ofi_attach_orphans` | `ofi_detach_orphans` |
| --- | ---: | ---: | ---: | ---: |
| One rank, outbound | 5 | 660,000 | 17–45 | 19,000–35,000 |
| Three other ranks, one at a time | 3 | 660,000 | 23–59 | 22,000–32,000 |
| All 41 OFI probes | 3 | 680,000–690,000 | 33–35 | 25,000–38,000 |
| Stop at `-c 50` | 3 | 50 | 19–21 | 22,000–25,000 |
| Write to a file with `-w` | 1 | 706,000 | 20 | 30,000 |
| `--ofi-ops mr` | 1 | 0 | 0 | 0 |
| `-i any -Q out` | 1 | 675,000 | 23 | 45,000 |
| Eight ranks, live text | 1 | 2,240,000 | 1,500–2,700 | 31,000–46,000 |

No memory registrations occurred during the MR-only window. The single-rank runs also show why a large detach count can coexist with zero ring drops. At about 260,000 calls/s, a 0.1 s gap between removing the entry and return probes accounts for roughly 26,000 unmatched returns during teardown.

**Eight-rank control.** A separate file capture used `-i ofi -Q out --comm all_reduce_perf --wait` with all eight ranks selected before startup. After job exit, all three unmatched-return counters were zero on every rank. The default rings dropped about 20% of trace events. The late live-text run dropped about 420,000 events per PID, or 60% overall. Both timing and output mode changed between runs. These percentages describe trace loss and cannot isolate the cost of terminal output. See [capture guidance](USAGE.md#interpret-ofi-counters).

#### Regression tests

The native regression test simulates 50,000 unmatched OFI returns during attachment. It checks active and teardown counts, matched calls across phase changes and independent driver accounting. The privileged `TestDriverVerifier/OFIWindow` test attaches uprobes to a private child process on Linux x86-64. It checks one unmatched return in each phase and one matched 64-byte WRITE. This test requires a C compiler and multi-uprobe support.

#### H200 field test

A contributor built [92ac426](https://github.com/changhyuni/efadump/commit/92ac426332eb004316c03bf56a7eb343b9bf1305) with the v0.7.0 features and [PR #26](https://github.com/changhyuni/efadump/pull/26), then ran the binary in a separate v0.6.2 tracer container. The workload used two EFA workers with eight H200 GPUs each. The table shows NCCL bus bandwidth for a 16 GiB all-reduce. Operation tracing covered eight ranks on one worker. Peer tracing ran on both workers.

| Mode | Bus bandwidth (GB/s) | Ring drops |
| --- | ---: | ---: |
| Baseline, median of three runs | 487.62 | — |
| `peers`, median of three runs | 487.17 | 0 |
| `peers --show-addresses` | 488.54 | 0 |
| `-i 3 --ofi-ops mr -s0 -B 32768` | 487.68 | 0 |
| `-i ofi -Q out` | 374.10 | 12% |
| `-i any` | 295.06 | 31% |

All 2,138 driver registrations paired with releases. Outbound selection attached 20 of 41 OFI functions. Bus bandwidth fell by 23% with outbound probes and 39% with full tracing. Ring drops measure missing trace events. They do not measure network packet loss.

- **Peer lifetimes.** Each worker paired 48 address handles and 80 queue pairs with their destroys. All loss counters were zero. The 48 checked address mappings agreed with independent instance metadata for the instance, interface and card. All 16 cross-worker handles connected matching card indices. Attaching late produced 72 destroys with `unmatched=true`.
- **Direction.** A scatter run switched the root between ranks 0 and 8. For each direction, the sender's `write` byte count matched the receiver's `write_rx` exactly. Reverse writes were zero.
- **Capture and replay.** Live and saved captures exercised direction, count, numbering, metadata lengths, hex output, ring sizing, file rotation, skipping, print sampling and stdout piping. Classic pcap replay passed. TShark with the Lua dissector decoded approximately 78,000 frames in 4.6 seconds on macOS.

**Before the counter change.** On 92ac426, attaching with `--pid` during a busy run reported 8,000–50,000 unmatched returns. Starting with `--comm --wait` reported zero. The [v0.8.0 retest](#live-attachment-on-h200) separated setup and teardown from active tracing.

### 0.7.0 preview

[PR #24](https://github.com/changhyuni/efadump/pull/24) passed the [Linux and macOS checks](https://github.com/changhyuni/efadump/actions/runs/52285208450). The verifier loaded the embedded programs and fresh Clang 18 and 19 builds with address collection disabled and enabled. These tests load programs without attaching to an EFA workload. Separate CO-RE tests used Linux 6.12.117 x86-64 BTF.

Native tests simulated successful and failed driver calls, cross-thread cleanup, an unmatched destroy and a full ring. Offline tests checked default address omission, candidate MAC matching against synthetic EC2 inventory, duplicate rejection and partial counter coverage. The synthetic Wireshark extcap capture and replay tests passed.

The [H200 field test](#h200-field-test) covered live attachment, peer mapping and directional counters on a later main build. Follow the [two-worker test](#validate-peer-lifetimes-and-traffic-direction) to reproduce these checks.

### 0.6.2 preview

#### Published release

The [v0.6.2 release](https://github.com/changhyuni/efadump/releases/tag/v0.6.2) was tested on two EFA workers with eight H200 GPUs each. The separate tracer container matched the published image digest and Linux amd64 binary. The Linux amd64 and macOS arm64 archives passed checksum verification.

With `-i both --ofi-ops mr`, all eight local ranks reported `symbol_source=target_debug` and selected six of 41 functions. `doctor` matched all 17 reference symbols. All 2,136 driver registrations paired with releases. The rings dropped no events.

| NCCL all-reduce, 16 GiB | Bus bandwidth (GB/s) | Change from baseline |
| --- | ---: | ---: |
| No tracing | 488.24 | Baseline |
| `-i driver` | 488.36 | +0.02% |
| `-i both --ofi-ops mr` | 487.76 | -0.10% |

Only the earlier PR build below measured full OFI throughput. The release warned for full OFI and selected data probes. Driver and MR-only captures stayed quiet.

[Wireshark extcap](USAGE.md#wireshark) offered `ofi-mr` and `both-mr` and rejected an invalid layer. In this run the rank loaded libfabric about seven seconds after startup. Starting `both-mr` then captured 806 event records from one rank, including the initial registrations. Live placement inspection worked on macOS and reported missing `kubectl` in the tracer image.

#### Earlier PR build

A field test used [commit `2ee7eae029fb`](https://github.com/changhyuni/efadump/commit/2ee7eae029fba0745148665a958ced8d7239ea1c) built for Linux amd64 in the v0.6.1 tracer image. Only the binary changed. The workload ran in a separate container on each of two EFA workers with eight H200 GPUs each. `--pod-uid` selected the eight local ranks on one worker. These measurements cover the symbol lookup fix, before the warning and Wireshark selector changes.

On the same rank, `doctor` went from 0 matched probes with v0.6.1 to 41 with `symbol_source=target_debug`. All 17 reference symbols matched. Every traced rank selected six of 41 functions for MR capture and all 41 for full OFI capture.

| NCCL all-reduce, 16 GiB | Bus bandwidth (GB/s) | Change from baseline |
| --- | ---: | ---: |
| No tracing | 488.22 | Baseline |
| `-i driver` | 488.07 | -0.03% |
| `-i both --ofi-ops mr` | 487.70 | -0.11% |
| `-i both`, all OFI operations | 291.25 | -40.34% |

The MR capture paired all 2,140 driver registrations with releases. Every rank reported zero ring drops. The full capture recorded 2.43 million events and dropped about 6.2 million at the rings. That is about 72% of recorded plus dropped trace events. This ratio measures capture loss. Network packet loss requires separate evidence.

The field test also confirmed the missing `kubectl` diagnostic in the tracer image and the explanation of DRA device counts on macOS. Results are specific to this workload. Use the [two-container check](https://github.com/changhyuni/efadump/tree/main/examples/kubernetes#trace-a-stripped-provider) and repeat the baseline on your own hosts.

A separate Linux test mapped a stripped `libfabric.so.1.27.0` with its build-ID file visible only in the target mount namespace. Eight local processes each returned 41 matches and selected six functions with `--ofi-ops mr`. This test stopped before attachment because the local kernel lacked BTF.

### 0.6.1 preview

Regression tests exercise containerd cgroup components, mismatched Pod UIDs and unavailable cgroup paths. A local mapped shared object checks that OFI reports its pathname while the tracer holds a file descriptor. Stub Kubernetes responses cover Pod completion during inspection and individual container states.

AWS CLI v2.44.7 from the pinned Linux x86-64 image was tested against a loopback EC2 endpoint with synthetic credentials. The test checked both describe requests and both interface types. With `--require-self-rules`, missing self rules returned status 1 and complete rules returned 0. A subsequent field test used two GPU workers. Pod UID selection found eight local ranks. All observed driver MR registrations paired with releases, with zero reported drops. The test also confirmed selection diagnostics, the mapped library pathname, completed Pod handling on macOS arm64 and a live EC2 security group lookup from the default image.

The default image found no OFI symbols for a stripped provider. The same binary found 41 probes in the workload image and captured OFI and driver events there. These results cover different container environments. The reported `both` run used `--ofi-ops mr`. It does not measure the cost of tracing all data operations.

### 0.6.0 preview

A synthetic base and RDM symbol inventory selects 6 of 41 functions with `--ofi-ops mr`. This checks the attach list only. Measure throughput and event loss using the [three-run comparison](https://github.com/changhyuni/efadump/tree/main/examples/kubernetes#trace-a-pod-before-the-ranks-start). Regression tests cover PID-scoped MR pairing, counter windows, MPI aborts after EFA selection, consolidated launcher logs, cgroup boundaries and optional device plugin capacity checks. Live EFA, Kubernetes and AWS API validation of these changes remains open.

### 0.5.0 preview

A field report confirmed Clang 19 verifier acceptance without a local patch, a two-worker collective and an eight-rank driver capture with zero reported drops. Full OFI tracing reduced throughput and lost events. Separate tests with Socket forced and a killed rank exposed gaps in log diagnosis. The captures and logs remain private.

The Clang 19.1.7 regression test rejected the earlier driver object because it selected a register offset before the context load. Clang 18 and 19 both passed the direct-load and relocation tests after the fix. The test host used an x86-64 BTF fixture. CI loads the driver programs without attaching them to a workload. To repeat on a dedicated Linux x86-64 test worker with BTF and the required privileges, build the test as an ordinary user and run only the verifier test with elevated privileges.

```bash
make -B CLANG=clang-19 internal/trace/trace.o
go test -tags=efadump_local -c -o bin/trace.test ./internal/trace
sudo env EFADUMP_TEST_VERIFIER=1 ./bin/trace.test -test.v -test.run '^TestDriverVerifier$'
```

Synthetic NCCL tests cover 16 selections plus 12 isolated diagnostic streams, tagged and untagged lines, a mixed Socket result and both remote rail mismatches. Additional tests cover PID reuse, ambiguous command names, cgroup changes, cancellation, aggregated counter rates, missing fields and PCIe ties. Native macOS CI exercises demo replay and NCCL analysis. The original worker capture and logs are not public fixtures.

### Previous runs

The December 20, 2026 run passed 78 top-level Go tests, race detection, native C checks, 25 offline Kubernetes tests, sockets loopback, TShark replay and synthetic extcap capture. The device tests used simulated sysfs trees. Physical interface enumeration was restricted. Live EFA and Kubernetes tests remain open.

The [NeMo RL excerpt](https://github.com/NVIDIA-NeMo/RL/issues/1973) produced `net_plugin_not_found` with an unknown final network. The [SageMaker log](https://github.com/aws/aws-ofi-nccl/issues/715#issuecomment-2505473753) produced seven Socket selections with `ofi_failure=cq_open` and one EFA selection. The [next log](https://github.com/aws/aws-ofi-nccl/issues/715#issuecomment-2516507725) produced 16 EFA selections. Eight had an explicit initialization completion marker. Selection alone cannot establish job success or a root cause.

The [Socket examples](USAGE.md#diagnose-nccl-socket-fallback) use synthetic logs. The NET plugin tests use locally built shared objects, missing and hidden symbols, aliases and competing search paths. An archive test uses a stub kubectl to check mixed Pod results and a log read failure after partial output. No real NCCL plugin was loaded. The tests did not reproduce either workload image or measure throughput.

The original [P5 issue log](https://github.com/aws/aws-ofi-nccl/issues/1134) produced `invalid_topology` with 32 NICs and group size zero in the detailed attempt. The [follow-up log](https://github.com/aws/aws-ofi-nccl/issues/1134#issuecomment-3950858976) produced `efa_sendrecv_fallback` for the affected stream. Two other streams lacked enough information to confirm selection. Tests used locally compiled shared objects with defined, hidden, weak and imported hwloc symbols. Process bindings and PCI discovery inside the affected image remain unverified.

Replaying the published [two-node H200 log](https://github.com/NVIDIA/nccl/issues/1597) yielded two `efa_connect_failed` reports with `initialization=complete` and `error_after_init=true`. The [second connection failure](https://github.com/aws/aws-ofi-nccl/issues/663#issuecomment-2415742362) retained `initialization=unknown`. The [offline example](USAGE.md#diagnose-a-two-worker-efa-connection) uses synthetic input. Security group checks used fixtures and a stub AWS CLI. Live EC2 lookups and post-change message delivery remain unverified.

The December 19, 2026 development run passed 46 Go tests, race detection, native C handler tests and 22 offline Kubernetes tests. TShark verified the EFA status labels against 12 synthetic CQ errors, including other providers and unknown codes. The local sockets workload completed nine registrations and nine closes. Synthetic symbols, simulated sysfs trees, sample NCCL messages and mocked Kubernetes responses exercise the diagnostics without verifying any physical device.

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

### EFA device discovery

```bash
./bin/efadump devices --demo --json
go test -count=1 -run 'Devices|Counters' ./internal/host
```

The demo lists three synthetic adapters. The third lacks device counter information. The mixed-driver test uses a CPU worker fixture with an EFA named `rdmap0s1`, a non-EFA adapter named `efa0` and a third device with a hidden driver link. Only `rdmap0s1` appears in the inventory and contributes to the directory counts in `doctor`.

An explicit selection that includes an unverified adapter fails before any counter output. A separate test switches the driver after the first complete sweep and checks that the sampler stops before emitting a second one.

### GPU and EFA placement

```bash
./bin/efadump topology --demo --json
go test -count=1 -run 'Topology|PCIPath|Placement|NCCL' ./...
make test-examples
```

The demo has two GPUs and three adapters. The separate scale tests build synthetic sysfs and DRA inventories with eight GPUs and 32 adapters. Both enumerate 256 pairs. In these fixtures, 32 pairs share a PCIe root and 64 share a NUMA node in the host view. Selecting the last GPU and EFA by PCI ID returns exactly the corresponding host row. These counts describe the fixtures only.

The tests also cover absent NUMA values, incomplete PCI paths, non-EFA adapters, replaced containers, incomplete pool generations and allocations limited to a single claim request.

The [allocation examples](USAGE.md#check-an-efa-allocation-on-kubernetes) use synthetic ResourceSlices and claims. Two and ten recognized assignments both produced complete root coverage. The two-device case reported a minimum shortfall of eight for a target of ten and met a target of two. Ten assignments with eight unknown identities left the count unresolved. A stub kubectl tested the embedded helper. The archive test replays all six topology and allocation fixtures. No scheduler, real framework image or hardware throughput was tested.

### Provider symbol coverage

These Linux x86-64 builds used EFA, shared memory, sockets and the trace hook. The reference includes 17 base names and 24 protocol names. GNU nm provided an independent list of defined functions. Counts measure symbol resolution only.

| Source | Protocol family | [Previous build](https://github.com/changhyuni/efadump/commit/f600c5eae8aa0d375a15d4ae8dab10d60376d659) | Current build | Stripped | With matching debug file |
| --- | --- | ---: | ---: | ---: | ---: |
| [AWS 2.7.0amzn4.0](https://github.com/aws/libfabric/tree/bf0a10feecea3cd1e6ec616edb439653150b1fe1) | `rdm` | 41 | 41 | 0 | 41 |
| [OFIWG 2.8.0](https://github.com/ofiwg/libfabric/tree/6a2a5a59fcbf9a2797a2e39ba4a5c5370b4d8a44) | `proto` | 17 | 41 | 0 | 41 |

For each build, set `LIB` to the absolute path of the unstripped shared library. The following commands modify a temporary copy only.

```bash
tmp=$(mktemp -d)
cp "$LIB" "$tmp/libfabric.so"
objcopy --only-keep-debug "$tmp/libfabric.so" "$tmp/libfabric.debug"
strip --strip-unneeded "$tmp/libfabric.so"
for fabric in efa efa-direct; do
  ./bin/efadump doctor --lib "$LIB" --expect-fabric "$fabric" --json
  ./bin/efadump doctor --lib "$tmp/libfabric.so" --symbols "$tmp/libfabric.debug" \
    --expect-fabric "$fabric" --json
done
./bin/efadump doctor --lib "$tmp/libfabric.so" --json
```

Both reference checks passed on the original images and on the stripped copies with matching debug files. Requiring either reference without the debug file failed on these stripped copies. The sockets workload passed with each library. Availability on a deployed EFA host depends on the installed build and its mapped provider.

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
./bin/efadump devices
./bin/efadump doctor --json
fi_info -p efa -t FI_EP_RDM
ldd ./bin/mr-workload | grep libfabric
FI_PROVIDER=efa ./bin/mr-workload efa 30
```

Check each listed EFA against its `/sys/class/infiniband/NAME/device/driver` link. On a stable worker, the number of unique device names should match `efa_devices`. Check provider availability separately with `fi_info`. In a second terminal, replace `12345` with the printed PID during the 30-second delay.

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

Record which of `efa_mr_`, `efa_mr_cache_`, `efa_rdm_mr_` and `efa_proto_mr_` have visible `regattr` functions. Check for nine successful OFI MR events at 64 KiB, 1 MiB and 4 MiB repeated three times. Compare driver counts separately. A symbol match cannot establish which table was used. Record unsupported fabrics, missing symbols and empty traces explicitly. Share only aggregate evidence in [issue 6](https://github.com/changhyuni/efadump/issues/6).

### GPU worker

1. On the selected worker, compare `./bin/efadump topology --json` with the GPU PCI IDs from `nvidia-smi --query-gpu=pci.bus_id --format=csv,noheader`. Compare each EFA with `readlink -f /sys/class/infiniband/DEVICE/device`. Substitute the RDMA name for `DEVICE`.
2. Compare the visible parent paths and `numa_node` files for one pair. Check that a node of `-1` yields an unknown comparison. Repeat with `--gpu` and `--device` for those PCI IDs.
3. For an [existing GPU Pod](https://github.com/changhyuni/efadump/tree/main/examples/kubernetes#inspect-an-existing-gpu-pod), check claim reservations, selected container requests and current ResourceSlice attributes independently. Keep missing evidence explicit. Publish only aggregate results.

### Two nodes

1. Record the instance type, AMI, kernel, EFA driver, libfabric, aws-ofi-nccl and container image digest. Confirm the selected provider in the application log.
2. Hold GPU count, rank placement, message size, warm-up and iteration count constant.
3. Run the baseline, driver trace and combined trace separately. Repeat each at least three times. Compare median throughput, latency and dropped events.
4. Check API retries, call duration, CQ entries and port counter deltas independently. Hardware work can bypass CPU probes, and libfabric can emulate RMA operations.

Test DMA-BUF, CUDA memory, device-initiated transfers and container PID visibility separately. Record versions and aggregate counts only. Follow the [capture policy](../SECURITY.md) before sharing results.

### Validate peer lifetimes and traffic direction

Run this check on two authorized, isolated EFA workers. See the [H200 field test](#h200-field-test) for an example. Record the tested revision, kernel, driver and workload versions.

1. Run `efadump peers --demo --json`. Expect two creates and two corresponding destroys without address fields. Repeat with `--show-addresses`. Only AH rows should have a GID and only QP rows should have a local QP number.
2. Start [peer tracing](USAGE.md#observe-address-handles-and-queue-pairs) before initialization. Begin with a single rank and then select the ranks in one Pod. Confirm the four driver functions attach and inspect per-PID loss diagnostics. Compare observed local device names with `efadump devices`.
3. Use a private snapshot and a fresh two-worker exchange. Check a resolved AH against the receiving worker's independently verified interface and card. Leave unrecognized GIDs unresolved. Repeat with address display disabled.
4. Sample `counters --all-efa --directions --json` on both workers while one sends a known RDMA write workload. Check for an increase in `rdma_write_recv_bytes` on the recipient. Reverse the roles and repeat. Verify the TX and RX deltas separately. Record missing or reset counters as inconclusive.
5. Compare repeated untraced and traced collective runs under the same placement. Record throughput, workload errors, paired IDs, unmatched destroys and probe loss. A late attachment should capture only subsequent activity. Share aggregate measurements only.

### Optional vLLM and NIXL experiment

Use a dedicated prefill and decode pair with a confirmed [NIXL LIBFABRIC backend](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/efa-start-nixl.html). Check the installed vLLM version against its [connector metrics](https://docs.vllm.ai/en/latest/features/nixl_connector_usage/). Keep request count, prompt length, batching and placement fixed.

1. Measure an idle window. Repeat with a fixed request batch and no tracer. On each worker, run `./bin/efadump counters --all-efa --interval 1s --samples 30 --json` over each window.
2. Compare the same 30 seconds of `vllm:nixl_post_time_seconds` and `vllm:nixl_xfer_time_seconds` per worker. For a classic histogram, divide the change in `_sum` by the change in `_count` only when the count increased and the process did not restart. Record the change in `vllm:nixl_bytes_transferred_sum` and any increase in the failed transfer counter.
3. Repeat with a short single-PID trace. Compare workload latency, per-port bytes, retransmissions and capture losses. Discard intervals with resets or missing required counters. Report extra overhead separately.

This experiment compares time windows. Shared ports and asynchronous work prevent assigning a counter delta to an individual KV transfer. efadump does not collect vLLM metrics or trace NIXL directly.

## References

- [Linux PCI sysfs](https://docs.kernel.org/PCI/sysfs-pci.html), [PCI NUMA attributes](https://www.kernel.org/doc/Documentation/ABI/testing/sysfs-bus-pci), [NVIDIA device selection](https://docs.nvidia.com/deploy/nvidia-smi/index.html) and [Kubernetes ResourceSlice](https://kubernetes.io/docs/reference/kubernetes-api/resource/resource-slice-v1/)
- [EFA driver](https://codebrowser.dev/linux/linux/drivers/infiniband/hw/efa/efa_verbs.c.html), [libfabric memory regions](https://ofiwg.github.io/libfabric/main/man/fi_mr.3.html), [RMA operations](https://ofiwg.github.io/libfabric/main/man/fi_rma.3.html) and [EFA provider](https://ofiwg.github.io/libfabric/main/man/fi_efa.7.html)
- [Trace hook implementation](https://github.com/ofiwg/libfabric/blob/v2.1.0/prov/hook/trace/src/hook_trace.c), [EFA tracepoints](https://github.com/ofiwg/libfabric/blob/v2.5.1/prov/efa/docs/lttng.md) and [device-initiated networking](https://github.com/aws/aws-ofi-nccl/blob/master/doc/gin-getting-started.md)
- [AWS EFA monitoring](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/efa-working-monitor.html) and [EFA with NCCL](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/efa-start-nccl.html)
- [Wireshark Exported PDU](https://wiki.wireshark.org/Protocols/exported_pdu) and [extcap](https://www.wireshark.org/docs/wsdg_html_chunked/ChCaptureExtcap.html)
