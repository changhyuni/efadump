# Usage

[Installation](#installation) | [Capture](#capture) | [Filters](#filters) | [Files](#files) | [Output](#output) | [Wireshark](#wireshark) | [Troubleshooting](#troubleshooting)

## Installation

Live capture runs on Linux x86-64. Replay, conversion, filtering and log analysis also run on macOS with Intel or Apple Silicon. You can open the [sample capture](../examples/efadump-demo.pcapng) directly in Wireshark on any supported desktop.

**With Go 1.23 or later.** Install the tagged release for a reproducible version. It embeds the Linux x86-64 CO-RE objects and the Kubernetes placement helper. It needs no Clang installation or local BPF headers.

**Version selection.** Release numbering restarted at v0.1.0. The earlier v0.8.0 tag remains available and sorts higher under [Go version queries](https://go.dev/ref/mod#version-queries). Use `@v0.1.0` explicitly. Existing captures remain readable.

```bash
go install github.com/changhyuni/efadump/cmd/efadump@v0.1.0
efadump -i demo --count 'write and retry'
```

Expect `1`. The executable is installed in `GOBIN` or the default Go bin directory. Replace `./bin/efadump` below with its installed path. On a Mac, run `make` in a checkout for a local offline CLI. The optional Linux extcap installer is separate.

`efadump --version` reports the source version. For a build installed at a specific commit, use `go version -m "$(command -v efadump)"` to check the module version and record the revision with your results.

**From source.** Install Go 1.23 or later. On Debian or Ubuntu, run the following from the repository root.

```bash
sudo apt-get install build-essential clang binutils linux-libc-dev libbpf-dev
make CLANG=/usr/bin/clang
make install PREFIX="$HOME/.local"
```

The last step installs `efadump` and its [manual](efadump.1) for the current user. The examples below use the local binary so they also work without installation.

**From a release archive.** Download the archive and `SHA256SUMS` from the [v0.1.0 release](https://github.com/changhyuni/efadump/releases/tag/v0.1.0). Verify the checksum before extracting the archive.

```bash
name=efadump_0.1.0_linux_amd64
grep -F "  $name.tar.gz" SHA256SUMS | sha256sum -c -
tar -xzf "$name.tar.gz"
cd "$name"
./bin/efadump --version
```

For macOS, use `darwin_arm64` or `darwin_amd64` in the name and `shasum -a 256 -c -` for verification. While a release is under review, successful [main builds](https://github.com/changhyuni/efadump/actions/workflows/ci.yml) provide an `efadump-preview` artifact. Follow your organization's software distribution policy.

## Capture

### Try the demo

The demo generates six synthetic events without root privileges or EFA hardware. Use a new filename for each capture.

```bash
./bin/efadump -i demo -w job.pcapng
./bin/efadump -r job.pcapng -ttt -q 'write'
```

```text
DEMO 00:00:00.000000 4242 WRITE 1048576B retry
DEMO 00:00:00.000021 4242 WRITE 1048576B accepted
```

The first WRITE returned `-11`. The provider accepted a second WRITE 21 microseconds later. Two calls of the same size can belong to different requests. Remote completion requires separate evidence.

### tcpdump options

One row represents a host event. A WRITE can appear twice if the caller retries it. The capture cannot show individual SRD packets, TCP ports or application data.

Try these commands from the source tree or an unpacked archive. Use a fresh output path for each run.

```bash
./bin/efadump -nnvv -i demo -Q out -c 2 'write'
./bin/efadump -i demo -nn -s0 -U -w job.pcapng
./bin/efadump -nn -tttt -r job.pcapng 'retry or error'
./bin/efadump -r examples/sockets-loopback.pcapng -Q in -qt
```

The first command prints a retry and an accepted WRITE. The last prints a posted RECV and a READ from the sockets fixture. No command needs a live probe.

| [tcpdump option](https://www.tcpdump.org/manpages/tcpdump.1.html) | Meaning in efadump |
| --- | --- |
| `-D`, `--list-interfaces` | List event sources. Use `efadump devices` for physical EFA NICs. |
| `-i`, `--interface` | Choose a source by name or number. Live capture requires `--pid` or `--comm`. |
| `-L`, `--list-data-link-types` | Show the link type. Works with `-i` before attaching. |
| `-y`, `--linktype` | Select `WIRESHARK_UPPER_PDU` or `252`. |
| `-B`, `--buffer-size` | Set the live ring size in KiB per PID. |
| `-s`, `--snapshot-length` | Use `-s 0` for complete metadata. Values of 65535 or larger cover the full record. Smaller positive values could truncate JSON and are rejected. |
| `-Q`, `--direction` | Select the local data direction. `in` includes READ, RECV and TRECV. `out` includes WRITE, SEND and TSEND. The default `inout` includes every operation, including MR and CQ. |
| `-p`, `--no-promiscuous-mode` | efadump never enables promiscuous mode. |
| `-l`, `-U`, `--packet-buffered`, `--immediate-mode` | Output already goes directly to the destination without an extra user-space buffer. |

Combine short flags as in `-nnvvc2`. Put options before the expression. Use `--` to mark the end of the options. Live capture defaults to ten seconds. Use `--duration 0` to keep tracing until a limit, process exit or interruption.

**Direction describes the requested data movement.** A posted receive, failed call or retry can match. A remote write into local memory may have no matching local call. For actual port traffic use `efadump counters --all-efa --directions`. Use `-Q in` or `-Q out` with OFI, hook, demo or saved events. A driver-only capture contains registrations. During live capture the direction narrows [OFI probe selection](#limit-ofi-overhead) before attachment.

### Choose a source

Run `./bin/efadump -D` to list sources. Pass a name or its number to `-i`. Run `-L` separately to show the capture link type.

| Source | Observed events | Requirements |
| --- | --- | --- |
| `1 driver` | Memory region (MR) registration and deregistration | EFA driver, kernel BTF and kprobe cookies |
| `2 ofi` | Selected libfabric EFA provider returns | Kernel BTF, uprobe.multi and matching symbols |
| `3 both` | Driver and provider events for the selected host PIDs | Both sets of requirements |
| `4 hook` | Libfabric trace lines and completion queue (CQ) entries | A workload started with the trace hook |
| `5 demo` | Six synthetic events | CLI only |

`-i any` selects both live layers for the selected PIDs. The equivalent subcommand is `trace --layer both`. Without a layer, `trace` defaults to `driver`. For low-overhead registration tracing use `-i driver` or `-i both --ofi-ops mr`. Unrestricted OFI tracing can reduce workload throughput.

### List EFA devices

Use `devices` to identify EFA adapters on the worker before sampling counters. The command reads sysfs without attaching probes or reading counter values. It works on CPU and GPU workers. The first command uses synthetic data only.

```bash
./bin/efadump devices --demo
./bin/efadump devices
./bin/efadump devices --json
```

Each row describes a port on a device whose `/sys/class/infiniband/NAME/device/driver` link points to `efa`. Device names can vary. Pass a name from the EFA column to `counters --device` or `topology --device`. Use `-D` to list capture sources for `-i`.

| Column | Meaning |
| --- | --- |
| `PCI`, `NUMA` | PCI function and NUMA node. A negative node or missing metadata yields `unknown`. |
| `PORT`, `STATE` | Port number and state reported by the driver. A device with no visible ports has a single row with `-` for the port. |
| `PORT_COUNTERS`, `DEVICE_COUNTERS` | Counts of supported names in each visible `hw_counters` directory. Device counts repeat on every port. An unavailable directory yields `unknown`. |

`--json` writes one `efadump/devices/1` object. Each entry in `efas` includes `device`, `pci`, `numa`, `device_counters` and `ports`. Each port includes `port`, `state` and `port_counters`. The counter arrays contain sorted names. An unavailable directory yields `null` and a readable directory with no matches yields `[]`. An unknown NUMA node is `null`. Demo reports have `synthetic: true`.

The command exits nonzero if it cannot enumerate the inventory or verify any EFA binding. Run on the worker if a container hides the driver links. A container may also see adapters outside its allocation. Verify Pod access separately. An `ACTIVE` state and visible counter files alone cannot establish a successful transfer. Keep device identifiers local.

### Trace a live process

Start on a test host where you have permission to trace the workload. For containers, use the PID visible on the host. Replace `12345` with that PID.

```bash
PID=12345
./bin/efadump doctor --pid "$PID"
sudo ./bin/efadump -i driver --pid "$PID" --duration 5s --mr-summary
```

`doctor` checks devices, kernel features and symbol visibility without attaching probes. If it finds provider functions, capture up to 100 matching events from both layers.

```bash
sudo ./bin/efadump -i both --pid "$PID" --duration 30s -B 8192 -c 100 'mr or write'
```

- `--duration` defaults to 10 seconds. Use `0` to run until interruption, process exit or a match limit.
- `-B` sets the ring buffer in KiB. Use a power of two from 4 to 262144. The default is 4096.
- `--lib` selects the library mapped by the process. Its device and inode must match. For separate debug symbols, pass `--symbols` with a matching GNU build ID.

For a resolved library, `doctor` lists `reg`, `regv` and `regattr` for each MR symbol family. A library can contain several families. A visible function can still be unused by the workload. See [single-node validation](VALIDATION.md#single-node) to test the selected fabric.

### Select training processes

Use only processes you are authorized to inspect. Start a driver trace before the job begins registering buffers. The Linux `comm` field is an exact task name of up to 15 bytes. A discovery timeout is separate from the capture duration.

```bash
sudo ./bin/efadump -i driver --comm all_reduce_perf --wait --wait-timeout 60s \
  --duration 45s --mr-summary
sudo ./bin/efadump -i driver --pid 12345 --pid 12346 --duration 15s --mr-summary
```

One name match is expected by default. Multiple matches stop discovery. For multiple ranks in the same container, use the exact unified cgroup path from the `0::` line of `/proc/PID/cgroup` in the tracing namespace. Set the expected rank count explicitly.

```bash
sudo ./bin/efadump -i driver --comm all_reduce_perf --cgroup /training/worker-a \
  --expect-pids 8 --wait --wait-timeout 60s --duration 45s --mr-summary
```

The selector takes one snapshot. It checks identity before attachment and never follows new processes or restarts. For OFI it waits for a visible mapped library when `--wait` is set. Discovery is best effort. The first registration can happen before attachment. Use a workload barrier and wait for each `tracing host pid=` line when full initialization coverage matters.

Select up to 16 PIDs. Each target has independent probes, maps, a ring of `-B` KiB and its own capture interval. The combined ring limit is 256 MiB. Measure tracing overhead. Output follows arrival order across ranks. Filter by PID before comparing timings. A setup failure stops the group. On verifier rejection, add `-vv` to print the full available log to stderr. Keep diagnostics private.

### Limit OFI overhead

For NCCL buffer registration, start with `-i driver`. To compare provider requests with driver registrations, add only the MR functions. This example waits for eight matching host processes in one Pod on a Linux cgroup v2 worker. Set `POD_UID` to the Pod's `metadata.uid`.

```bash
sudo ./bin/efadump -i both --ofi-ops mr --comm all_reduce_perf \
  --pod-uid "$POD_UID" --expect-pids 8 --wait --wait-timeout 90s \
  --duration 0 --mr-summary -w registrations.pcapng
sudo ./bin/efadump -r registrations.pcapng --mr-summary mr
```

Use one of `--cgroup` (exact path), `--cgroup-prefix` (a directory and its descendants) or `--pod-uid` (a Pod component in cgroupfs or systemd paths) with `--comm`. The latter two work before the container ID is known. A replacement Pod needs a new UID. The tracing process must see the host tasks and their unified cgroup paths. See the [Kubernetes example](https://github.com/changhyuni/efadump/tree/main/examples/kubernetes#trace-a-pod-before-the-ranks-start).

Pass the original Pod UID even for a containerd path such as `kubepods-burstable-pod<uid_with_underscores>.slice:cri-containerd:<container-id>`. If selection fails, check the counts in the diagnostic. A name match outside the Pod suggests a stale UID or a different worker. If the cgroup path is unavailable, check the tracer's cgroup namespace and access to `/proc`. The diagnostic omits other workloads' paths and PIDs.

On attachment, `OFI image=` shows the library path from the target process's mappings. Use the PID on that line to identify the rank. The tracer keeps the verified file open during attachment. Treat the path and PID as private.

`--ofi-ops` takes a comma-separated list of `mr`, `write`, `read`, `send`, `recv`, `tsend` and `trecv`. It limits OFI attachment only. An operation or source filter can narrow the set further. For example, `-i both --pid 12345 'mr'` avoids data probes. The full filter still runs on returned events. Predicates that need runtime data such as bytes or return codes cannot eliminate probes on their own.

Unfiltered `-i both` and `-i ofi` request every supported OFI operation. If the selection includes data operations, the CLI warns once on stderr before waiting for ranks. `--mr-summary` only adds a report. Pair it with `--ofi-ops mr` to avoid data probes.

In an [eight-rank H200 test](VALIDATION.md#h200-field-test), full tracing reduced bus bandwidth by 39% and dropped 31% of trace events. With `-i ofi -Q out`, bandwidth fell by 23% and the rings dropped 12% of events. Compare the selected and available function counts and check each rank's ring drops before interpreting the capture. Increasing `-B` gives the reader more room for bursts while the workload still pays for every probe invocation.

A quiet driver trace can also indicate that libfabric was absent at attachment. Check the final NCCL network and library load time.

### Inspect NCCL writes

The MR-only file above contains no WRITE events. For a short sample, set `PID` to the host PID of one rank that has loaded libfabric. Start the capture during a collective that uses OFI writes. Data probes can slow down the entire job.

```bash
sudo ./bin/efadump -i ofi --pid "$PID" --ofi-ops write -Q out \
  --duration 2s -c 1000 -w nccl-writes.pcapng
sudo ./bin/efadump -r nccl-writes.pcapng -q -c 10 'write'
```

Inspect the lengths before choosing a threshold. In the [H200 field test](VALIDATION.md#h200-field-test), a 16 GiB collective used individual writes of roughly 128–300 KiB. A 1 MiB minimum excluded all of them. Adjust the example below to your sample. A successful function return does not establish remote completion.

```bash
sudo ./bin/efadump -r nccl-writes.pcapng --count 'write and len >= 128KiB'
```

### Interpret OFI counters

For a quick live check, start with one rank for about five seconds. For multiple ranks, write to a file with `-w` and replay it later. On a cgroup v2 worker, set `POD_UID` to the Pod UID and adjust the rank count to match the local processes.

```bash
sudo ./bin/efadump -i ofi --pid "$PID" -Q out --duration 5s
sudo ./bin/efadump -i ofi -Q out --comm all_reduce_perf --pod-uid "$POD_UID" \
  --expect-pids 8 --wait --wait-timeout 90s --duration 5s -w ranks.pcapng
sudo ./bin/efadump -r ranks.pcapng -q -c 20
```

Read the final counters on stderr for each PID. The return probe attaches first and detaches last.

| Counter | What it counts |
| --- | --- |
| `ofi_attach_orphans` | OFI returns without a matching entry during setup. |
| `ofi_detach_orphans` | OFI returns without a matching entry during teardown. |
| `orphan_exits` | Unmatched OFI returns during active tracing and all unmatched driver returns. A call that began during setup can return after activation. |
| `ring_dropped` | Events the tracer could not write to the ring buffer. A nonzero value means the capture is incomplete. |

On a busy rank, expect roughly **call rate × time between removing the entry and return probes** unmatched returns at detach. At 260,000 calls/s over 0.1 s, that is about 26,000. Keep these counts separate from ring drops.

In the [v0.8.0 H200 test](VALIDATION.md#live-attachment-on-h200), the eight-rank file capture dropped about 20% of trace events and a late eight-rank text capture dropped about 60%. The runs started at different times. Even with `-w`, check `ring_dropped` before using event totals. If it grows, select fewer ranks or narrow the probe set with `--ofi-ops`.

### Check provider symbols

Run the first command for a host inventory. To check an image before a job, set `LIB` to the path of an x86-64 libfabric or EFA provider shared library. For a running process, use the host PID. All three checks run without attaching probes.

```bash
./bin/efadump doctor --json
./bin/efadump doctor --lib "$LIB" --expect-fabric efa --json
./bin/efadump doctor --pid "$PID" --expect-fabric efa-direct --json
```

`--json` writes one `efadump/doctor/1` object. Standard output omits paths, PIDs, addresses and raw messages. Keep stderr private. The host fields describe visibility. `efa_devices` counts visible devices bound to `efa`. Zero means no bindings could be verified and `null` means discovery failed. The port and device directory totals now count only verified EFA adapters. A null `driver_symbols` means the kernel listing could not be read. Offline library checks work without EFA hardware.

| `provider_state` | Meaning |
| --- | --- |
| `not_requested` | Host inventory only. |
| `unresolved` | A PID-only lookup could not select a unique mapped library. Check the host PID and specify `--lib` if needed. |
| `inspected` | The image was read. `matched_probes` counts distinct probe offsets. Each entry in `families` gives expected and matched name counts and a sorted list of missing functions. |

By default, missing functions are advisory. With `--expect-fabric`, the command writes the report and returns a nonzero status if the requested reference is incomplete or unresolved. Invalid arguments, inaccessible images and mismatched debug files can fail before a report is available.

| Reference | Required symbols |
| --- | --- |
| `efa` | All 24 names in either `rdm` or `proto`, including three MR, 14 message and seven RMA functions. Partial families cannot be combined. |
| `efa-direct` | All 17 names in `base`, including three MR, seven message and seven RMA functions. |

The optional `cache` family covers three MR functions. These reference sets describe [two tested builds](VALIDATION.md#provider-symbol-coverage). Other versions, inlining or stripping can change visibility. For a stripped image, add `--symbols "$DEBUG_FILE"` with a matching GNU build ID or try a separate trace hook run. Check the active fabric, successful attachment and observed returns separately.

Both `doctor` and live OFI tracing report `symbol_source`. The JSON field is present for inspected providers. The mapped library always supplies the executable offsets.

| Source | Symbol lookup |
| --- | --- |
| `explicit` | A file selected by `--symbols`. This takes precedence. |
| `image` | The mapped library contains a regular symbol table. |
| `local_debug` | A stripped library has a matching file under `/usr/lib/debug/.build-id/xx/rest.debug` in the tracer. |
| `target_debug` | For a PID, the same lookup succeeded under `/proc/PID/root` after the tracer had no matching file. |
| `dynamic` | Only the dynamic symbol table is available. It may lack private EFA functions. |

Separate files must match the mapped library's GNU build ID. The target lookup requires access to the process root and Linux `openat2`. It resolves package symlinks inside that root. A standalone `--lib` check has no target root. If no probes match, text output shows the GNU build ID when available. efadump never downloads debug data. If your organization runs an approved debuginfod service, use `debuginfod-find debuginfo BUILD_ID` separately and pass the returned file to `--symbols`. A zero symbol count means missing coverage. Try the [Kubernetes hook procedure](https://github.com/changhyuni/efadump/tree/main/examples/kubernetes#trace-a-stripped-provider).

### Read a trace hook

When you can restart a workload, use `FI_HOOK=trace` to read supported libfabric records. This local example uses the sockets test program built from source with `make bin/loopback`. It requires the libfabric development package, the sockets provider and trace hook support.

```bash
set -o pipefail
env -u FI_LOG_LOCATION -u FI_LOG_SUBSYS -u FI_LOG_PROV \
  FI_PROVIDER=sockets FI_HOOK=trace FI_LOG_LEVEL=trace \
  timeout 15s ./bin/loopback 2>&1 | ./bin/efadump hook --provider sockets
```

Pipe the raw stream directly to the parser. It may contain addresses and transport keys. The parser discards unrelated diagnostics. Check the workload exit status separately. For EFA, `hook` defaults to `--provider efa`. In hook mode `--pid` refers to the PID in the log.

### Compare GPU and EFA placement

```bash
./bin/efadump topology --summary
./bin/efadump topology --demo --summary --json
```

The summary lists each GPU once. It prefers a shared PCIe bridge, then a shared root and finally a known NUMA match. Within the same PCIe class it minimizes visible bridge hops and retains all ties. An empty list means no locality evidence. This describes the visible paths. It cannot establish the NIC that NCCL used or the fastest path.

Use `topology` on the worker hosting the job. It reads Linux sysfs once without attaching probes. It requires no CUDA library, NVIDIA utility or Kubernetes client. Try the first command without hardware. For the last two commands, replace the example identifiers with values from the worker.

```bash
./bin/efadump topology --demo
./bin/efadump topology
./bin/efadump topology --gpu 00000000:1A:00.0 --device rdmap0s31
./bin/efadump topology --gpu 0000:1a:00.0 --device 0000:1a:01.0 --json
```

Each row compares one NVIDIA display-class PCI function bound to the `nvidia` driver with one RDMA device bound to `efa`. Use `--gpu` with a PCI domain, bus, device and function. A zero-padded eight-digit domain from `nvidia-smi` is accepted. Use `--device` with an RDMA name or PCI ID. Omit either option to include every visible match. An unreadable inventory, no visible pair or an unmatched selector causes a nonzero exit.

The `NUMA` column compares kernel node numbers. A missing, invalid or negative node yields `unknown`. PCI hierarchy and NUMA are independent observations.

| `PCIE` | Evidence | `COMMON` |
| --- | --- | --- |
| `shared_bridge` | Both paths pass through a common PCI function below the root. | Deepest shared bridge ID |
| `shared_root` | The paths meet at the root with no shared bridge visible. | Root such as `pci0000:00` |
| `different_roots` | Both roots are visible and differ. | `-` |
| `unknown` | A root cannot be established from the visible path. | `-` |

`--json` emits one `efadump/topology/1` object. Join `pairs[].gpu_pci` to `gpus[].pci` and `pairs[].device` to `efas[].device`. Each endpoint includes the PCI ID, NUMA node, PCIe root and ordered bridge IDs from root to device. A missing NUMA node is `null`. A known root with no bridges has an empty list. An unknown path has `pcie_root: "unknown"` and `bridges: null`. Demo output always has `synthetic: true`.

The inventory describes the visible PCI hierarchy. A container can see devices outside its allocation. GPU ordinals and MIG partitions cannot be resolved from PCI IDs alone. Check [Pod allocation](https://github.com/changhyuni/efadump/tree/main/examples/kubernetes#inspect-an-existing-gpu-pod) separately. A shared bridge alone cannot confirm GPUDirect RDMA, a selected network path or performance. Keep device identifiers local.

### Explain NCCL initialization

Pipe one job's log into the local parser. Include initialization and the first failing operation. Try this synthetic example without a GPU, cluster or live probes.

```bash
printf '%s\n' \
  'NCCL INFO NET/OFI Selected provider is efa, fabric is efa-direct (found 4 nics)' \
  'NCCL INFO Using network Libfabric' | ./bin/efadump explain nccl
```

Expect `efa_selected`, `fabric=efa-direct`, `nics=4` and `init=unknown`. To inspect a Kubernetes job, collect the full initialization with `NCCL_DEBUG=INFO` including INIT and NET. Replace the example namespace, Pod and container.

```bash
set -o pipefail
kubectl logs -n training worker-0 -c trainer | ./bin/efadump explain nccl --json
```

The parser removes Open MPI `[job,rank]<stdout>:` and `[job,rank]<stderr>:` tags, including multiple tagged records on a line. It uses the job and rank for tagged lines without a host prefix. It cannot restore bytes lost to arbitrary interleaving.

The parser groups standard `host:pid:tid [device]` lines by host, PID and local device. Threads share a stream. Stream numbers are local to this input. Untagged bare `NCCL INFO` and `NCCL WARN` lines share a single stream, so feed them one process at a time. Avoid interleaved communicators and concatenated runs. Unrecognized prefixes are skipped.

The parser recognizes `Init START` and `Init COMPLETE` with communicator prefixes such as `ncclCommInitRank` and `[Rank 0] ncclCommInitRank`. After a completed attempt, the next explicit network or provider selection starts a new attempt even if it precedes `Init START`. An earlier EFA selection does not carry over.

| Finding | Interpretation |
| --- | --- |
| `efa_selected` | Both Libfabric and EFA were selected. Verify message delivery separately. |
| `efa_nic_shortfall` | EFA and Libfabric were selected with fewer NICs than the supplied minimum. Check allocation, device visibility and provider filters. |
| `efa_sendrecv_fallback` | The RDMA path hit a topology error, then the same attempt selected EFA SENDRECV and Libfabric. Check the image and retest. |
| `efa_rail_mismatch` | The peer advertised a different number of data or control rails. [Compare both workers](#diagnose-a-rail-mismatch). |
| `efa_connect_failed` | A service or proxy Connect warning appeared with EFA and Libfabric selected. If the network line is absent, a matching OFI completion error is also required. [Check the peers](#diagnose-a-two-worker-efa-connection). |
| `efa_completion_error` | A request or null-context completion failed on the selected EFA transport. Review the provider error and peer health. |
| `efa_security_group_warning` | The OFI plugin flagged a possible security group problem on an EFA attempt. Verify the actual attachments and rules. |
| `socket_selected` | NCCL explicitly selected Socket. Earlier EFA provider discovery can appear in the same attempt. |
| `socket_channel` | A channel used Socket. The final network selection line is missing. |
| `net_plugin_not_found`, `net_plugin_load_error`, `net_plugin_unsupported` | A NET plugin lookup, load or ABI check failed. The final network remains unknown. [Inspect the image](#diagnose-nccl-socket-fallback). |
| `other_transport` | The log selected another network or provider. |
| `invalid_topology`, `ofi_init_failed` | A recognized NET/OFI warning indicates a topology or initialization failure. Earlier provider selection can still be present. |
| `insufficient_evidence`, `conflicting_evidence` | Check log boundaries, missing lines and the plugin version before drawing a conclusion. |

By default, JSON Lines output contains one record per observed attempt and the exit status describes parsing. Inspect `finding` and `initialization` for job results. A false `gdrdma_observed` or `gda_context_observed` means the corresponding marker was absent. A GDAKI context alone cannot establish traffic volume. Device-initiated work can bypass host probes.

The optional flags `connect_error`, `ofi_completion_error`, `error_after_init` and `security_group_warning` appear in JSON only when observed. A late error preserves `initialization=complete`. Selection conflicts, initialization failures and explicit Socket selection retain their own findings. A generic collective failure without a matching NCCL stream cannot establish an EFA failure.

The parser recognizes the [aws-ofi-nccl v1.21.0 warning](https://github.com/aws/aws-ofi-nccl/releases/tag/v1.21.0) only when its multiline banner immediately follows the OFI request error. Interleaved or reformatted messages can obscure the warning. A missing warning cannot rule out a configuration problem.

By default the parser omits hostnames, process IDs and raw messages. For local debugging, `--json --show-stream-key` emits `stream_key` as `host:pid[device]` when available. This option is incompatible with `--summary`. Protect this output.

When other streams have transport or initialization evidence, the parser ignores entire streams containing only unrelated diagnostics. Partial provider selections, explicit initialization attempts, connection failures and Socket selections still count. A file with only fragments fails `--require-efa`. A passing check does not establish that every expected rank was logged. Compare the stream count with the launch plan. Keep the original logs private. Input requires a recognized INFO or WARN line and allows up to 1,024 reports and lines shorter than 1 MiB. The JSON output is separate from the capture schema.

### Diagnose a rail mismatch

When EFA reports a different number of remote rails, `explain nccl` records the first discrepancy per attempt under `rail_mismatch`. Inspect `kind`, `device`, `expected` and `observed`. Data and control rails can fail independently. `--require-efa` fails even if the network selection succeeded.

Compare NIC groups, per-container device visibility and aws-ofi-nccl versions on both workers. The plugin's device index can represent a group of NICs. Compare like groups across peers before changing settings. See the [multi-rail issue](https://github.com/NVIDIA/nccl/issues/1913).

### Diagnose NCCL Socket fallback

Start with a complete log from one workload. A bootstrap connection can use a socket even when collective traffic uses EFA. A `NET/Socket` interface list only shows that NCCL enumerated interfaces. Look for the final `Using network` message in the same stream and attempt as the provider selection.

Replay these synthetic logs on Linux without a cluster.

```bash
demo=examples/efa-socket
./bin/efadump explain nccl < "$demo/lookup.txt"
./bin/efadump explain nccl --summary < "$demo/mixed.txt"
./bin/efadump explain nccl --require-efa --json < "$demo/recovered.txt"
```

| Input | Result | Next check |
| --- | --- | --- |
| `lookup.txt` | `net_plugin_not_found` and `network=unknown` | Check plugin discovery. The interface list cannot establish the selected transport. |
| `mixed.txt` | One EFA selection and one Socket selection | Inspect the Socket attempt for `ofi_failure=cq_open`. Both streams discovered four EFA NICs. |
| `recovered.txt` | Both attempts selected Libfabric and EFA | Confirm a two-worker collective and check port counters. |

#### Check the selected network

Enable `NCCL_DEBUG=INFO` and include `INIT,NET,ENV` in `NCCL_DEBUG_SUBSYS` for a test run. Keep all process prefixes. On Kubernetes, replace the example names and run the check on each worker.

```bash
set -o pipefail
kubectl logs -n training worker-0 -c trainer |
  ./bin/efadump explain nccl --summary --require-efa --json
```

`--summary` emits one report for the input, with suggested next checks grouped by finding. JSON uses the `checks` object. The four selection counts are `efa_selected`, `socket_selected`, `other_selected` and `unconfirmed`. They count attempts, so a retry in one process can contribute more than once. The parser accepts both `Libfabric` and `AWS Libfabric` with an explicit EFA provider. An earlier provider selection can coexist with a later Socket selection. A channel route alone leaves the overall selection unconfirmed.

`--require-efa` prints the full result before returning status 1 if any observed attempt fails the check. Each attempt needs `efa_selected` or `efa_sendrecv_fallback` as its finding, no OFI initialization or queue failure and a confirmed minimum if `--expect-efa N` is set. A connection error can therefore count as both an EFA selection and a failed check. `efa_checks_failed` reports that count even without the exit-status option. Use `--framework` with per-attempt output only.

For a launcher log with one identifiable stream per rank, run `efadump explain nccl --summary --expect-streams 16 --require-efa < job.log`. A count mismatch or a recognized MPI abort fails the check even when `efa_checks_failed=0`. The latter counts failed attempts only. A killed rank can leave `efa_selected=16` alongside `job_failure=mpi_job_aborted`. Keep the launcher's stderr with the NCCL log. Stream counts alone cannot prove rank identity or delivery. Check the original exit status.

NET records without a final network selection may lack INIT lines. Repeat with `NCCL_DEBUG_SUBSYS=INIT,NET,ENV`. If NCCL explicitly reports `NCCL_NET_PLUGIN=none`, the report flags disabled external plugins. Confirm the launcher's intent before investigating the library search path. Run the [multi-Pod example](https://github.com/changhyuni/efadump/tree/main/examples/kubernetes#check-nccl-logs-by-pod) for separate reports.

#### Identify the failure stage

Omit `--summary` to see the evidence and check for each attempt.

| Evidence | Action |
| --- | --- |
| `socket_forced=true` | Review `NCCL_NET=Socket` in the launcher. Keep intentional overrides for jobs that require them. |
| `net_plugin=not_found` | Check the plugin filename, search paths and volume mounts inside the workload. |
| `net_plugin=load_error` or `unsupported` | Compare the plugin's dependencies and exported NET ABI versions with the NCCL build. A single version probe or a missing CollNet symbol alone does not establish failure. |
| `ofi_failure=initialization` | The OFI plugin ran. Inspect its first warning, provider configuration and device visibility. |
| `ofi_failure=cq_open` | Check driver and libfabric compatibility and completion queue resources. Sample `create_cq_err` with `efadump counters --all-efa --scope device` on the same worker during a repeat run. A userspace failure may leave that counter unchanged. |
| `socket_channel=true` | A channel route names Socket. A simultaneous Libfabric selection in the same attempt is conflicting evidence. Separate overlapping communicators. |

#### Inspect a trusted plugin in the workload image

The [NeMo RL report](https://github.com/NVIDIA-NeMo/RL/issues/1973) describes an installed plugin that NCCL missed. The [later clarification](https://github.com/NVIDIA-NeMo/RL/issues/1973#issuecomment-6431443533) distinguishes the image directory `/opt/amazon/aws-ofi-nccl/lib` from a host installation mounted under `/opt/amazon/ofi-nccl/lib`. Check the actual container and launcher environment. A missing directory in `LD_LIBRARY_PATH` alone does not prove a loader failure.

Run this command in the training container or a matching test image with the same mounts and environment. Replace the example path with the trusted plugin file. The command reads the current process environment. It ignores the environment of other processes.

```bash
plugin=/opt/amazon/aws-ofi-nccl/lib/libnccl-net-aws-ofi.so
./bin/efadump doctor --nccl-plugin "$plugin" --json
```

The `efadump/nccl-plugin/1` report lists exported `ncclNetPlugin_vN` interface versions. `lookup=matched` means the file matches the explicit absolute path or a search candidate. `different_file` means another file matched first. `unverified` leaves discovery open. The command checks literal absolute directories in `LD_LIBRARY_PATH` and recognizes the default `libnccl-net.so` name, a single library name or a plugin suffix. It follows symlinks when comparing file identities. Complex selectors and unresolved search entries can leave the check inconclusive.

The inspector never loads the library. Check the loader cache, RPATH, RUNPATH, dependencies and NCCL version separately. See the [NCCL network selection rules](https://docs.nvidia.com/deeplearning/nccl/user-guide/docs/env.html#nccl-net-plugin).

For a controlled comparison, set the verified plugin path for a single test launch on each worker with a supported NCCL build. For example, in the launcher environment set `NCCL_NET_PLUGIN="$plugin"` for that run. Preserve the original settings for rollback. Compare the new per-attempt log with the baseline and retest a two-worker collective before changing the production image.

### Diagnose an empty EFA topology group

On an EKS P5 worker, aws-ofi-nccl found 32 NICs but could not group them with GPUs. A [later run](https://github.com/aws/aws-ofi-nccl/issues/1134#issuecomment-3950858976) selected SENDRECV on EFA. The [XLA investigation](https://github.com/openxla/xla/issues/39355) traced this incident to a bundled hwloc implementation that exported symbols and lacked PCI discovery. Other failures can produce the same warning.

Replay three independent synthetic logs from the repository or archive.

```bash
demo=examples/efa-topology
for run in failed fallback rdma; do
  ./bin/efadump explain nccl --expect-efa 32 < "$demo/$run.txt"
done
```

| Input | Finding | Evidence |
| --- | --- | --- |
| `failed.txt` | `invalid_topology` | The plugin found 32 NICs. The RDMA group size was zero and initialization failed. |
| `fallback.txt` | `efa_sendrecv_fallback` | An EFA Direct selection and topology warning were followed by an EFA selection, SENDRECV and Libfabric in order. The log ends before initialization completes. |
| `rdma.txt` | `efa_selected` | The plugin selected RDMA and EFA Direct. NCCL completed initialization. |

For a real job, capture one process or a log with intact process prefixes. Include the plugin startup, NET warnings and first collective. Use a per-process target only when the plugin's NIC count is comparable to the intended allocation. Omit `--expect-efa` if that count is unknown.

```bash
set -o pipefail
kubectl logs -n training worker-0 -c trainer |
  ./bin/efadump explain nccl --expect-efa 32 --json
```

1. Check `nic_check`. A value of `below_expected` warrants a [container allocation check](#check-an-efa-allocation-on-kubernetes). Missing or contradictory EFA evidence yields `unknown`. The count applies to a single attempt. Never sum it across ranks.
2. If `nic_check=met` and `topology_group_size=0`, compare `efadump devices` and `efadump topology` on the worker with the container's PCI view. A standalone hwloc tool can succeed while the training process resolves a different implementation.
3. If the issue began after an image change, inspect the trusted framework library from that exact image. Repeat with the known-good image. Replace the path below.

```bash
./bin/efadump explain nccl --expect-efa 32 \
  --framework /path/to/libtensorflow_framework.so.2 --json < job.log
```

`framework_exports` reports visible dynamic definitions of `hwloc_topology_init` and `hwloc_topology_load`. Imported functions do not count. An export is a reason to check runtime symbol resolution. This static check cannot prove which implementation was loaded or whether it can enumerate PCI devices.

4. Test an image with the conflicting dependency isolated or corrected. Hold worker type, GPU placement, plugin build, rank count and message sizes constant. Confirm the intended `protocol`, initialization and a successful two-worker collective. Compare port counters and throughput with the known-good run.

An explicit `protocol=sendrecv` alone does not establish fallback. `sendrecv_fallback=true` requires the ordered sequence above within one stream and attempt. It preserves the earlier group size and survives a subsequent connection error. A later `Init COMPLETE` confirms initialization only. SENDRECV can use EFA. NCCL Socket requires separate network selection evidence.

### Check an EFA allocation on Kubernetes

Use the minimum number of EFAs intended for **one container**. A shared worker can legitimately assign fewer EFAs than it advertises. The following synthetic snapshots model a separate [DRANET incident](https://github.com/kubernetes-sigs/dranet/issues/444).

```bash
demo=examples/efa-topology
for state in shortfall unresolved restored; do
  ./bin/efadump explain placement --expect-efa 10 < "$demo/$state.json"
done
```

| Snapshot | Assigned network devices | Recognized EFAs | Finding |
| --- | ---: | ---: | --- |
| `shortfall.json` | 2 | 2 | `efa_allocation_shortfall` with `minimum_shortfall=8` |
| `unresolved.json` | 10 | 2 | `efa_identity_unresolved`. Eight assignments remain unidentified. |
| `restored.json` | 10 | 10 | `efa_count_met`. Verify process visibility and traffic separately. |

Both the first and last snapshots have `dra_root_coverage=complete`. This describes the PCIe root comparisons for assigned devices. Try `--expect-efa 2` on the first snapshot to simulate a shared worker.

For a running Pod, use a client with Python 3.9+ and kubectl. The default efadump image includes the AWS CLI but omits kubectl. Check the current context and pass all three names. The embedded Python 3.9+ helper uses `kubectl get` for the Pod, its referenced ResourceClaims and node-local ResourceSlices. It checks the container identity again at the end and stops if it changed. The overall lookup timeout is two minutes. No Pod exec, log access or cluster writes are required.

```bash
kubectl config current-context
./bin/efadump explain placement --namespace training --pod worker-0 \
  --container trainer --expect-efa 10 --json
```

Live inspection requires a running container. When kubectl shows `Completed`, the Pod has usually reached phase `Succeeded`. Inspect the next run or [save a snapshot while the job is running](https://github.com/changhyuni/efadump/tree/main/examples/kubernetes#inspect-individual-pcie-pairs).

Without the three names the command reads one `efadump/placement/1` snapshot up to 8 MiB from stdin. Use the [source helper](https://github.com/changhyuni/efadump/tree/main/examples/kubernetes#inspect-an-existing-gpu-pod) for individual GPU and EFA pairs. The aggregate `efadump/efa-allocation/1` report excludes PCI IDs. A zero exit status indicates successful analysis. Inspect `finding` before accepting the result.

- `allocated_net` counts unique `dra.net` assignments referenced by the selected container. This is an upper bound on EFAs from those claims. `recognized_efa` requires the EFA product name. Missing or incomplete inventory can leave node counts unknown.
- If `published_efa` meets the target but assignments fall short, inspect claim requests, DeviceClass selectors and sharing policy. If the published count is low, run `efadump devices` on the same worker and review DRANET discovery filters.
- `unknown_efa4` counts node entries with the Amazon vendor, an unknown product name, subsystem `efa4` and RDMA enabled. A discovery filter can remove these entries before publication. A zero count cannot rule that out. Compare the driver image with the [PCI ID update](https://github.com/kubernetes-sigs/dranet/pull/443) and verify refreshed slices and a new test allocation before rolling out a change.
- With the EFA device plugin, `recognized_efa=0` and `allocated_net=unknown` can appear on a working job. These fields describe DRA evidence. Check `efadump devices` in the workload container and confirm transport selection in application logs. A result of `efa_request_shortfall` means the request falls below the target. If the request meets the target, the helper tries to read the assigned Node. `efa_node_capacity_sufficient` and `efa_node_capacity_shortfall` compare the request with `node_allocatable_efa`. This is advertised capacity. Free devices, assignment and process visibility remain unknown. Without usable Node data the result stays `request_only`. `mixed_evidence` keeps plugin and DRA counts separate. `insufficient_evidence` means the snapshot contains no usable EFA assignment or request.

The inspector supports explicit DRA claims and node-local `resource.k8s.io/v1` slices. Check other drivers, implicit claims and process access separately. Recheck after rescheduling. See [EFA device management on EKS](https://docs.aws.amazon.com/eks/latest/userguide/device-management-efa.html).

### Diagnose a two-worker EFA connection

In [NVIDIA NCCL #1597](https://github.com/NVIDIA/nccl/issues/1597), both workers initialized, then the first all-reduce failed. The [reporter confirmed recovery](https://github.com/NVIDIA/nccl/issues/1597#issuecomment-2643667730) after adding inbound and outbound security group self references. The following synthetic example models that sequence. Run it from the project or release directory without credentials.

```bash
demo=examples/efa-connect
./bin/efadump explain nccl < "$demo/nccl.txt"
./bin/efadump explain security-groups --interfaces "$demo/interfaces.json" < "$demo/before.json"
./bin/efadump explain security-groups --interfaces "$demo/interfaces.json" < "$demo/after.json"
```

1. Both streams report `init=complete`, `error_after_init=true` and `efa_connect_failed`. Verify that the peer process stayed alive.
2. The first snapshot gives `missing_self_rules` and `covered_pairs=0/1`. IPv4 CIDR permissions do not satisfy the [EFA security group requirement](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/efa-start-nccl.html).
3. The second gives `self_rules_present` and `covered_pairs=1/1`. The rules match the requirement. Retest the transfer to verify delivery.

#### Check two EC2 workers

For live lookups, the `ghcr.io/changhyuni/efadump:v0.1.0` image includes [AWS CLI v2](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-docker.html). Standalone binaries require `aws` on `PATH`. The v0.6.0 image and the `minimal` build target support offline snapshots. Check the packaged client with `docker run --rm --network=none --entrypoint aws ghcr.io/changhyuni/efadump:v0.1.0 --version`.

Use a trusted AWS profile or workload role and set the region. Run as an ordinary user. For EKS, verify the current context and choose two running Pods from the failed job on different nodes. Replace the names below. Skip the Kubernetes lookups if you already know the two EC2 instance IDs.

```bash
kubectl config current-context
node_a=$(kubectl get pod -n training worker-0 -o jsonpath='{.spec.nodeName}')
node_b=$(kubectl get pod -n training worker-1 -o jsonpath='{.spec.nodeName}')
id_a=$(kubectl get node "$node_a" -o jsonpath='{.spec.providerID}')
id_b=$(kubectl get node "$node_b" -o jsonpath='{.spec.providerID}')
./bin/efadump explain security-groups --instances "${id_a##*/},${id_b##*/}" --json
```

If the diagnostic container has a workload role, a region and EC2 endpoint access, run the lookup there. Replace the example instance IDs and resource names.

```bash
kubectl exec -n training diagnostics -c efadump -- \
  efadump explain security-groups --instances i-0123456789abcdef0,i-0fedcba9876543210 --require-self-rules
```

Only `--instances` runs the AWS CLI. It calls [DescribeNetworkInterfaces](https://docs.aws.amazon.com/cli/latest/reference/ec2/describe-network-interfaces.html) for the two specified instances and interface types `efa` and `efa-only`, then [DescribeSecurityGroups](https://docs.aws.amazon.com/cli/latest/reference/ec2/describe-security-groups.html) for the attached groups. It requires `ec2:DescribeNetworkInterfaces` and `ec2:DescribeSecurityGroups`. It keeps responses in memory, suppresses raw AWS CLI errors and makes no changes. The lookup has a 60-second timeout.

For offline use, supply a complete `describe-network-interfaces` JSON response with `--interfaces` and pipe the complete `describe-security-groups` JSON response to stdin. Use the same account, region and collection window. Include every attached EFA group, both permission arrays and exactly two workers. Keep snapshots private. The size limit is 8 MiB per response. The checker accepts up to 256 EFA interfaces and 16 groups per interface. An AWS lookup accepts up to 256 distinct groups.

#### Check from AWS CloudShell

If the worker has no AWS credentials or a laptop cannot reach EC2, use an approved [AWS CloudShell](https://docs.aws.amazon.com/cloudshell/latest/userguide/working-with-aws-cli.html) session in the workers' Region. Confirm the console identity has permission for `ec2:DescribeNetworkInterfaces` and `ec2:DescribeSecurityGroups`. Use an approved build of efadump there. Replace both example instance IDs.

```bash
aws configure get region || printenv AWS_REGION
efadump explain security-groups --instances i-0123456789abcdef0,i-0fedcba9876543210 --json
```

The command is read-only. Keep credentials in the authorized session. The offline checker also accepts previously approved EC2 snapshots. A timeout or missing permission leaves the rule check unresolved.

#### Interpret the result

Each cross-worker interface pair needs at least one shared security group with all-protocol (`-1`) rules referencing its own group ID in both directions. The checker ignores ordinary interfaces and allows additional unrelated groups. It examines all supplied EFA pairs, including ones a particular Pod might never use.

| Finding | Next check |
| --- | --- |
| `no_shared_group` | Compare group attachments on the two EFA interfaces. |
| `missing_self_ingress` | Look for an all-traffic inbound rule with the shared group as source. |
| `missing_self_egress` | Look for an all-traffic outbound rule with the shared group as destination. |
| `missing_self_rules` | Review both directions. A CIDR or another group does not count as a self reference. |
| `split_self_rules` | The two directions appear in different groups. Check the workload's intended shared group. |
| `self_rules_present` | Check peer progress, provider errors and port counters during a controlled transfer. |

The `efadump/security-groups/1` report counts `covered_pairs` and `interface_pairs`. For a gap, `finding` describes the first uncovered pair. `first_gap.interface_indices` and `first_gap.shared_groups[].index` refer to zero-based positions in the two input arrays. AWS response order can change. Use local snapshots to inspect the exact indexed entries. By default the report omits resource IDs. With `--instances`, add `--show-ids` for the first uncovered pair’s interface and shared group IDs. Keep that output private. By default, a zero exit status indicates successful analysis. Add `--require-self-rules` to return status 1 after printing any uncovered pair. For example, run `efadump explain security-groups --interfaces interfaces.json --require-self-rules < groups.json`.

If a rule is missing, review the intended workload group with its owner. Scope the source and destination to that group. Avoid opening public access. After an approved change, repeat the check with fresh data, then rerun the same two-node all-reduce with correctness checks. Compare port deltas on both workers. The [two-worker host-memory test](https://github.com/changhyuni/efadump/tree/main/examples/kubernetes) can help isolate transport issues from GPU work.

### Observe address handles and queue pairs

Use `peers` to see which local EFA devices a process opens and when the driver creates or destroys an address handle (AH) or queue pair (QP). This command loads a separate probe collection with four driver entry and return pairs. It does not attach to OFI data calls. Live use requires Linux x86-64 with kernel BTF for RDMA types, the EFA driver and the same tracing privileges as `-i driver`.

Try the synthetic lifecycle on Linux or macOS. The first command shows two creates followed by two destroys. The second enables address fields.

```bash
efadump peers --demo
efadump peers --demo --show-addresses --json
```

For a live test, start before the workload initializes EFA. Use a host PID or [select the ranks in a Pod](#select-training-processes). The window starts after attachment. It defaults to ten seconds. Use `--duration 0` to continue until interruption or process exit.

```bash
sudo efadump peers --pid "$PID" --duration 10s
sudo efadump peers --comm all_reduce_perf --pod-uid "$POD_UID" \
  --wait --wait-timeout 60s --expect-pids 8 --duration 30s --json
```

Each line records one successful driver return. Match `pid` and `id` within a run. IDs are local to the traced process and reset on the next capture. `device` identifies the local adapter. `unmatched=true` marks a destroy without a tracked create. A late attachment, a missed return or cleanup outside the selected process can leave the history incomplete. Check `ring_dropped`, `map_failures`, `orphan_exits`, `bad_metadata` and `stale_calls` on stderr before interpreting it.

An AH identifies a destination known to the driver. A QP identifies a local queue. Their lifetimes are independent. They cannot establish which QP sent a particular operation, whether traffic crossed a link or whether a remote operation completed. Peer records use text or JSON Lines. They stay out of pcapng and Wireshark extcap.

#### Resolve a peer privately

Only `--show-addresses` reads the destination GID of an AH or the local QP number. For a link-local GID with a [modified EUI-64](https://www.rfc-editor.org/rfc/rfc4291#appendix-A) interface identifier, `mac_candidate` is a possible MAC. Other formats keep the GID without a MAC guess. Local instance metadata describes the local interfaces. To look up a remote worker, supply a current, private EC2 inventory covering the participating workers.

```bash
umask 077
aws ec2 describe-network-interfaces --output json \
  --filters "Name=attachment.instance-id,Values=$WORKER_A,$WORKER_B" \
            "Name=interface-type,Values=efa,efa-only" > interfaces.json
sudo efadump peers --pid "$PID" --duration 10s \
  --show-addresses --interfaces interfaces.json --json
```

Set `WORKER_A` and `WORKER_B` to authorized test instance IDs. Only the first command contacts AWS. The reader accepts one complete response up to 8 MiB and rejects duplicate MACs or ENIs. A matching attached EFA adds `peer.eni`, `peer.instance` and, when available, `peer.network_card_index`. A missing match leaves `peer` absent. Verify the inventory independently before relying on the mapping. Keep both the snapshot and output private.

### Inspect port counters

Use `--directions` for a compact view per EFA port or add `--sum` for the selected adapters.

```bash
efadump counters --all-efa --directions --gb-per-sec --samples 30
efadump counters --all-efa --directions --sum --gb-per-sec --json
```

| Text fields | Hardware counters |
| --- | --- |
| `tx`, `rx` | `tx_bytes`, `rx_bytes` |
| `send`, `recv` | `send_bytes`, `recv_bytes` |
| `write`, `write_rx` | `rdma_write_bytes`, `rdma_write_recv_bytes` |
| `read_resp_tx`, `read_rx` | `rdma_read_resp_bytes`, `rdma_read_bytes` |
| `rx_drops` | Dropped packet count |

The [port totals](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/efa-working-monitor.html) cover all workloads using the port. Adding the operation counters to these totals can count the same traffic twice. Byte fields show deltas by default. `--gb-per-sec` leaves the drop count unchanged. JSON retains the hardware names. Use `--directions` with port scope and omit `--fields`.

To watch total transmit and receive throughput in decimal GB/s with error counts, select only the counters you need.

```bash
./bin/efadump counters --all-efa --interval 1s --samples 30 --sum --gb-per-sec \
  --fields tx_bytes,rx_bytes,retrans_pkts,rx_drops,unresponsive_remote_events
./bin/efadump counters --all-efa --scope device --fields reg_mr_err,create_cq_err --nonzero
```

`--fields` restricts sysfs reads. `--nonzero` hides zero deltas and empty rows while keeping reset and missing indicators. `--gb-per-sec` converts byte counters to decimal GB/s in text. JSON keeps raw deltas and adds `gb_per_sec`. `--sum` adds the individual measured rates per sweep and keeps port and device scopes separate. Each total includes the selected device count and window bounds. Missing or reset fields suppress that total. Check cache warnings before using rates. A device command counter can include the cost of sampling itself.

Compare TX and RX separately over the same interval. NCCL bus bandwidth describes a collective and cannot be equated with an individual interface's throughput. In a Pod, inaccessible counters can reflect the network namespace, sysfs visibility or driver support. See [Kubernetes counter visibility](https://github.com/changhyuni/efadump/tree/main/examples/kubernetes#check-counter-visibility).

Choose a name from [`devices`](#list-efa-devices). The following example uses port 1.

```bash
./bin/efadump counters --device rdmap0s31 --port 1 --interval 1s --samples 10 --json
./bin/efadump counters --device rdmap0s31 --device rdmap0s32 --samples 3
./bin/efadump counters --all-efa --samples 3 --json
./bin/efadump counters --all-efa --scope device --samples 3 --json
./bin/efadump counters --all-efa --scope both --samples 3 --json
```

Repeat `--device` or use `--all-efa` to discover the set of devices at startup. Both modes verify each selected device's driver link before the baseline and each subsequent sweep. If any binding cannot be verified as EFA, the command stops before printing that sweep. Earlier sweeps remain valid observations. Run on the worker if a container hides the link.

The first sweep sets a baseline. Each subsequent sweep reads all selected directories before printing any row. Reads are sequential. Use each row's measured `window_ns` to compute rates.

| `--scope` | Rows per device and interval |
| --- | --- |
| `port` (default) | One row for the selected port. The sampler checks 22 traffic and error counters. The same port number applies to every device. |
| `device` | One row for the device. The sampler checks 12 common counters and two optional kernel verbs counters. Device rows omit `port`. Omit `--port` in this mode. |
| `both` | One port row followed by one device row. Both directories must expose supported counters. |

Inspect `delta.reg_mr_err`, `delta.create_qp_err` and `delta.create_cq_err` for registration, queue pair and completion queue failures. A device delta includes other processes and ports. Never sum device and port rows together or infer a specific Pod from a shared counter. An API retry and a network retransmission describe different events.

Unavailable deltas are omitted. A decreased value appears under `reset` and a newly absent field under `missing`. A returning field needs a new baseline. If a selected directory has no readable supported counters, the command stops. Select a narrower scope on hosts with partial support.

When readable, `lifespan_ms` reports the kernel's counter cache lifetime. If the measured window is shorter, `may_be_cached=true` warns that two reads could share a cached sample. Increase `--interval` before interpreting a zero delta. An absent lifetime leaves cache behavior unknown. efadump never changes this setting.

## Filters

Place options before a quoted expression. Parentheses group terms. The remaining precedence is `not`, `and`, then `or`. Adjacent terms imply `and`. Names and values are case insensitive.

| Expression | Matches in the demo |
| --- | ---: |
| `write and bytes >= 1MiB and retry` | 1 |
| `pid 4242 and (error or retry)` | 1 |
| `driver mr remote RW` | 2 |
| `op MR and hmem CUDA` | 1 |
| `write and call > 3us` | 1 |
| `tag m18e70` | 2 |
| `less 128` | 1 |

**Numbers.** Compare `pid`, `tid`, `bytes`, `rc`, `cq_err`, `prov_errno` or `call` with `=`, `==`, `!=`, `<`, `<=`, `>` or `>=`. Missing values fail every comparison, including `!=`.

- `len` and `size` are aliases for `bytes`. Use bytes, decimal units such as `MB`, or binary units such as `MiB`. Both `greater` and `less` include the boundary.
- `call` and `call_ns` accept nanoseconds or durations such as `3us` and `1ms`.

**Text.** Use `op`, `source`, `provider`, `status`, `remote`, `hmem` or `tag` with equality or inequality. A space implies equality. `mr` selects all MR operations. `op MR` selects only the provider operation named MR.

**Shortcuts.** Operation names, source names and statuses work as standalone terms. Examples include `send`, `trecv`, `cq_err`, `driver`, `accepted` and `retry`. The flags `synthetic`, `dmabuf` and `incomplete` also work alone.

Use `inbound` and `outbound` in expressions for the two data directions. For example, `outbound and (retry or error)` selects failed or retried writes and sends. Neither term matches MR or CQ events. A separate `-Q` restriction applies to the entire expression.

```bash
printf '%s\n' 'write and (retry or error) # failed submissions' > failures.filter
./bin/efadump -r job.pcapng -F failures.filter --json
./bin/efadump -r examples/sockets-loopback.pcapng --count 'hook cq'
```

`-F` reads one filter with line comments starting at `#`. Use either a file or a trailing expression. Filters accept up to 64 KiB and 256 tokens. `-c N` stops after N matches. `--errors` keeps errors and retries. `--min-bytes` also preserves failures regardless of size. A `bytes >= 1MiB` expression requires a known length.

## Files

```bash
./bin/efadump -r job.pcapng -w retries.pcapng --print 'retry'
printf '%s\n' job.pcapng examples/sockets-loopback.pcapng > paths.txt
./bin/efadump -V paths.txt --count
./bin/efadump -i demo --json | ./bin/efadump convert -w converted.pcapng
```

| Option | Behavior |
| --- | --- |
| `-r FILE` | Read efadump pcapng or classic pcap. Use `-` for stdin. |
| `-V LIST` | Read paths in order, relative to the working directory. Ignore blank lines and lines starting with `#`. |
| `-w FILE` | Create a new pcapng file with mode 0600 subject to umask. `--pcapng` is an alias. |
| `-w -` | Stream binary pcapng to stdout. Diagnostics stay on stderr. |
| `--print` | Display text or JSON while saving to a named file. |
| `--print-sampling N` | Display matches N, 2N and so on. With a named file this enables printing and saves all selected events. |
| `--skip N` | Skip the first N matches before writing or printing. The `-c` limit starts after the skip. |
| `convert` | Read efadump event JSON Lines from stdin. Reject unknown fields. Diagnostic reports and counter rows have separate schemas. |

With `-w`, text flags such as `-vv` do not add text to the file. Use `--print` or `--print-sampling` with a named file to see rows. Sampling reduces display work only. All selected probes still run.

```bash
./bin/efadump -i demo --skip 1 -c 3 -# --print-sampling 2 -w subset.pcapng
./bin/efadump -r subset.pcapng --count
```

This prints matches 2 and 4, saves 2 through 4 and reports 3 on replay. Numbering, sampling and `--count` include skipped matches in the original stream. They continue across files in a `-V` list. The stderr summary reports `shown` after skipping and `printed` when sampling.

Replay uses the embedded event timestamp and preserves input order. It accepts `efadump/1` events on Wireshark Upper PDU link type 252. The pcapng reader requires enhanced packet blocks and limits each block to 1 MiB. Ethernet captures and packet filters such as `host` and `port` are outside this format.

### Rotate files

```bash
./bin/efadump -i demo -w part.pcapng -C 1KiB -W 3
./bin/efadump -r job.pcapng -w 'rank-%Y%m%d-%H%M%S.pcapng' -G 60 -W 5
```

- `-C 50` starts a new file before a record would exceed 50 decimal MB. A single record stays intact even if it exceeds the limit. With `-W 3`, files cycle from `part.pcapng0` through `part.pcapng2`. Only files created in this run can be reused. A size ring supports up to 128 files.
- `-G 60` starts a new file when at least 60 seconds of event time have elapsed since the first match in the current file. Empty intervals are skipped. `-W 5` stops before a sixth file opens. UTC templates accept `%Y %m %d %H %M %S %s %%`. A plain path gets suffixes starting at `.0000`.

Choose one rotation mode and a named file. Rotation creates the first file on the first match. An existing path causes an error. Check the exit status because partial output can remain.

## Output

| Option | Effect |
| --- | --- |
| `--json` or `--count` | Print JSON Lines or the match count alone. |
| `-q` or `-v` through `-vvv` | Print a short row or add timestamps, flags, call duration and schema details. |
| `-#` or `--number` | Show the match number before skipping and sampling. |
| `-t`, `-tt` | Hide timestamps or print Unix time. |
| `-ttt`, `-tttt`, `-ttttt` | Show the interval since the previous row, UTC date and time, or elapsed time since the first row. |
| `--nano` or `--micro` | Set display precision. Hook timestamps retain their original second precision. |
| `-A`, `-x`, `-X` | Show normalized event JSON in ASCII, hexadecimal or both. |
| `-e`, `--lengths` | Show the link type and the captured and original Upper PDU lengths respectively. Use `bytes` for the requested data size. |
| `-xx`, `-XX` | Include the Upper PDU header, rebuilt from validated fields. Original free-form headers and comments are excluded. |
| `-n`, `-nn`, `-l`, `-U` | Accept tcpdump conventions for numeric output and immediate writes. These are already the defaults. |

### Interpret the fields

| Field | Meaning |
| --- | --- |
| `bytes` | Registered range or local request size. RECV can report buffer capacity. A question mark means unknown size. |
| `rc`, `call_ns` | Function return code and elapsed time inside the function. Network latency requires a separate measurement. |
| `remote` | Requested remote read and write permissions. The flags alone cannot establish actual access. |
| `hmem`, `dmabuf` | Declared memory interface and DMA-BUF path. CUDA alone cannot establish GPU residency or GPUDirect use. |
| `mr` | Temporary driver tag for a registration and its release. Transport keys stay outside the capture. |
| `CQ`, `CQ_ERR` | Independent completion and error records. The parser does not associate them with individual submissions. |
| `incomplete` | Metadata was unavailable, the I/O vector exceeded eight entries, the length overflowed, or the hook could not determine a DMA-BUF length. |

### Interpret completion errors

```bash
./bin/efadump -r job.pcapng -v 'cq_err'
./bin/efadump -r job.pcapng -v 'cq_err = 5 and prov_errno = 13'
```

The standalone `cq_err` term selects CQ_ERR events. A numeric comparison checks the libfabric error code. The separate `prov_errno` value belongs to the provider. The capture omits zero-valued codes. For EFA and efa-direct CQ_ERR events, verbose output explains these statuses.

| Provider code | Meaning | Check |
| ---: | --- | --- |
| 10 | Receiver not ready | Posted receives and receiver progress |
| 13 | Peer stopped responding | Remote process health and port timeouts |
| 15 | Peer never responded | Peer startup and EFA connectivity |

The numeric fields remain available for unknown codes and other providers. These hints do not identify the failed submission or prove a root cause.

### Compare registrations with port activity

On the same worker, start per-port sampling in another terminal before the workload. Keep it running through the collective. Choose an interval longer than the counter cache lifetime. Keep both byte counters and omit `--sum` and `--nonzero`.

```bash
./bin/efadump counters --all-efa --fields tx_bytes,rx_bytes \
  --interval 1s --samples 120 --json > ports.jsonl
```

Capture driver registrations through teardown. Then compare the capture with the counter file. Omit `--pid` to consider all captured processes.

```bash
./bin/efadump explain mr -r job.pcapng --pid 12345 --counters ports.jsonl --json
```

The `efadump/mr-evidence/1` report uses the longest successfully paired driver MR. It counts only complete port intervals inside that lifetime and excludes cached, reset and incomplete samples. Each port contributes its own windows. Check that the inputs cover the same worker and time range.

| Finding | Interpretation |
| --- | --- |
| `port_activity_observed` | TX or RX bytes changed during the MR lifetime. Other jobs can contribute. |
| `no_port_delta` | Usable samples showed no byte change. Check which ports and times were covered. |
| `no_usable_samples` | No full sample qualified. A short registration can fit between samples. |
| `registration_only` | A paired registration exists and no counter file was supplied. |
| `no_paired_window` or `no_driver_mrs` | Check the PID, timing, loss, caching and selected capture layer. |
| `synthetic` | The capture contains simulated registration data. |

`job_traffic` stays `unconfirmed`. A single-node run may register memory briefly. A two-node run may keep buffers registered throughout training. Neither count nor duration identifies a transport. Compare the final NCCL selection, peer counters and collective result on isolated workers.

### Pair memory regions

```bash
./bin/efadump -r job.pcapng --mr-summary 'driver and mr'
./bin/efadump -r job.pcapng --mr-summary 'pid = 12345 and mr_reg'
```

The demo has one successful registration and one matching close. `mr_max_ns=3698000` represents 3.698 ms between the two driver returns.

Pairing uses PID, temporary tag and synthetic status. PID constraints apply to both ends before other display filters. For example, `pid = 12345 and mr_reg` still pairs deregistrations for that PID. An OR branch that can match any PID keeps all candidates. Pairing resets at each input file and pcapng section. A short capture, event loss or `-c` can leave registrations open. An unmatched registration alone cannot establish a memory leak.

| Counter | Meaning |
| --- | --- |
| `mr_reg`, `mr_dmabuf` | Successful driver returns split by registration path |
| `mr_reg_bytes`, `mr_dmabuf_bytes` | Sum of registered lengths per path, or `unknown` for missing sizes or overflow |
| `mr_reg_span` | Time between the earliest and latest successful registrations in scope |
| `mr_dereg_einval` | Deregistrations returning -22. Check for a killed rank or process teardown. These failures leave the MR open. |
| `mr_max` | Rounded duration for human readers. `mr_max_ns` retains full precision. |
| `mr_registered`, `mr_paired` | Successful driver registrations and observed pairs |
| `mr_unpaired`, `mr_unmatched_close` | Registrations without a close and closes without a registration |
| `mr_peak`, `mr_max_ns` | Maximum tracked set size and longest observed lifetime |
| `mr_untagged`, `mr_ambiguous` | Missing tags, duplicate tags or reversed timestamps |
| `mr_overflow` | Registrations beyond the 65,536 active tag limit |

The stderr summary counts consumed events in `events` and matches in `shown`. A match limit ends processing early.

A DMA-BUF availability message only reports capability. A small `MR_DMABUF` can be a probe. Registration size and timing alone cannot identify the registered buffer owner or establish which path carried a collective. Reused memory regions can support transfers without new registrations.

## Wireshark

Open [efadump-demo.pcapng](../examples/efadump-demo.pcapng) or stream events as your desktop user.

```bash
./bin/efadump -i demo -w - | wireshark -k -i -
```

| Selection | Built-in display filter | Optional Lua filter |
| --- | --- | --- |
| WRITE calls | `json.value.string == "WRITE"` | `efadump.op == "WRITE"` |
| Retryable returns | `frame.comment contains "RETRY"` | `efadump.retry` |
| CUDA declarations | `json.value.string == "CUDA"` | `efadump.hmem == "CUDA"` |
| One MR lifetime | `json.value.string == "m18e70"` | `efadump.mr == "m18e70"` |
| EFA receiver not ready | `frame.comment contains "receiver not ready"` | `efadump.efa_status == "receiver not ready"` |

Read request size in **Info** or the JSON `bytes` field. **Length** measures the encoded event. With Lua, right-click `efadump.bytes` and select **Apply as Column**. The demo has no CQ errors. On a capture with errors, the Lua filter derives each label from the event even if an older file has no descriptive frame comment.

On Linux, run `bash scripts/install-wireshark.sh` as your desktop user and restart Wireshark. Choose **Demo events** or configure **Live EFA events** with a host PID, layer and duration. Under **Trace layer**, the default is **Driver registrations**. Choose **Driver and OFI registrations only** for the equivalent of `-i both --ofi-ops mr`. The two **high overhead** choices include data probes. A Wireshark display filter runs after capture and cannot reduce probe overhead.

For any OFI layer, start capture as soon as the target rank loads libfabric. Wireshark extcap does not wait for it. If you see `no matching mapped libfabric.so`, run [`efadump doctor --pid "$PID"`](#check-provider-symbols) with the host PID and retry when the expected `OFI image=` appears.

The installer grants no extra privileges. Remove an old version with `bash scripts/install-wireshark.sh uninstall` from its original directory before upgrading.

For Lua alone, copy [efadump.lua](../wireshark/efadump.lua) to the personal Lua plugins folder shown in **About Wireshark > Folders**. On Linux, `WS_PLUGIN_DIR` and `WS_EXTCAP_DIR` override the installer paths.

## Troubleshooting

- **No driver events.** Start tracing before registration. A provider cache can satisfy later calls without a new driver registration.
- **No provider symbols.** Check the mapped library and debug build ID. Use `driver` or the trace hook if the provider was stripped.
- **Missing records.** Inspect `ring_dropped`, `map_failures`, `orphan_exits`, `bad_metadata` and `stale_calls`. Check [OFI attachment and teardown counts](#interpret-ofi-counters) separately. Zero counts cannot rule out missing symbols or work initiated on the device.
- **High overhead.** Start with the driver or [limit OFI overhead](#limit-ofi-overhead) using `--ofi-ops mr`.

See [Validation](VALIDATION.md) for the single-node hardware test and [Security](../SECURITY.md) for capture handling.
