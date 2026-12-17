# Capture guide

[Back to efadump](../README.md) · [한국어](../README.ko.md)

Use [the synthetic capture](../examples/efadump-demo.pcapng) for the following filters. Run the CLI commands from the root of the built source tree.

## Paste a display filter into Wireshark

| Find | Built-in filter | Optional Lua filter | Demo matches |
|---|---|---|---:|
| WRITE calls | `json.value.string == "WRITE"` | `efadump.op == "WRITE"` | 2 |
| Retryable returns | `frame.comment contains "RETRY"` | `efadump.retry` | 1 |
| Declared CUDA memory | `json.value.string == "CUDA"` | `efadump.hmem == "CUDA"` | 1 |
| Both ends of an MR lifetime | `json.value.string == "m18e70"` | `efadump.mr == "m18e70"` | 2 |
| At least 1 MiB | See JSON `bytes` | `efadump.bytes >= 1048576` | 5 |

Each row is an event. **Length** measures its encoded record. Use **Info**, JSON `bytes` or the optional `efadump.bytes` field for the request size. Built-in JSON string filters match any string value. To make a typed column with Lua installed, expand **efadump event**, right-click a field and choose **Apply as Column**.

Read the demo in order. The driver registered 8 MiB. At +202 µs a 1 MiB WRITE returned `-11`. At +223 µs a WRITE of the same size was accepted. The capture cannot establish whether both calls represent the same request. Acceptance alone does not prove remote completion. The interval between MR events describes the observed registration lifetime.

## Record or stream events

On Linux x86-64 use the release executable or build from source below. These examples run without administrator privileges.

```bash
./bin/efadump demo
./bin/efadump demo --errors -w retries.pcapng
./bin/efadump demo --json | ./bin/efadump convert -w converted.pcapng
./bin/efadump demo -w - | wireshark -k -i -
```

`demo`, `hook`, `trace` and `convert` accept `-w FILE` or `--pcapng FILE`. A new file is created with mode 0600 subject to umask. Existing files are left untouched. On failure a header or partial capture may remain. Always check the exit status. `-w -` sends binary data to stdout and keeps diagnostics on stderr. Use `--errors` or `--min-bytes N` to filter output. `convert` accepts the event JSONL emitted by efadump and rejects unknown fields. Port counters have a separate schema.

### One authorized EFA workload

Run a short experiment on a test host. Review the code and confirm the host PID first. Start with driver probes alone. Use `both` only if doctor can resolve provider functions. Keep Wireshark running as your desktop user.

```bash
PID=12345 # replace with the host PID for your rank
./bin/efadump doctor --pid "$PID"
sudo ./bin/efadump trace --pid "$PID" --layer driver --duration 5s -w - | wireshark -k -i -
```

On a headless EFA host, save a file owned by your shell user. Keep the file private and transfer it through your approved channel to your Wireshark workstation.

```bash
(
  umask 077
  set -o noclobber
  sudo ./bin/efadump trace --pid "$PID" --layer both --duration 5s -w - > rank.pcapng
)
```

| Path | What it observes | Prerequisites |
|---|---|---|
| `trace --layer driver` | Registration and deregistration returns, including optional DMA-BUF paths | Linux x86-64, kernel BTF, EFA module, kprobe cookies, usually Linux 5.15+, local BPF and tracing permission |
| `trace --layer ofi` | Supported EFA provider returns, lengths, operation, call duration | BTF, uprobe.multi, usually Linux 6.6+, mapped library with matching symbols |
| `trace --layer both` | Both layers in the same stream | Requirements of both rows. Check stderr for symbol coverage and dropped events. |
| `hook --provider efa` | Selected libfabric trace records including CQ entries | Relaunch with trace hook support. Standard hook timestamps have second precision. |
| `counters --device DEVICE` | Increments of available port counters | Readable sysfs. Port totals span processes. |

For a split debug image, specify `--lib /path/to/mapped.so --symbols /path/to/matching.debug`. The mapped file must match the target inode and the debug file must match the GNU build ID. No PID-wide symbol guessing. Container workloads require the node's host PID. BPF costs can be high on busy paths. Check `ring_dropped`, `map_failures`, `orphan_exits`, `bad_metadata` and `stale_calls` on stderr.

For a local trace hook test, use the included workload with libfabric's sockets provider. Only the test executable is launched with tracing. The raw log can contain keys and addresses, so pipe it directly into the parser.

```bash
set -o pipefail
env -u FI_LOG_LOCATION -u FI_LOG_SUBSYS -u FI_LOG_PROV \
    FI_PROVIDER=sockets FI_HOOK=trace FI_LOG_LEVEL=trace \
    timeout 15s ./bin/loopback 2>&1 | ./bin/efadump hook --provider sockets -w local.pcapng
```

The CLI observes a subset of CPU-side functions. Provider caching, inlining and device-side work can hide activity. An HMEM declaration describes the caller's memory interface. Physical GPU residency and GPUDirect use require independent evidence. A retryable call says nothing conclusive about link retransmissions. CQ records and calls are separate observations. The `mr` label is temporary and local to a capture.

## Optional Wireshark integration

You can open both samples with Wireshark's built-in JSON dissector. For typed fields and the capture picker, run the installer as your Linux desktop user in the built tree.

```bash
bash scripts/install-wireshark.sh
# Restart Wireshark and pick "efadump - Demo events (synthetic)".
# To remove the same installed version later
bash scripts/install-wireshark.sh uninstall
```

- For Lua alone on any Wireshark platform, copy [efadump.lua](../wireshark/efadump.lua) to **About Wireshark → Folders → Personal Lua Plugins** and restart. The build must support Lua. The script also exposes `efadump.pid`, `efadump.rc`, `efadump.call_ns` and `efadump.failure`.
- On Linux x86-64 with an executable present, the installer adds the demo and live [extcap interfaces](https://www.wireshark.org/docs/wsdg_html_chunked/ChCaptureExtcap.html). Select the gear next to **Live EFA events** and set a host PID, layer and duration. Live mode uses existing permissions only. For a privileged collector or loss diagnostics, prefer the CLI pipe above. Use display filters after capture.
- Override `WS_PLUGIN_DIR` and `WS_EXTCAP_DIR` if your installation uses different personal paths. The installer refuses to overwrite a different file. Uninstall from the old tree before upgrading.
- The writer uses pcapng with [Wireshark Exported PDU](https://wiki.wireshark.org/Protocols/exported_pdu) link type 252, JSON payload format `efadump/1`, nanosecond timestamp units and a per-event comment. No synthetic Ethernet or IP headers are required.

## Build and test

On Linux x86-64 install Go 1.23+, Make, GCC, binutils, Clang with BPF support, Linux UAPI and libbpf headers. The optional smoke tests need libfabric development files, pkg-config, Python 3, GNU timeout and the trace hook. On Debian/Ubuntu with a suitable Go installation, the build packages are `build-essential clang binutils linux-libc-dev libbpf-dev libfabric-dev pkg-config python3`.

```bash
make clean
make
make test
go test -race ./...
make smoke           # sockets loopback and registration workload
make test-wireshark  # optional native TShark with Lua
make test-extcap     # native synthetic interface, ordinary Linux user
```

Make creates the eBPF object before Go embeds it. The relocation test uses `/sys/kernel/btf/vmlinux` or an x86-64 BTF file specified by `EFADUMP_TEST_BTF`. See [what was tested](VALIDATION.md) for hardware gaps and optional WebAssembly verification.
